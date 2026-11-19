package tsbridge

// 真实 headscale E2E：验证 Timestamp 客户端 exit-node / accept-routes 选项
// 真的落到 tsnet prefs，并且数据面真的经 exit node 转发。
//
// 由 scripts/run-tailscale-options-selftest.sh（RUN_HEADSCALE_E2E=1）驱动：
// 脚本起本地 headscale（SQLite、127.0.0.1:8080、无 TLS），创建 user 和
// preauthkey，导出下列环境变量后跑本测试：
//
//	TSBRIDGE_E2E_CONTROL_URL       http://127.0.0.1:8080
//	TSBRIDGE_E2E_AUTHKEY_A         节点 A（被测客户端）的 preauthkey
//	TSBRIDGE_E2E_AUTHKEY_B         节点 B（exit node / 子网路由）的 preauthkey
//	TSBRIDGE_E2E_HEADSCALE_BIN     headscale 二进制
//	TSBRIDGE_E2E_HEADSCALE_CONFIG  headscale config.yaml
//
// 缺少任一变量时 Skip，不伪装 E2E。
//
// 节点 B 用 tsnet + packetTunnelDevice 当 fixture：它的 tun 收到的包
// （Write 方向）就是「B 作为 exit node 转发出去」的包；往它的 tun 里
// 塞回包（Read 方向）模拟公网回程。这样在两个进程内就能闭环验证
// A → wireguard → B → tun 以及回程 B → wireguard → A 的完整数据面，
// 不需要内核路由/IP 转发（本机 fake tun 没有 OS 栈）。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

type e2eEnv struct {
	controlURL string
	authKeyA   string
	authKeyB   string
	hsBin      string
	hsConfig   string
}

func loadE2EEnv(t *testing.T) e2eEnv {
	t.Helper()
	env := e2eEnv{
		controlURL: os.Getenv("TSBRIDGE_E2E_CONTROL_URL"),
		authKeyA:   os.Getenv("TSBRIDGE_E2E_AUTHKEY_A"),
		authKeyB:   os.Getenv("TSBRIDGE_E2E_AUTHKEY_B"),
		hsBin:      os.Getenv("TSBRIDGE_E2E_HEADSCALE_BIN"),
		hsConfig:   os.Getenv("TSBRIDGE_E2E_HEADSCALE_CONFIG"),
	}
	if env.controlURL == "" || env.authKeyA == "" || env.authKeyB == "" ||
		env.hsBin == "" || env.hsConfig == "" {
		t.Skip("未设置 TSBRIDGE_E2E_* 环境变量，跳过 headscale E2E（用 scripts/run-tailscale-options-selftest.sh）")
	}
	return env
}

func (e e2eEnv) headscale(t *testing.T, args ...string) string {
	t.Helper()
	full := append([]string{"--config", e.hsConfig}, args...)
	cmd := exec.Command(e.hsBin, full...)
	out, err := cmd.CombinedOutput()
	text := string(out)
	if err != nil {
		t.Fatalf("headscale %s 失败: %v\n%s", strings.Join(args, " "), err, text)
	}
	return text
}

// startFixtureNode 起节点 B（tsnet 原生，不走 tsbridge），返回其 fake tun、
// LocalClient 与 Tailscale IPv4。
func startFixtureNode(t *testing.T, env e2eEnv) (*tsnet.Server, *packetTunnelDevice, *ipnstate.Status) {
	t.Helper()
	dev := newPacketTunnelDevice()
	srv := &tsnet.Server{
		Hostname:   "exit-b",
		AuthKey:    env.authKeyB,
		ControlURL: env.controlURL,
		Dir:        t.TempDir(),
		Tun:        dev,
		Logf:       func(format string, args ...any) { t.Logf("[B] "+format, args...) },
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("启动节点 B 失败: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	lc, err := srv.LocalClient()
	if err != nil {
		t.Fatalf("节点 B LocalClient: %v", err)
	}
	st := waitRunning(t, lc, 60*time.Second, "B")
	t.Logf("节点 B 上线: ips=%v tailnet=%q", st.TailscaleIPs, st.MagicDNSSuffix)
	return srv, dev, st
}

func waitRunning(t *testing.T, lc interface {
	Status(context.Context) (*ipnstate.Status, error)
}, timeout time.Duration, who string) *ipnstate.Status {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		st, err := lc.Status(ctx)
		cancel()
		if err != nil {
			last = err.Error()
			time.Sleep(200 * time.Millisecond)
			continue
		}
		last = fmt.Sprintf("state=%s ips=%v", st.BackendState, st.TailscaleIPs)
		if st.BackendState == "Running" && len(st.TailscaleIPs) > 0 {
			return st
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("节点 %s 未在 %s 内 Running: %s", who, timeout, last)
	return nil
}

// advertiseRoutes 让节点 B 广告 exit node（0.0.0.0/0 + ::/0）与一个子网。
func advertiseRoutes(t *testing.T, lc interface {
	EditPrefs(context.Context, *ipn.MaskedPrefs) (*ipn.Prefs, error)
}) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	routes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("10.99.0.0/16"),
	}
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		AdvertiseRoutesSet: true,
		Prefs:              ipn.Prefs{AdvertiseRoutes: routes},
	}); err != nil {
		t.Fatalf("节点 B 广告路由失败: %v", err)
	}
	t.Logf("节点 B 已广告路由: %v", routes)
}

type hsNode struct {
	ID              uint64   `json:"id"`
	Name            string   `json:"name"`
	AvailableRoutes []string `json:"available_routes"`
	ApprovedRoutes  []string `json:"approved_routes"`
}

func (e e2eEnv) findNode(t *testing.T, name string) (hsNode, bool) {
	t.Helper()
	out := e.headscale(t, "nodes", "list", "-o", "json")
	var nodes []hsNode
	if err := json.Unmarshal([]byte(out), &nodes); err != nil {
		t.Fatalf("解析 nodes list JSON 失败: %v\n%s", err, out)
	}
	for _, node := range nodes {
		if node.Name == name || strings.HasPrefix(node.Name, name) {
			return node, true
		}
	}
	return hsNode{}, false
}

func waitAvailableRoutes(t *testing.T, env e2eEnv, name string, want []string, timeout time.Duration) hsNode {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last hsNode
	for time.Now().Before(deadline) {
		node, ok := env.findNode(t, name)
		if ok {
			last = node
			if containsAll(node.AvailableRoutes, want) {
				t.Logf("headscale 已看到节点 %q(id=%d) 广告路由: available=%v approved=%v",
					node.Name, node.ID, node.AvailableRoutes, node.ApprovedRoutes)
				return node
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("headscale 未在 %s 内看到节点 %q 的广告路由 %v（最后 available=%v）",
		timeout, name, want, last.AvailableRoutes)
	return hsNode{}
}

func containsAll(have, want []string) bool {
	set := map[string]bool{}
	for _, v := range have {
		set[v] = true
	}
	for _, v := range want {
		if !set[v] {
			return false
		}
	}
	return true
}

func approveRoutes(t *testing.T, env e2eEnv, nodeID uint64, routes []string) {
	t.Helper()
	args := []string{"nodes", "approve-routes", "-i", fmt.Sprint(nodeID), "-r", strings.Join(routes, ",")}
	t.Logf("批准路由: headscale %s", strings.Join(args, " "))
	out := env.headscale(t, args...)
	t.Logf("批准结果: %s", strings.TrimSpace(out))
}

func startBridgeNode(t *testing.T, handle int32, env e2eEnv, hostname string, authKey string, prefsJSON string) {
	t.Helper()
	cfg := map[string]any{
		"hostname":   hostname,
		"authKey":    authKey,
		"controlURL": env.controlURL,
		"stateDir":   t.TempDir(),
	}
	if prefsJSON != "" {
		var prefs map[string]any
		if err := json.Unmarshal([]byte(prefsJSON), &prefs); err != nil {
			t.Fatalf("prefsJSON 非法: %v", err)
		}
		cfg["prefs"] = prefs
	}
	raw, _ := json.Marshal(cfg)
	if err := DeviceStart(handle, string(raw)); err != nil {
		t.Fatalf("DeviceStart(%d) 失败: %v", handle, err)
	}
	t.Logf("DeviceStart(%d) + ConfigurePrefs(%s) ...", handle, prefsJSON)
}

func bridgeStatus(t *testing.T, handle int32) map[string]any {
	t.Helper()
	var status map[string]any
	if err := json.Unmarshal([]byte(DeviceStatus(handle)), &status); err != nil {
		t.Fatalf("DeviceStatus(%d) 不是合法 JSON: %v", handle, err)
	}
	return status
}

// waitBridgeRunning 等 tsbridge 节点上线（DeviceStatus backendState=Running）。
func waitBridgeRunning(t *testing.T, handle int32, timeout time.Duration) map[string]any {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last map[string]any
	for time.Now().Before(deadline) {
		last = bridgeStatus(t, handle)
		if last["backendState"] == "Running" {
			return last
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("tsbridge 节点 %d 未在 %s 内 Running: %v", handle, timeout, last)
	return nil
}

// readDevicePacket 从 fake tun 的 Write 队列取一个包（B 转发出来的方向）。
func readDevicePacket(t *testing.T, dev *packetTunnelDevice, timeout time.Duration) []byte {
	t.Helper()
	ch := make(chan []byte, 1)
	go func() { ch <- dev.readOutbound() }()
	select {
	case pkt := <-ch:
		if pkt == nil {
			t.Fatalf("fake tun 已关闭，没有收到包")
		}
		return pkt
	case <-time.After(timeout):
		return nil
	}
}

// udpPacket 构造一个 IPv4/UDP 包（IP 校验和留 0：tsnet 数据面不校验，
// 我们只验证路由/转发，不验证校验和）。
func udpPacket(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	pkt := make([]byte, 20+8+len(payload))
	pkt[0] = 0x45
	total := len(pkt)
	pkt[2] = byte(total >> 8)
	pkt[3] = byte(total)
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], dst.AsSlice())
	pkt[20] = byte(sport >> 8)
	pkt[21] = byte(sport)
	pkt[22] = byte(dport >> 8)
	pkt[23] = byte(dport)
	udpLen := 8 + len(payload)
	pkt[24] = byte(udpLen >> 8)
	pkt[25] = byte(udpLen)
	copy(pkt[28:], payload)
	return pkt
}

func ipv4Of(pkt []byte) (src, dst netip.Addr, proto byte, ok bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return netip.Addr{}, netip.Addr{}, 0, false
	}
	src = netip.AddrFrom4([4]byte(pkt[12:16]))
	dst = netip.AddrFrom4([4]byte(pkt[16:20]))
	return src, dst, pkt[9], true
}

func udpPayload(pkt []byte) []byte {
	if len(pkt) < 28 {
		return nil
	}
	ihl := int(pkt[0]&0x0F) * 4
	return pkt[ihl+8:]
}

func TestHeadscaleExitNodeE2E(t *testing.T) {
	env := loadE2EEnv(t)

	// ---- 节点 B（fixture）：广告 exit node（0.0.0.0/0 + ::/0）与子网路由 ----
	srvB, devB, stB := startFixtureNode(t, env)
	lcB, err := srvB.LocalClient()
	if err != nil {
		t.Fatalf("节点 B LocalClient: %v", err)
	}
	advertiseRoutes(t, lcB)
	wantRoutes := []string{"0.0.0.0/0", "::/0", "10.99.0.0/16"}
	nodeB := waitAvailableRoutes(t, env, "exit-b", wantRoutes, 30*time.Second)
	bIP := stB.TailscaleIPs[0]
	t.Logf("节点 B: id=%d ip=%v", nodeB.ID, bIP)

	// ---- 负向 1：B 广告了 exit node 但 headscale 未批准 → A 必须明确失败 ----
	negHandle := NewDevice()
	startBridgeNode(t, negHandle, env, "exit-a-neg", env.authKeyA, "")
	waitBridgeRunning(t, negHandle, 60*time.Second)
	negJSON := `{"exitNode":"exit-b","acceptRoutes":true}`
	err = DeviceConfigurePrefs(negHandle, negJSON, 15000)
	if err == nil {
		DeviceStop(negHandle)
		t.Fatalf("未批准 exit node 时 DeviceConfigurePrefs 应明确失败，实际成功")
	}
	t.Logf("[负向] 未批准 exit node -> 启动失败: %v", err)
	if !strings.Contains(err.Error(), "exit node") && !strings.Contains(err.Error(), "广告") {
		t.Fatalf("错误信息应说明 exit node 未广告/未批准: %v", err)
	}
	DeviceStop(negHandle)

	// ---- 批准路由（exit node = 0.0.0.0/0 + ::/0，子网路由 10.99.0.0/16）----
	approveRoutes(t, env, nodeB.ID, wantRoutes)
	nodeB = waitAvailableRoutes(t, env, "exit-b", wantRoutes, 10*time.Second)
	if !containsAll(nodeB.ApprovedRoutes, wantRoutes) {
		t.Fatalf("headscale approved_routes = %v，期望 %v", nodeB.ApprovedRoutes, wantRoutes)
	}

	// ---- 正向：A 配 exit-node + accept-routes ----
	handleA := NewDevice()
	posJSON := `{"exitNode":"exit-b","acceptRoutes":true,"acceptDNS":false,"exitNodeAllowLANAccess":false}`
	startBridgeNode(t, handleA, env, "exit-a", env.authKeyA, posJSON)
	defer DeviceStop(handleA)
	waitBridgeRunning(t, handleA, 60*time.Second)
	if err := DeviceConfigurePrefs(handleA, posJSON, 30000); err != nil {
		t.Fatalf("已批准 exit node 时 ConfigurePrefs 失败: %v", err)
	}
	statusA := bridgeStatus(t, handleA)
	t.Logf("A status: %s", mustJSON(statusA))
	prefs, _ := statusA["prefs"].(map[string]any)
	if prefs == nil || prefs["applied"] != true {
		t.Fatalf("prefs 未生效: %v", statusA["prefs"])
	}
	if prefs["error"] != nil && prefs["error"] != "" {
		t.Fatalf("prefs 有错误: %v", prefs["error"])
	}
	if prefs["routeAll"] != true {
		t.Fatalf("accept-routes=true 未落到 RouteAll: %v", prefs["routeAll"])
	}
	if prefs["corpDNS"] != false {
		t.Fatalf("accept-dns=false 未落到 CorpDNS: %v", prefs["corpDNS"])
	}
	exitView, _ := statusA["exitNode"].(map[string]any)
	if exitView == nil || exitView["id"] == "" || exitView["id"] == nil {
		t.Fatalf("status.exitNode 为空，exit node 未真正选中: %v", statusA["exitNode"])
	}
	pr, _ := prefs["snapshot"].(map[string]any)
	if pr == nil || pr["exitNodeID"] == "" {
		t.Fatalf("prefs.snapshot.exitNodeID 为空: %v", prefs["snapshot"])
	}
	peerRoutes, _ := statusA["peerRoutes"].([]any)
	if !containsAny(peerRoutes, "10.99.0.0/16") {
		t.Fatalf("accept-routes=true 时 status.peerRoutes 应包含 10.99.0.0/16: %v", peerRoutes)
	}
	t.Logf("exitNode=%v snapshot=%v peerRoutes=%v", statusA["exitNode"], prefs["snapshot"], peerRoutes)

	// ---- 数据面：A 的默认路由流量真的经 B ----
	aDev := deviceFor(handleA)
	if aDev == nil {
		t.Fatalf("句柄 %d 没有 fake tun", handleA)
	}
	aIP := netip.MustParseAddr("100.64.0.1")
	if ips, _ := statusA["selfIPs"].([]any); len(ips) > 0 {
		if text, ok := ips[0].(string); ok {
			aIP = netip.MustParseAddr(text)
		}
	}
	payloadOut := []byte("exit-node-payload")
	pktOut := udpPacket(aIP, netip.MustParseAddr("203.0.113.9"), 40000, 9999, payloadOut)
	if err := aDev.deliverInbound(pktOut); err != nil {
		t.Fatalf("A 注入出向包失败: %v", err)
	}
	got := readDevicePacket(t, devB, 15*time.Second)
	if got == nil {
		t.Fatalf("15s 内 B 的 tun 没有收到 A 的 exit-node 流量（A→B 数据面不通）")
	}
	src, dst, proto, ok := ipv4Of(got)
	if !ok || proto != 17 || dst.String() != "203.0.113.9" {
		t.Fatalf("B 收到的包不对: ok=%v proto=%d src=%v dst=%v", ok, proto, src, dst)
	}
	if !strings.Contains(string(udpPayload(got)), string(payloadOut)) {
		t.Fatalf("B 收到的 payload 不匹配: %q", udpPayload(got))
	}
	t.Logf("[数据面] A -> B: src=%v dst=%v payload=%q ✅", src, dst, udpPayload(got))

	// 模拟公网回程：B 的 tun 塞回包（src=203.0.113.9 dst=A）
	payloadBack := []byte("exit-node-reply")
	pktBack := udpPacket(netip.MustParseAddr("203.0.113.9"), aIP, 9999, 40000, payloadBack)
	if err := devB.deliverInbound(pktBack); err != nil {
		t.Fatalf("B 注入回程包失败: %v", err)
	}
	gotBack := readDevicePacket(t, aDev, 15*time.Second)
	if gotBack == nil {
		t.Fatalf("15s 内 A 的 tun 没有收到回程包（B→A 数据面不通）")
	}
	src, dst, _, ok = ipv4Of(gotBack)
	if !ok || src.String() != "203.0.113.9" || dst != aIP {
		t.Fatalf("A 收到的回程包不对: ok=%v src=%v dst=%v", ok, src, dst)
	}
	if !strings.Contains(string(udpPayload(gotBack)), string(payloadBack)) {
		t.Fatalf("A 收到的回程 payload 不匹配: %q", udpPayload(gotBack))
	}
	t.Logf("[数据面] B -> A 回程: src=%v dst=%v payload=%q ✅", src, dst, udpPayload(gotBack))

	// ---- 子网路由数据面：A 的 10.99.1.2 流量经 B ----
	pktSub := udpPacket(aIP, netip.MustParseAddr("10.99.1.2"), 40001, 8080, []byte("subnet-route"))
	if err := aDev.deliverInbound(pktSub); err != nil {
		t.Fatalf("A 注入子网路由包失败: %v", err)
	}
	gotSub := readDevicePacket(t, devB, 15*time.Second)
	if gotSub == nil {
		t.Fatalf("15s 内 B 的 tun 没有收到发往 10.99.1.2 的包（accept-routes 数据面不通）")
	}
	_, dst, _, _ = ipv4Of(gotSub)
	if dst.String() != "10.99.1.2" {
		t.Fatalf("子网路由包 dst = %v，期望 10.99.1.2", dst)
	}
	t.Logf("[数据面] A -> B 子网路由: dst=%v ✅", dst)

	// ---- 负向 2（exit-node 不存在）：明确失败 ----
	handleBad := NewDevice()
	startBridgeNode(t, handleBad, env, "exit-a-bad", env.authKeyA, "")
	waitBridgeRunning(t, handleBad, 60*time.Second)
	err = DeviceConfigurePrefs(handleBad, `{"exitNode":"no-such-exit-node"}`, 10000)
	if err == nil {
		t.Fatalf("不存在的 exit node 应明确失败")
	}
	t.Logf("[负向] 不存在的 exit node -> 明确失败: %v", err)
	DeviceStop(handleBad)

	// ---- accept-routes=false：RouteAll 不生效 ----
	handleNoRoutes := NewDevice()
	noRoutesJSON := `{"acceptRoutes":false,"acceptDNS":true}`
	startBridgeNode(t, handleNoRoutes, env, "exit-a-noroutes", env.authKeyA, "")
	defer DeviceStop(handleNoRoutes)
	waitBridgeRunning(t, handleNoRoutes, 60*time.Second)
	if err := DeviceConfigurePrefs(handleNoRoutes, noRoutesJSON, 30000); err != nil {
		t.Fatalf("accept-routes=false 应用失败: %v", err)
	}
	statusNo := bridgeStatus(t, handleNoRoutes)
	prefsNo, _ := statusNo["prefs"].(map[string]any)
	if prefsNo == nil || prefsNo["applied"] != true || prefsNo["routeAll"] != false {
		t.Fatalf("accept-routes=false 未生效: %v", statusNo["prefs"])
	}
	if statusNo["exitNode"] != nil {
		t.Fatalf("未配置 exit-node 时不应选中 exit node: %v", statusNo["exitNode"])
	}
	t.Logf("[accept-routes=false] prefs=%v exitNode=%v（NE 路由表由 Swift 侧 TSTunnelRoutePolicy 单测断言不装对端路由）",
		prefsNo, statusNo["exitNode"])
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func containsAny(list []any, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
