package tsbridge

// 客户端选项（exit-node / accept-routes / accept-dns）的纯逻辑单测。
// 真实网络行为由 headscale E2E（headscale_e2e_test.go）覆盖。

import (
	"encoding/json"
	"net/netip"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

func boolPtr(v bool) *bool   { return &v }
func strPtr(v string) *string { return &v }

func TestPrefsOptionsJSON(t *testing.T) {
	var o prefsOptions
	raw := `{"exitNode":"exit1","exitNodeAllowLANAccess":true,"acceptRoutes":false,"acceptDNS":false}`
	if err := json.Unmarshal([]byte(raw), &o); err != nil {
		t.Fatal(err)
	}
	if o.ExitNode == nil || *o.ExitNode != "exit1" || o.ExitNodeAllowLANAccess == nil || !*o.ExitNodeAllowLANAccess {
		t.Fatalf("options = %+v", o)
	}
	if o.AcceptRoutes == nil || *o.AcceptRoutes != false {
		t.Fatalf("accept-routes 的 false 没有保留（指针语义丢失）: %+v", o.AcceptRoutes)
	}
	if o.AcceptDNS == nil || *o.AcceptDNS != false {
		t.Fatalf("accept-dns 的 false 没有保留: %+v", o.AcceptDNS)
	}
	if o.empty() {
		t.Fatal("非空配置被判定为空")
	}
	if !(prefsOptions{}).empty() {
		t.Fatal("空配置应为 empty")
	}

	var clearExit prefsOptions
	if err := json.Unmarshal([]byte(`{"exitNode":""}`), &clearExit); err != nil {
		t.Fatal(err)
	}
	if clearExit.ExitNode == nil || *clearExit.ExitNode != "" {
		t.Fatalf("显式清空 exitNode 应保留空指针语义: %+v", clearExit.ExitNode)
	}
	if clearExit.empty() {
		t.Fatal("显式清空 exitNode 不应判定为 empty")
	}
}

func TestPrefsOptionsJSONHostname(t *testing.T) {
	var o prefsOptions
	if err := json.Unmarshal([]byte(`{"hostname":"my-mac"}`), &o); err != nil {
		t.Fatal(err)
	}
	if o.Hostname != "my-mac" {
		t.Fatalf("hostname = %q", o.Hostname)
	}
	// 只有 hostname 也算非空：以前 empty() 只看那四项，会让只改设备名的
	// 配置被当成「什么都没配」直接跳过。
	if o.empty() {
		t.Fatal("只带 hostname 的配置被判定为空")
	}
}

func TestPrefsOptionsValidateHostname(t *testing.T) {
	for _, h := range []string{"my-mac", "flame", "MacBook-Pro-2", ""} {
		if err := (prefsOptions{Hostname: h}).validate(); err != nil {
			t.Fatalf("%q 应为合法 hostname: %v", h, err)
		}
	}
	for _, h := range []string{"bad name", "a/b", "..", "a\\b"} {
		if err := (prefsOptions{Hostname: h}).validate(); err == nil {
			t.Fatalf("%q 应被拒绝", h)
		}
	}
}

func TestPrefsOptionsValidate(t *testing.T) {
	valid := []string{"100.64.0.9", "exit1", "exit1.tail1234.ts.net", "auto:any", ""}
	for _, target := range valid {
		if err := (prefsOptions{ExitNode: strPtr(target)}).validate(); err != nil {
			t.Fatalf("%q 应为合法 exit node: %v", target, err)
		}
	}
	invalid := []string{"auto:", "bad name", "a/b", "."}
	for _, target := range invalid {
		if err := (prefsOptions{ExitNode: strPtr(target)}).validate(); err == nil {
			t.Fatalf("%q 应被拒绝", target)
		}
	}
}

func testStatus() *ipnstate.Status {
	peerKey := key.NewNode().Public()
	return &ipnstate.Status{
		BackendState:   "Running",
		MagicDNSSuffix: "ts.e2e",
		TailscaleIPs:   []netip.Addr{netip.MustParseAddr("100.64.0.1")},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			peerKey: {
				ID:             tailcfg.StableNodeID("nExitNode1"),
				DNSName:        "exit-b.ts.e2e.",
				HostName:       "exit-b",
				TailscaleIPs:   []netip.Addr{netip.MustParseAddr("100.64.0.2")},
				ExitNodeOption: true,
				PrimaryRoutes:  ptrSlice([]netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")}),
			},
		},
	}
}

func ptrSlice(list []netip.Prefix) *views.Slice[netip.Prefix] {
	v := views.SliceOf(list)
	return &v
}

func TestResolveExitNode(t *testing.T) {
	st := testStatus()

	ip, id, err := resolveExitNode("100.64.0.2", st)
	if err != nil || ip.String() != "100.64.0.2" || id != "nExitNode1" {
		t.Fatalf("按 IP 解析: ip=%v id=%v err=%v", ip, id, err)
	}
	// MagicDNS 短名 / FQDN 两种写法都要认（对齐 SetExitNodeIP）。
	for _, name := range []string{"exit-b", "exit-b.ts.e2e", "exit-b.ts.e2e."} {
		ip, id, err := resolveExitNode(name, st)
		if err != nil || ip.String() != "100.64.0.2" || id != "nExitNode1" {
			t.Fatalf("按名称 %q 解析失败: ip=%v id=%v err=%v", name, ip, id, err)
		}
	}

	if _, _, err := resolveExitNode("100.64.0.99", st); err == nil {
		t.Fatal("不存在的 IP 应明确失败")
	}
	if _, _, err := resolveExitNode("no-such-node", st); err == nil {
		t.Fatal("不存在的节点名应明确失败")
	}
	if _, _, err := resolveExitNode("100.64.0.1", st); err == nil {
		t.Fatal("本节点不能作为 exit node")
	}

	// 未广告/未批准 exit node 的节点
	st.Peer = map[key.NodePublic]*ipnstate.PeerStatus{}
	k := key.NewNode().Public()
	st.Peer[k] = &ipnstate.PeerStatus{
		ID:           tailcfg.StableNodeID("nNoExit"),
		DNSName:      "plain.ts.e2e.",
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.3")},
	}
	if _, _, err := resolveExitNode("100.64.0.3", st); err == nil {
		t.Fatal("没有广告 exit node 的节点应明确失败")
	}
	if _, _, err := resolveExitNode("plain", st); err == nil {
		t.Fatal("没有广告 exit node 的节点（按名字）应明确失败")
	}
}

func TestVerifyPrefs(t *testing.T) {
	p := &ipn.Prefs{
		RouteAll:               true,
		CorpDNS:                false,
		ExitNodeAllowLANAccess: true,
		ExitNodeID:             tailcfg.StableNodeID("nExitNode1"),
	}
	o := prefsOptions{
		AcceptRoutes:           boolPtr(true),
		AcceptDNS:              boolPtr(false),
		ExitNodeAllowLANAccess: boolPtr(true),
	}
	if err := verifyPrefs(p, o, "nExitNode1", ""); err != nil {
		t.Fatalf("应通过: %v", err)
	}
	if err := verifyPrefs(p, prefsOptions{AcceptRoutes: boolPtr(false)}, "", ""); err == nil {
		t.Fatal("accept-routes 不匹配应报错")
	}
	if err := verifyPrefs(p, prefsOptions{AcceptDNS: boolPtr(true)}, "", ""); err == nil {
		t.Fatal("accept-dns 不匹配应报错")
	}
	if err := verifyPrefs(p, o, "nOther", ""); err == nil {
		t.Fatal("exit node 未解析（ID 为空）应报错")
	}
	autoPrefs := &ipn.Prefs{AutoExitNode: ipn.ExitNodeExpression("any")}
	if err := verifyPrefs(autoPrefs, prefsOptions{ExitNode: strPtr("auto:any")}, "", "any"); err != nil {
		t.Fatalf("auto exit node 应通过: %v", err)
	}
	if err := verifyPrefs(autoPrefs, prefsOptions{ExitNode: strPtr("auto:any")}, "", "other"); err == nil {
		t.Fatal("auto exit node 不匹配应报错")
	}
	bad := &ipn.Prefs{ExitNodeID: unresolvedExitID}
	if err := verifyPrefs(bad, prefsOptions{ExitNode: strPtr("exit-b")}, "nExitNode1", ""); err == nil {
		t.Fatal("exit node 停在 auto:any（黑洞）应报错")
	}
	if err := verifyPrefs(&ipn.Prefs{}, prefsOptions{ExitNode: strPtr("")}, "", ""); err != nil {
		t.Fatalf("已清除的 exit node 应通过校验: %v", err)
	}
	if err := verifyPrefs(p, prefsOptions{ExitNode: strPtr("")}, "", ""); err == nil {
		t.Fatal("未清除的 exit node 应报错")
	}

	advPrefs := &ipn.Prefs{}
	advPrefs.SetAdvertiseExitNode(true)
	if err := verifyPrefs(advPrefs, prefsOptions{AdvertiseExitNode: boolPtr(true)}, "", ""); err != nil {
		t.Fatalf("advertise-exit-node=true 应通过: %v", err)
	}
	if err := verifyPrefs(advPrefs, prefsOptions{AdvertiseExitNode: boolPtr(false)}, "", ""); err == nil {
		t.Fatal("advertise-exit-node 不匹配应报错")
	}
}

func TestPeerPrimaryRoutes(t *testing.T) {
	st := testStatus()
	routes := peerPrimaryRoutes(st)
	if len(routes) != 1 || routes[0] != "10.99.0.0/16" {
		t.Fatalf("peerRoutes = %v", routes)
	}
	if peerPrimaryRoutes(nil) != nil {
		t.Fatal("nil status 应返回 nil")
	}
}

func TestDeviceAPIsBeforeStart(t *testing.T) {
	if err := DeviceConfigurePrefs(9999, `{}`, 0); err == nil {
		t.Fatal("未启动的句柄应报错")
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(DevicePrefsStatus(9999)), &report); err != nil {
		t.Fatalf("prefs status 不是合法 JSON: %v", err)
	}
	if report["configured"] != false {
		t.Fatalf("未启动时 configured 应为 false: %v", report)
	}
	if got := DevicePeerRoutes(9999); got != "[]" {
		t.Fatalf("未启动时 peerRoutes 应为空数组: %s", got)
	}
}

func TestDeviceConfigurePrefsBadJSON(t *testing.T) {
	if err := DeviceConfigurePrefs(9999, `{not json`, 0); err == nil {
		t.Fatal("非法 JSON 应报错")
	}
}
