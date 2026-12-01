// Package tsbridge 把 tailscale.com/tsnet 封装成 gomobile 可绑定的极简 API。
//
// gobind 只能绑定签名里含基本类型（string/bool/int，加可选 error）的函数，
// 直接 bind tailscale.com/tsnet 会因复杂类型（多返回值方法、map/interface 字段）
// 报错甚至 panic。所以这里所有辅助结构体都保持非导出，只导出
// 「string 进 / string 出」的函数；状态以 JSON 字符串传递，字段与
// macapp/TSManager.swift 的 TSRuntimeStatus / TSPeer 严格对齐。
//
// 数据面：packetdevice.go 实现 tun.Device 并注入 tsnet.Server.Tun，
// 由 Swift 侧 NEPacketTunnelFlow 通过 DeliverInboundPacket / ReadOutboundPacket
// 双向搬运裸 IP 包。
//
// 构建：scripts/build-tsbridge.sh（gomobile bind -target=macos）。
package tsbridge

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netns"
	"tailscale.com/tsnet"
)

// config 是 Start 的入参（JSON）。保持非导出，避免 gobind 生成 ObjC 类型。
type config struct {
	Hostname   string `json:"hostname"`
	AuthKey    string `json:"authKey"`
	ControlURL string `json:"controlURL"`
	StateDir   string `json:"stateDir"`
	Ephemeral  bool   `json:"ephemeral"`
	// Prefs 是客户端选项（exit node / accept-routes / accept-dns）。
	// DeviceStart 时给的是初始值；运行中修改走 DeviceConfigurePrefs。
	Prefs prefsOptions `json:"prefs,omitempty"`
}

// runtimeStatus / peer 与 App 侧 TSRuntimeStatus / TSPeer 字段一一对应。
type runtimeStatus struct {
	BackendState string   `json:"backendState"`
	SelfIPs      []string `json:"selfIPs"`
	AuthURL      string   `json:"authURL"`
	Tailnet      string   `json:"tailnet"`
	Peers        []peer   `json:"peers"`
	RxBytes      int64    `json:"rxBytes"`
	TxBytes      int64    `json:"txBytes"`
	Error        string   `json:"error,omitempty"`
	// 客户端选项观测值：Swift 侧据此决定 NE 是否把对端网段/默认路由
	// 装进 includedRoutes，并把 prefs 失败暴露到状态里。
	Prefs      *prefsReport      `json:"prefs,omitempty"`
	ExitNode   *exitNodeSnapshot `json:"exitNode,omitempty"`
	PeerRoutes []string          `json:"peerRoutes,omitempty"`
}

type peer struct {
	Name   string `json:"name"`
	IP     string `json:"ip"`
	Online bool   `json:"online"`
	Direct bool   `json:"direct"`
	OS     string `json:"os"`
	Relay  string `json:"relay"`
	// ExitNodeOption 标示这个对端可以作为出口节点被选用。
	// 官方客户端「Exit Nodes」菜单就是按这个标志筛出可选项的：
	// 只有它在 tailnet 里存在，使用出口节点的入口才会出现。
	ExitNodeOption bool `json:"exitNodeOption"`
}

var (
	mu sync.Mutex
	// 按句柄索引的 tsnet 节点（含客户端选项状态）。句柄 0 = 默认实例
	// （旧 API 仍操作它），其它句柄对应独立节点，各自有自己的 stateDir 与设备。
	nodes = map[int32]*tsNode{}
)

// serverFor 取指定句柄的 tsnet 实例（调用方需持有 mu）
func serverFor(handle int32) *tsnet.Server {
	if n := nodes[handle]; n != nil {
		return n.srv
	}
	return nil
}

// nodeFor 取指定句柄的节点状态（自身加锁）。
func nodeFor(handle int32) *tsNode {
	mu.Lock()
	defer mu.Unlock()
	return nodes[handle]
}

func emptyStatus() runtimeStatus {
	return runtimeStatus{
		BackendState: "Stopped",
		SelfIPs:      []string{},
		Peers:        []peer{},
	}
}

func encode(st runtimeStatus) string {
	b, err := json.Marshal(st)
	if err != nil {
		return `{"backendState":"Stopped","selfIPs":[],"authURL":"","tailnet":"","peers":[],"rxBytes":0,"txBytes":0,"error":"encode failed"}`
	}
	return string(b)
}

// ProbeLatency 通过指定句柄的 tsnet 拨号，测一次往返耗时（毫秒）。
//
// 返回 -1 表示测不了（未启动 / 拨号失败）。
// 测的是"从本机经 Tailscale 到目标地址建立 TCP 连接"的耗时——
// 这是 tsnet 唯一能给出的延迟语义，与 WireGuard 的握手 RTT 不是一回事，
// 因此调用方只应在同类型节点之间比较。
func ProbeLatency(handle int32, address string, timeoutMS int32) int64 {
	mu.Lock()
	s := serverFor(handle)
	mu.Unlock()
	if s == nil {
		return -1
	}
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Dial 要求 host:port。调用方传的往往是裸 IP（peer 地址）。
	//
	// 裸 IP 时依次试几个常见端口：对端不一定开 80，但大概率开了
	// 其中某一个。全都失败才返回 -1——这是"测不了"，不是"节点慢"。
	// 拨号只测建连耗时，用哪个端口不影响结果。
	tryPorts := []string{"443", "80", "22", "53", "8080"}
	if strings.Contains(address, ":") {
		tryPorts = []string{""}
	}

	for _, port := range tryPorts {
		target := address
		if port != "" {
			target = address + ":" + port
		}
		start := time.Now()
		conn, err := s.Dial(ctx, "tcp", target)
		if err != nil {
			continue
		}
		elapsed := time.Since(start)
		_ = conn.Close()
		return elapsed.Milliseconds()
	}
	return -1
}

// Version 返回桥接层版本，便于 Swift 侧确认 framework 已链接。
func Version() string {
	return "tsbridge/0.1.0 (tailscale.com v1.104.5)"
}

// Start 启动 tsnet 节点。configJSON 是 config 的 JSON 编码，空串表示全部用默认值。
// 对应 TailscaleRuntime.start。
func Start(configJSON string) error { return DeviceStart(0, configJSON) }

// preferRouteInterface 让 tsnet 的出站连接绑定到「路由表里通向目标的接口」，
// 而不是无条件绑定默认网卡。
//
// 原因：装了 TUN 型透明代理（fake-ip DNS）的机器上，控制面域名会解析到
// 198.18.x.x，该地址的路由在代理的 utun 上，而默认路由仍是物理网卡。
// tsnet 默认按默认网卡绑定源接口，控制连接从物理网卡发出去永远到不了
// 控制面——表现就是授权链接一直不出现。按路由绑定是 Tailscale 自己为多网卡
// host 提供的选项：目标路由命中 Tailscale 自己的接口时它会回退到默认网卡，
// 不会形成环。
func preferRouteInterface() {
	netns.SetBindToInterfaceByRoute(log.Printf, true)
}

// DeviceStart 启动指定句柄的 tsnet 节点。
func DeviceStart(handle int32, configJSON string) error {
	mu.Lock()
	defer mu.Unlock()
	if serverFor(handle) != nil {
		return nil
	}
	preferRouteInterface()
	var c config
	if configJSON != "" {
		if err := json.Unmarshal([]byte(configJSON), &c); err != nil {
			return fmt.Errorf("tsbridge: invalid config: %w", err)
		}
	}
	if err := c.Prefs.validate(); err != nil {
		return err
	}
	// Tun 必须在 Start 之前设置（tsnet.go:332-335）。设置后 tsnet 会改用
	// 真实 packet tunnel 数据面，而不是纯 userspace netstack；同时
	// CheckLocalTransportEndpoints=true（tsnet.go:930），路由/DNS 由 Swift
	// 的 NEPacketTunnelNetworkSettings 配置。
	s := &tsnet.Server{
		Hostname:   c.Hostname,
		AuthKey:    c.AuthKey,
		ControlURL: c.ControlURL,
		Dir:        c.StateDir,
		Ephemeral:  c.Ephemeral,
		Tun:        deviceFor(handle),
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("tsbridge: tsnet start: %w", err)
	}
	n := newTSNode(s)
	nodes[handle] = n
	if !c.Prefs.empty() {
		// 初始选项：只登记 + 起 watcher，不等它生效——真正需要「失败即
		// 启动失败」的调用方会再调 DeviceConfigurePrefs 并等待。
		if err := n.configure(c.Prefs); err != nil {
			_ = s.Close()
			delete(nodes, handle)
			ReleaseDevice(handle)
			return err
		}
	}
	return nil
}

// Stop 关闭节点，对应 TailscaleRuntime.stop。
func Stop() error { return DeviceStop(0) }

// DeviceStop 关闭指定句柄的节点。
//
// 不持全局锁做 Close：tsnet.Close 会等内部 goroutine 退出，而 watcher
// 等路径可能正需要 nodeFor，持锁关闭会死锁。
func DeviceStop(handle int32) error {
	n := nodeFor(handle)
	if n == nil {
		return nil
	}
	n.cancel()
	err := n.srv.Close()
	mu.Lock()
	if nodes[handle] == n {
		delete(nodes, handle)
	}
	mu.Unlock()
	// 设备关闭后 channel 不可复用，下次 Start 需要一套新的
	if handle == 0 {
		resetDevice()
	}
	ReleaseDevice(handle)
	return err
}

// Status 返回运行时状态 JSON，对应 TailscaleRuntime.statusJSON。
func Status() string { return DeviceStatus(0) }

// DeviceStatus 返回指定句柄的运行时状态 JSON。
func DeviceStatus(handle int32) string {
	mu.Lock()
	s := serverFor(handle)
	mu.Unlock()
	st := emptyStatus()
	if s == nil {
		return encode(st)
	}
	lc, err := s.LocalClient()
	if err != nil {
		st.Error = err.Error()
		return encode(st)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := lc.Status(ctx)
	if err != nil {
		st.Error = err.Error()
		return encode(st)
	}
	// 先更新观测值（peer 路由 / 当前 exit node），再拼状态。
	n := nodeFor(handle)
	if n != nil {
		n.observe(raw)
	}
	st = convert(raw)
	if n != nil {
		st.Prefs = n.prefsReport()
	}
	return encode(st)
}

// Logout 清除登录态，对应 TSMessageRouter 的 "logout" 消息。
func Logout() error {
	lc, err := currentClient()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return lc.Logout(ctx)
}

// LoginInteractive 触发交互式登录，控制面随后会在 Status 里给出 authURL。
func LoginInteractive() error {
	lc, err := currentClient()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return lc.StartLoginInteractive(ctx)
}

func currentClient() (*local.Client, error) { return clientFor(0) }

// clientFor 取指定句柄的本地客户端。
func clientFor(handle int32) (*local.Client, error) {
	mu.Lock()
	s := serverFor(handle)
	mu.Unlock()
	if s == nil {
		return nil, fmt.Errorf("tsbridge: not started")
	}
	return s.LocalClient()
}

// LogoutOn / LoginInteractiveOn 供多节点使用
func LogoutOn(handle int32) error {
	lc, err := clientFor(handle)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return lc.Logout(ctx)
}

func LoginInteractiveOn(handle int32) error {
	lc, err := clientFor(handle)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return lc.StartLoginInteractive(ctx)
}

func convert(raw *ipnstate.Status) runtimeStatus {
	st := emptyStatus()
	if raw == nil {
		return st
	}
	st.BackendState = raw.BackendState
	st.AuthURL = raw.AuthURL
	st.Tailnet = raw.MagicDNSSuffix
	for _, ip := range raw.TailscaleIPs {
		st.SelfIPs = append(st.SelfIPs, ip.String())
	}
	st.ExitNode = exitSnapshotOf(raw.ExitNodeStatus)
	st.PeerRoutes = peerPrimaryRoutes(raw)
	for _, p := range raw.Peer {
		if p == nil {
			continue
		}
		ip := ""
		if len(p.TailscaleIPs) > 0 {
			ip = p.TailscaleIPs[0].String()
		}
		name := strings.TrimSuffix(p.DNSName, ".")
		if name == "" {
			name = p.HostName
		}
		st.Peers = append(st.Peers, peer{
			Name:   name,
			IP:     ip,
			Online: p.Online,
			Direct: p.CurAddr != "" && p.Relay == "",
			OS:     p.OS,
			Relay:  p.Relay,
			ExitNodeOption: p.ExitNodeOption,
		})
		st.RxBytes += p.RxBytes
		st.TxBytes += p.TxBytes
	}
	return st
}
