package tsbridge

// Hysteria2 原生实现。
//
// 用官方 apernet/hysteria 的 Go 客户端库（MIT），而不是 mihomo：
//   - 支持 QUIC / 0-RTT / Brutal（库内）/ Salamander 混淆；
//   - 与 Tailscale/ZeroTier 共用同一个 Go runtime；
//   - mihomo 仍然保留给尚未迁移的协议，但 hysteria2 不再走它。
//
// 生命周期：Hy2New 只解析/保存配置；首次 Hy2Dial/Hy2Test 才建立 QUIC
// 连接（认证），失败会重连一次。连接句柄复用 proxies.go 里的 conns 表，
// 因此 Swift 侧可以直接用 TsbridgeProxyRelay 搬运数据。

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/obfs"
	"github.com/apernet/hysteria/extras/v2/transport/udphop"
)

type hy2Config struct {
	Server       string
	Port         int
	Auth         string
	SNI          string
	Insecure     bool
	ObfsType     string
	ObfsPassword string
	GeckoMin     int
	GeckoMax     int
	UpBps        uint64
	DownBps      uint64
	Ports        string
	HopSeconds   int
}

type hy2Proxy struct {
	mu     sync.Mutex
	cfg    hy2Config
	client client.Client
}

type hy2ConnFactory struct {
	kind   string
	psk    []byte
	minPkt int
	maxPkt int
	hop    *udphop.UDPHopAddr
	hopMin time.Duration
	hopMax time.Duration
}

func (f *hy2ConnFactory) New(addr net.Addr) (net.PacketConn, error) {
	var conn net.PacketConn
	var err error
	if f.hop != nil {
		conn, err = udphop.NewUDPHopPacketConn(f.hop,
			udphop.HopIntervalConfig{Min: f.hopMin, Max: f.hopMax},
			func() (net.PacketConn, error) { return net.ListenUDP("udp", nil) })
	} else {
		conn, err = net.ListenUDP("udp", nil)
	}
	if err != nil {
		return nil, err
	}
	switch f.kind {
	case "salamander":
		wrapped, err := obfs.WrapPacketConnSalamander(conn, f.psk)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return wrapped, nil
	case "gecko":
		wrapped, err := obfs.WrapPacketConnGecko(conn, obfs.GeckoOptions{
			Password:      f.psk,
			MinPacketSize: f.minPkt,
			MaxPacketSize: f.maxPkt,
		})
		if err != nil {
			conn.Close()
			return nil, err
		}
		return wrapped, nil
	default:
		return conn, nil
	}
}

var (
	hy2Mu      sync.Mutex
	hy2Proxies = map[int32]*hy2Proxy{}
	hy2Next    int32 = 1
)

// Hy2New 解析 hysteria2 配置并返回句柄；不会发起网络连接。
func Hy2New(configJSON string) (int32, error) {
	var mapping map[string]any
	if err := json.Unmarshal([]byte(configJSON), &mapping); err != nil {
		return -1, fmt.Errorf("配置解析失败: %w", err)
	}
	cfg, err := parseHy2Config(mapping)
	if err != nil {
		return -1, err
	}

	hy2Mu.Lock()
	id := hy2Next
	hy2Next++
	hy2Proxies[id] = &hy2Proxy{cfg: cfg}
	hy2Mu.Unlock()
	wgLogf("[hy2] 创建 handle=%d server=%s:%d obfs=%v", id, cfg.Server, cfg.Port, cfg.ObfsPassword != "")
	return id, nil
}

// Hy2Close 关闭句柄及其 QUIC 连接。
func Hy2Close(handle int32) {
	hy2Mu.Lock()
	p := hy2Proxies[handle]
	delete(hy2Proxies, handle)
	hy2Mu.Unlock()
	if p != nil {
		p.reset()
	}
}

// Hy2Dial 通过 hysteria2 建立到 host:port 的 TCP 连接，返回 conn 句柄。
// 失败返回 -1（与 ProxyDial 一致，Swift 侧用返回值判断）。
func Hy2Dial(handle int32, host string, port int32, timeoutMS int32) int32 {
	p := lookupHy2(handle)
	if p == nil {
		wgLogf("[hy2] 句柄 %d 不存在", handle)
		return -1
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	type dialResult struct {
		conn net.Conn
		err  error
	}
	done := make(chan struct{})
	ch := make(chan dialResult, 1)
	go func() {
		conn, err := p.dial(target)
		select {
		case ch <- dialResult{conn: conn, err: err}:
		case <-done:
			if conn != nil {
				conn.Close()
			}
		}
	}()

	var result dialResult
	select {
	case result = <-ch:
	case <-time.After(timeout):
		close(done)
		wgLogf("[hy2] 连接 %s 超时", target)
		return -1
	}
	close(done)
	if result.err != nil {
		wgLogf("[hy2] 连接 %s 失败: %v", target, result.err)
		return -1
	}

	connMu.Lock()
	id := connNext
	connNext++
	conns[id] = result.conn
	connClosed[id] = false
	connMu.Unlock()
	wgLogf("[hy2] 连接 %s handle=%d conn=%d", target, handle, id)
	return id
}

// Hy2Test 通过 hysteria2 连接目标并返回耗时（毫秒）；失败返回 -1。
func Hy2Test(handle int32, host string, port int32, timeoutMS int32) int64 {
	start := time.Now()
	id := Hy2Dial(handle, host, port, timeoutMS)
	if id < 0 {
		return -1
	}
	ConnClose(id)
	return time.Since(start).Milliseconds()
}

func lookupHy2(handle int32) *hy2Proxy {
	hy2Mu.Lock()
	defer hy2Mu.Unlock()
	return hy2Proxies[handle]
}

func (p *hy2Proxy) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client != nil {
		_ = p.client.Close()
		p.client = nil
	}
}

func (p *hy2Proxy) dial(target string) (net.Conn, error) {
	c, err := p.ensureClient()
	if err != nil {
		return nil, err
	}
	conn, err := c.TCP(target)
	if err != nil {
		// 连接可能已失效（服务器重启/NAT 超时）：重连一次。
		p.reset()
		c, err = p.ensureClient()
		if err != nil {
			return nil, err
		}
		conn, err = c.TCP(target)
	}
	return conn, err
}

func (p *hy2Proxy) ensureClient() (client.Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client != nil {
		return p.client, nil
	}
	var serverAddr net.Addr
	var hopAddr *udphop.UDPHopAddr
	if p.cfg.Ports != "" {
		var err error
		hopAddr, err = udphop.ResolveUDPHopAddr(
			net.JoinHostPort(p.cfg.Server, p.cfg.Ports))
		if err != nil {
			return nil, fmt.Errorf("端口跳跃地址无效: %w", err)
		}
		serverAddr = hopAddr
	} else {
		addr, err := net.ResolveUDPAddr("udp",
			net.JoinHostPort(p.cfg.Server, strconv.Itoa(p.cfg.Port)))
		if err != nil {
			return nil, fmt.Errorf("服务器地址无效: %w", err)
		}
		serverAddr = addr
	}
	cfg := &client.Config{
		ServerAddr: serverAddr,
		Auth:       p.cfg.Auth,
		TLSConfig: client.TLSConfig{
			ServerName:         p.cfg.SNI,
			InsecureSkipVerify: p.cfg.Insecure,
		},
		BandwidthConfig: client.BandwidthConfig{
			MaxTx: p.cfg.UpBps,
			MaxRx: p.cfg.DownBps,
		},
	}
	if p.cfg.ObfsPassword != "" || hopAddr != nil {
		kind := p.cfg.ObfsType
		if kind == "" && p.cfg.ObfsPassword != "" {
			kind = "salamander"
		}
		hopSeconds := p.cfg.HopSeconds
		if hopSeconds <= 0 {
			hopSeconds = 30
		}
		factory := &hy2ConnFactory{
			kind: kind, psk: []byte(p.cfg.ObfsPassword),
			minPkt: p.cfg.GeckoMin, maxPkt: p.cfg.GeckoMax,
			hop: hopAddr,
		}
		if hopAddr != nil {
			factory.hopMin = time.Duration(hopSeconds) * time.Second
			factory.hopMax = factory.hopMin
		}
		cfg.ConnFactory = factory
	}
	c, info, err := client.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 连接失败: %w", err)
	}
	p.client = c
	wgLogf("[hy2] 已连接 %s:%d udp=%v", p.cfg.Server, p.cfg.Port, info.UDPEnabled)
	return c, nil
}

func parseHy2Config(m map[string]any) (hy2Config, error) {
	cfg := hy2Config{
		Server:       stringField(m, "server"),
		Port:         intField(m, "port"),
		Auth:         firstString(m, "password", "auth"),
		SNI:          stringField(m, "sni"),
		Insecure:     boolField(m, "skip-cert-verify", "insecure"),
		ObfsType:     strings.ToLower(stringField(m, "obfs")),
		ObfsPassword: stringField(m, "obfs-password"),
		GeckoMin:     intField(m, "obfs-min-packet-size"),
		GeckoMax:     intField(m, "obfs-max-packet-size"),
		UpBps:        bandwidthField(m, "up"),
		DownBps:      bandwidthField(m, "down"),
		Ports:        stringField(m, "ports"),
		HopSeconds:   intField(m, "hop-interval"),
	}
	if cfg.Server == "" {
		return cfg, fmt.Errorf("hysteria2 缺少 server")
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return cfg, fmt.Errorf("hysteria2 端口无效")
	}
	if cfg.SNI == "" {
		cfg.SNI = cfg.Server
	}
	switch cfg.ObfsType {
	case "", "salamander", "gecko":
	default:
		return cfg, fmt.Errorf("不支持的 hysteria2 混淆: %s", cfg.ObfsType)
	}
	if cfg.ObfsType != "" && cfg.ObfsPassword == "" {
		return cfg, fmt.Errorf("hysteria2 %s 缺少 obfs-password", cfg.ObfsType)
	}
	return cfg, nil
}

func stringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return strings.TrimSpace(s)
			}
			if v != nil {
				return strings.TrimSpace(fmt.Sprint(v))
			}
		}
	}
	return ""
}

func firstString(m map[string]any, keys ...string) string {
	return stringField(m, keys...)
}

// stringListField 读字符串数组；gomobile 传入的 JSON 数组是 []any，
// 配置文件里也可能写成逗号分隔的字符串。
func stringListField(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch value := v.(type) {
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return value
	case string:
		var out []string
		for _, part := range strings.Split(value, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	}
	return nil
}

func intField(m map[string]any, key string) int {
	v, ok := m[key]
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(n))
		return i
	}
	return 0
}

// bandwidthField 把 mihomo 的 up/down（Mbps 数值）或官方写法（"100 Mbps" /
// "12.5 MB/s"）换算成 bytes/s。无值/无法解析返回 0（交给库内 CC）。
func bandwidthField(m map[string]any, key string) uint64 {
	v, ok := m[key]
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case float64:
		if n <= 0 {
			return 0
		}
		return uint64(n * 125000) // Mbps -> bytes/s
	case int:
		if n <= 0 {
			return 0
		}
		return uint64(n) * 125000
	case string:
		return parseBandwidthString(strings.TrimSpace(n))
	}
	return 0
}

func parseBandwidthString(raw string) uint64 {
	if raw == "" {
		return 0
	}
	fields := strings.Fields(strings.ToLower(raw))
	if len(fields) == 0 {
		return 0
	}
	value, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || value <= 0 {
		return 0
	}
	unit := ""
	if len(fields) > 1 {
		unit = fields[1]
	}
	// 纯数字沿用 mihomo 的 Mbps 语义；带单位按比特/字节换算。
	switch {
	case unit == "":
		return uint64(value * 125000)
	case strings.HasPrefix(unit, "mb/s") || unit == "mB/s":
		return uint64(value * 1_000_000)
	case strings.HasPrefix(unit, "kb/s"):
		return uint64(value * 1_000)
	case strings.HasPrefix(unit, "gb/s"):
		return uint64(value * 1_000_000_000)
	case strings.HasPrefix(unit, "mbps") || strings.HasPrefix(unit, "mbit"):
		return uint64(value * 125000)
	case strings.HasPrefix(unit, "kbps") || strings.HasPrefix(unit, "kbit"):
		return uint64(value * 125)
	case strings.HasPrefix(unit, "gbps") || strings.HasPrefix(unit, "gbit"):
		return uint64(value * 125_000_000)
	case strings.HasPrefix(unit, "bps") || strings.HasPrefix(unit, "bit"):
		return uint64(value / 8)
	default:
		return uint64(value * 125000)
	}
}

func boolField(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			continue
		}
		switch b := v.(type) {
		case bool:
			return b
		case string:
			return strings.EqualFold(strings.TrimSpace(b), "true") || b == "1"
		}
	}
	return false
}

// MARK: - UDP（QUIC datagram）

var (
	hy2UDPMu   sync.Mutex
	hy2UDPs    = map[int32]client.HyUDPConn{}
	hy2UDPNext int32 = 1
)

// Hy2UDPNew 为句柄创建一个 Hysteria2 UDP 会话（QUIC datagram）。
func Hy2UDPNew(handle int32) (int32, error) {
	p := lookupHy2(handle)
	if p == nil {
		return -1, fmt.Errorf("hysteria2 句柄 %d 不存在", handle)
	}
	c, err := p.ensureClient()
	if err != nil {
		return -1, err
	}
	conn, err := c.UDP()
	if err != nil {
		return -1, fmt.Errorf("hysteria2 UDP 会话失败: %w", err)
	}
	hy2UDPMu.Lock()
	id := hy2UDPNext
	hy2UDPNext++
	hy2UDPs[id] = conn
	hy2UDPMu.Unlock()
	wgLogf("[hy2] UDP 会话 handle=%d udp=%d", handle, id)
	return id, nil
}

// Hy2UDPSend 发送一个 UDP 载荷到 host:port。
func Hy2UDPSend(udp int32, host string, port int32, payload []byte) error {
	hy2UDPMu.Lock()
	conn := hy2UDPs[udp]
	hy2UDPMu.Unlock()
	if conn == nil {
		return fmt.Errorf("hysteria2 UDP 会话 %d 不存在", udp)
	}
	return conn.Send(payload, net.JoinHostPort(host, strconv.Itoa(int(port))))
}

// Hy2UDPRead 阻塞读取一个 UDP 响应；返回 JSON：
// {"data":"<base64>","addr":"host:port"}（失败返回空串）。
// 用 JSON 是因为 gomobile 只稳定支持「单返回值 + error」。
func Hy2UDPRead(udp int32) (string, error) {
	hy2UDPMu.Lock()
	conn := hy2UDPs[udp]
	hy2UDPMu.Unlock()
	if conn == nil {
		return "", fmt.Errorf("hysteria2 UDP 会话 %d 不存在", udp)
	}
	payload, addr, err := conn.Receive()
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(map[string]string{
		"data": base64.StdEncoding.EncodeToString(payload),
		"addr": addr,
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// Hy2UDPClose 关闭一个 UDP 会话。
func Hy2UDPClose(udp int32) {
	hy2UDPMu.Lock()
	conn := hy2UDPs[udp]
	delete(hy2UDPs, udp)
	hy2UDPMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}
