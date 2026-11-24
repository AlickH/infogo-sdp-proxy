package tsbridge

// WireGuard 引擎的导出入口。与 tailscale 引擎同包，
// 由同一个 gomobile bind 产出一个 framework —— 否则两个 framework
// 各自的 cgo 运行时会产生 __cgo_topofstack / crosscall2 等重复符号。
//
// 只暴露 gobind 能绑定的类型（string / []byte / error）。

import (
	"fmt"
	"time"
	"strconv"
	"log"
	"net"
	"strings"
	"sync"

	awgdevice "github.com/metacubex/amneziawg-go/device"
	"github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
)

var (
	wgMu sync.Mutex
	// 按句柄索引的 wireguard-go 设备。句柄 0 = 默认实例（旧 API 用它）。
	wgDevs    = map[int32]*awgdevice.Device{}
	wgVersion = "0.0.2"
)

// WgStart 用 UAPI 配置启动 WireGuard 设备。
//
// 注意：密钥是 **hex** 编码，不是 wg-quick 里的 base64。
//
//	private_key=<hex>
//	listen_port=0
//	public_key=<hex>
//	allowed_ip=10.0.0.0/24
//	endpoint=host:port
//	persistent_keepalive_interval=25
func WgStart(uapi string) error { return WgStartOn(0, uapi) }

// WgStartOn 用 UAPI 配置启动指定句柄的 WireGuard 设备。
func WgStartOn(handle int32, uapi string) error {
	wgMu.Lock()
	defer wgMu.Unlock()

	if old := wgDevs[handle]; old != nil {
		old.Close()
		delete(wgDevs, handle)
	}
	if handle == 0 {
		wgResetDevice()
	}

	// 句柄 0 是默认实例，按需创建（其余句柄必须由 WgNewDevice 预先创建）。
	var d *wgPacketDevice
	if handle == 0 {
		d = wgGetDevice()
	} else {
		d = wgDeviceFor(handle)
	}
	if d == nil {
		return fmt.Errorf("tsbridge/wg: no such device %d", handle)
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) { wgLogf("[wg] "+format, args...) },
		Errorf:   func(format string, args ...any) { wgLogf("[wg] ERROR "+format, args...) },
	}

	// WARP 的 reserved 从 UAPI 里摘出来，交给自定义 bind 改写握手包头。
	uapi, reserved, hasReserved := wgExtractReserved(uapi)

	resolved, err := wgResolveEndpoints(uapi)
	if err != nil {
		return err
	}

	// 用 amneziawg-go 的 device：建在同一个 wireguard-go 之上，接口一致，
	// 但 UAPI 多了 AmneziaWG 的混淆参数（jc/jmin/jmax/s1/s2/h1..h4）。
	// 不配这些参数时行为与标准 WireGuard 相同。
	var bind conn.Bind = conn.NewStdNetBind()
	if hasReserved {
		// 标准服务端要求这三位恒为 0，只在显式配了 reserved 时才改写
		wgLogf("[wg] reserved bind 已启用: %d,%d,%d", reserved[0], reserved[1], reserved[2])
		bind = &wgReservedBind{Bind: bind, reserved: reserved}
	}
	newDev := awgdevice.NewDevice(d, bind, logger, 0)
	if err := newDev.IpcSet(resolved); err != nil {
		newDev.Close()
		return fmt.Errorf("tsbridge/wg: IpcSet 失败: %w", err)
	}
	// AmneziaWG 的 s1-s4/h1-h4 等参数在 IpcSet 里才生效；必须等它成功后再
	// 投递上线事件（否则设备在参数生效前 Up，首个传输包 padding 为 0）。
	d.markUp()
	newDev.Up()
	// TUN reader 的第一轮循环在 IpcSet 之前就已经取好 offset 并阻塞在 Read；
	// 投递一个无效 IP 包把它推进到下一轮，重新加载 s4 传输填充。
	// 不这样做首个传输包会按 s4=0 落位（见 primeTUNReader 注释）。
	d.primeTUNReader()
	wgDevs[handle] = newDev
	wgLogf("[wg] 设备已启动 handle=%d", handle)
	return nil
}

// WgStop 关闭设备并丢弃内存队列。
func WgStop() error { return WgStopOn(0) }

// WgStopOn 关闭指定句柄的设备。
func WgStopOn(handle int32) error {
	wgMu.Lock()
	defer wgMu.Unlock()
	if d := wgDevs[handle]; d != nil {
		d.Close()
		delete(wgDevs, handle)
	}
	if handle == 0 {
		wgResetDevice()
	}
	wgReleaseDevice(handle)
	wgLogf("[wg] 设备已停止 handle=%d", handle)
	return nil
}

// WgStatus 返回 wireguard-go 的运行时配置（UAPI 格式）。
// 其中 last_handshake_time_sec / rx_bytes / tx_bytes 可用于判断连通性。
func WgStatus() string { return WgStatusOn(0) }

// WgStatusOn 返回指定句柄设备的运行时配置。
func WgStatusOn(handle int32) string {
	wgMu.Lock()
	d := wgDevs[handle]
	wgMu.Unlock()
	if d == nil {
		return ""
	}
	s, err := d.IpcGet()
	if err != nil {
		return ""
	}
	return s
}

func WgVersion() string { return wgVersion }

// WgProbeHandshake 触发一次握手并测量往返耗时（毫秒）。
//
// 返回 -1 表示测不了（设备未启动 / 超时内没握上手）。
//
// 原理：WireGuard 的握手是唯一带明确往返的协议动作。做法是
//   1. 记下当前 last_handshake_time
//   2. 往隧道里塞一个包——有数据待发时 wireguard-go 会发起握手
//   3. 轮询 last_handshake_time，一变化就说明握手完成
//
// 局限（与 Surge 的 Native RTT probe 相同）：只代表对端可达性与
// 握手往返，不代表路由、DNS、出网是否正常。
//
// 注意：会话仍在有效期内时 WireGuard **不会**重握手（约 180 秒才换
// 密钥），此时本函数测不到新值，返回 -1。调用方应把它当作"暂时测不了"
// 而不是"节点挂了"。
func WgProbeHandshake(handle int32, timeoutMS int32) int64 {
	before := wgHandshakeNano(handle)
	if before < 0 {
		return -1
	}

	// 塞一个包促使 wireguard-go 发起握手。包内容无关紧要——
	// 只要有数据排队，它就会走握手流程。
	if !wgKick(handle) {
		return -1
	}

	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	deadline := time.Now().Add(timeout)
	start := time.Now()
	for time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		now := wgHandshakeNano(handle)
		if now > before {
			return time.Since(start).Milliseconds()
		}
	}
	return -1
}

// wgHandshakeNano 取最近一次握手的时间戳（纳秒）。-1 表示设备不存在。
func wgHandshakeNano(handle int32) int64 {
	status := WgStatusOn(handle)
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "last_handshake_time_sec=") {
			continue
		}
		sec, err := strconv.ParseInt(strings.TrimPrefix(line, "last_handshake_time_sec="), 10, 64)
		if err != nil || sec == 0 {
			return 0
		}
		return sec * 1_000_000_000
	}
	return -1
}

// wgKick 促使 wireguard-go 发起一次新的握手。
//
// **为什么前面几种做法都不行**：
//   - 塞数据包：只在「当前没有有效会话」时才握手，会话有效期内无效
//   - 重放整份 UAPI：peer 已存在时 peer.created 为 false，
//     handlePostConfig 里的 SendKeepalive 不会执行
//
// **做法**：用 UAPI 的 `remove=true` 把 peer 删掉，再重新添加。
// 这样 peer.created 变成 true，handlePostConfig 会依次执行
// peer.Start() 与 SendKeepalive()——保活包走握手流程，新握手由此触发。
// 这正是 Surge 文档里 "forces a handshake" 的实际含义。
//
// 代价：peer 的会话被重置。所以只在探测时做，频率由上层控制（20 秒
// 一次太频繁，实际由 LatencyStore 的过期时间决定是否值得探测）。
func wgKick(handle int32) bool {
	wgMu.Lock()
	d := wgDevs[handle]
	wgMu.Unlock()
	if d == nil {
		return false
	}
	uapi, err := d.IpcGet()
	if err != nil || uapi == "" {
		return false
	}

	// 从配置里取出 public_key，构造两条最小指令：
	//   1) 选中该 peer 并删除
	//   2) 重新设置 public_key，使 peer 被重建
	var pubKey string
	for _, line := range strings.Split(uapi, "\n") {
		if strings.HasPrefix(line, "public_key=") {
			pubKey = strings.TrimSpace(strings.TrimPrefix(line, "public_key="))
			break
		}
	}
	if pubKey == "" {
		return false
	}

	// 删除：remove=true 作用于「当前选中的 peer」
	if err := d.IpcSet("public_key=" + pubKey + "\nremove=true\n\n"); err != nil {
		return false
	}
	// 重建：把原配置重新灌进去（其中包含 public_key 与 endpoint 等）
	if err := d.IpcSet(uapi); err != nil {
		return false
	}
	return true
}

// WgNewDevice 创建一个独立的 WireGuard 实例并返回句柄（>=1）。
func WgNewDevice() int32 { return wgNewDevice() }

// wgResolveEndpoints 把 UAPI 里 `endpoint=域名:端口` 的域名预先解析成 IP。
//
// wireguard-go 的 StdNetBind.ParseEndpoint 内部是 netip.ParseAddrPort，
// **只接受 IP 字面量**，传域名会报
// `ParseAddr("663407.xyz"): IPv4 field has value >255`。
// WireGuardKit 原本在 Swift 侧用 getaddrinfo 做了这件事，换到内存桥接后要补上。
func wgResolveEndpoints(uapi string) (string, error) {
	lines := strings.Split(uapi, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "endpoint=") {
			continue
		}
		hostPort := strings.TrimPrefix(line, "endpoint=")
		host, port, err := net.SplitHostPort(hostPort)
		if err != nil || net.ParseIP(host) != nil {
			continue
		}
		ips, err := net.LookupIP(host)
		if err != nil {
			return "", fmt.Errorf("tsbridge/wg: 解析 endpoint %q 失败: %w", host, err)
		}
		var chosen net.IP
		for _, ip := range ips {
			if ip.To4() != nil {
				chosen = ip
				break
			}
		}
		if chosen == nil && len(ips) > 0 {
			chosen = ips[0]
		}
		if chosen == nil {
			return "", fmt.Errorf("tsbridge/wg: endpoint %q 没有解析结果", host)
		}
		lines[i] = "endpoint=" + net.JoinHostPort(chosen.String(), port)
		wgLogf("[wg] endpoint %s → %s", hostPort, lines[i])
	}
	return strings.Join(lines, "\n"), nil
}

// WireGuard 的日志缓冲区。
//
// gobind 无法绑定 func 参数，而 stderr 在 NetworkExtension 里完全不可见
// （扩展进程的 stderr 没有任何接收方）。把日志留在内存里，由 Swift 侧
// 定期取走写进诊断文件，否则 WireGuard 握手失败的真正原因永远看不到。
var (
	wgLogMu    sync.Mutex
	wgLogLines []string
)

const wgLogLimit = 400

// gobind 无法绑定 func 参数，日志写 stderr 的同时进内存缓冲。
func wgLogf(format string, args ...any) {
	line := fmt.Sprintf("[tsbridge/wg] "+format, args...)
	log.Print(line)

	wgLogMu.Lock()
	defer wgLogMu.Unlock()
	wgLogLines = append(wgLogLines, line)
	if len(wgLogLines) > wgLogLimit {
		wgLogLines = wgLogLines[len(wgLogLines)-wgLogLimit:]
	}
}

// WgDrainLog 取出自上次调用以来累积的日志（取走即清空）。
func WgDrainLog() string {
	wgLogMu.Lock()
	defer wgLogMu.Unlock()
	if len(wgLogLines) == 0 {
		return ""
	}
	out := strings.Join(wgLogLines, "\n")
	wgLogLines = wgLogLines[:0]
	return out
}

// ---- WARP reserved ----

// wgReservedBind 改写每个出站包的 1..3 字节。
//
// WireGuard 报文头是 4 字节小端类型字段，协议规定后三字节恒为 0。
// Cloudflare WARP 把这三字节挪作客户端标识，边缘据此识别是哪个 WARP
// 注册；不带上就会被拒握手。标准服务端则要求它们为 0，所以只在用户
// 显式配了 reserved 时才启用。
type wgReservedBind struct {
	conn.Bind
	reserved [3]byte
}

func (b *wgReservedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.Bind.Open(port)
	if err != nil {
		return nil, actualPort, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		orig := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := orig(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] > 3 && len(packets[j]) > 3 {
					packets[j][1] = 0
					packets[j][2] = 0
					packets[j][3] = 0
				}
			}
			return n, err
		}
	}
	return wrapped, actualPort, nil
}

func (b *wgReservedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, pkt := range bufs {
		if len(pkt) > 3 {
			pkt[1] = b.reserved[0]
			pkt[2] = b.reserved[1]
			pkt[3] = b.reserved[2]
		}
	}
	return b.Bind.Send(bufs, ep)
}

// wgExtractReserved 从 UAPI 文本里摘出 `reserved=1,2,3` 这一行。
// wireguard-go 的 IpcSet 不认识这个键，留在里面会直接报错。
func wgExtractReserved(uapi string) (string, [3]byte, bool) {
	var zero [3]byte
	var kept []string
	var out [3]byte
	found := false
	for _, line := range strings.Split(uapi, "\n") {
		if !strings.HasPrefix(line, "reserved=") {
			kept = append(kept, line)
			continue
		}
		raw := strings.TrimPrefix(line, "reserved=")
		parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' })
		if len(parts) != 3 {
			continue
		}
		ok := true
		for i, p := range parts {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || n < 0 || n > 255 {
				ok = false
				break
			}
			out[i] = byte(n)
		}
		if ok {
			found = true
		}
	}
	if !found {
		return uapi, zero, false
	}
	return strings.Join(kept, "\n"), out, true
}
