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

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

var (
	wgMu sync.Mutex
	// 按句柄索引的 wireguard-go 设备。句柄 0 = 默认实例（旧 API 用它）。
	wgDevs    = map[int32]*device.Device{}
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

	d := wgDeviceFor(handle)
	if d == nil {
		return fmt.Errorf("tsbridge/wg: no such device %d", handle)
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) { wgLogf("[wg] "+format, args...) },
		Errorf:   func(format string, args ...any) { wgLogf("[wg] ERROR "+format, args...) },
	}

	resolved, err := wgResolveEndpoints(uapi)
	if err != nil {
		return err
	}
	newDev := device.NewDevice(d, conn.NewStdNetBind(), logger)
	if err := newDev.IpcSet(resolved); err != nil {
		newDev.Close()
		return fmt.Errorf("tsbridge/wg: IpcSet 失败: %w", err)
	}
	newDev.Up()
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
