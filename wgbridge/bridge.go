package wgbridge

// 导出给 Swift 的入口。对标 tsbridge/bridge.go 的设计：
// 只暴露 gobind 能绑定的类型（string / []byte / error）。

import (
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"

	awgdevice "github.com/metacubex/amneziawg-go/device"
	"github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
)

var (
	mu sync.Mutex
	// 按句柄索引的 wireguard-go 设备。句柄 0 = 默认实例，
	// 保持旧的无参 API 行为不变；其它句柄对应独立节点。
	devs    = map[int32]*awgdevice.Device{}
	version = "0.0.1"
)

// devFor 取指定句柄的设备（调用方需持有 mu）
func devFor(handle int32) *awgdevice.Device { return devs[handle] }

// Start 用 UAPI 配置启动 WireGuard 设备。
//
// uapi 格式（与 wgTurnOn 的 settings 完全一致）。
// 注意：密钥是 **hex** 编码，不是 wg-quick 里的 base64。
//
//	private_key=<hex>
//	listen_port=0
//	public_key=<hex>
//	allowed_ip=10.0.0.0/24
//	endpoint=host:port
//	persistent_keepalive_interval=25
func Start(uapi string) error { return DeviceStart(0, uapi) }

// DeviceStart 用 UAPI 配置启动指定句柄的 WireGuard 设备。
func DeviceStart(handle int32, uapi string) error {
	mu.Lock()
	defer mu.Unlock()

	if old := devFor(handle); old != nil {
		old.Close()
		delete(devs, handle)
	}
	if handle == 0 {
		resetDevice()
	}

	d := deviceFor(handle)
	if d == nil {
		return fmt.Errorf("wgbridge: no such device %d", handle)
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			logf("[wg] "+format, args...)
		},
		Errorf: func(format string, args ...any) {
			logf("[wg] ERROR "+format, args...)
		},
	}

	// WARP 的 reserved：从 UAPI 里摘出来（wireguard-go 的 IpcSet 不认识
	// 这个键，留在里面会直接报错），交给自定义 bind 改写握手包头。
	uapi, reserved, hasReserved := extractReserved(uapi)

	uapi, err := resolveEndpoints(uapi)
	if err != nil {
		return err
	}
	// 用 amneziawg-go 的 device：它建在同一个 wireguard-go 之上，
	// 接口完全一致，但 UAPI 多了 AmneziaWG 的混淆参数
	// （jc / jmin / jmax / s1 / s2 / h1..h4）。不带这些参数时行为与
	// 标准 WireGuard 相同。
	//
	// workers 传 0 表示按 CPU 数自动决定。
	var bind conn.Bind = conn.NewStdNetBind()
	if hasReserved {
		// 只有显式配了 reserved 才包装：标准 WireGuard 服务端要求这三位
		// 恒为 0，改写会让它拒绝握手。
		logf("[wg] reserved bind 已启用: %d,%d,%d", reserved[0], reserved[1], reserved[2])
		bind = &reservedBind{Bind: bind, reserved: reserved}
	}
	newDev := awgdevice.NewDevice(d, bind, logger, 0)
	if err := newDev.IpcSet(uapi); err != nil {
		newDev.Close()
		return fmt.Errorf("wgbridge: IpcSet 失败: %w", err)
	}
	newDev.Up()
	devs[handle] = newDev
	logf("[wg] 设备已启动")
	return nil
}

// resolveEndpoints 把 UAPI 里 `endpoint=域名:端口` 的域名预先解析成 IP。
//
// wireguard-go 的 StdNetBind.ParseEndpoint 内部是 netip.ParseAddrPort，
// **只接受 IP 字面量**，传域名会报
//
//	`ParseAddr("663407.xyz"): IPv4 field has value >255`。
//
// 原来的 WireGuardKit 是在 Swift 侧用 DNSResolver 先解析好再拼 UAPI 的，
// 换到 wgbridge 之后这步没人做，所以在这里补上等价逻辑。
//
// 优先选 IPv4（当前 WG 配置都是 IPv4 endpoint）。
// 局限：不会像 WireGuardKit 那样在网络切换时重新解析 DDNS，后续可加定时重解析。
func resolveEndpoints(uapi string) (string, error) {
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
			return "", fmt.Errorf("wgbridge: 解析 endpoint %q 失败: %w", host, err)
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
			return "", fmt.Errorf("wgbridge: endpoint %q 没有解析结果", host)
		}
		lines[i] = "endpoint=" + net.JoinHostPort(chosen.String(), port)
		logf("[wg] endpoint %s → %s", hostPort, lines[i])
	}
	return strings.Join(lines, "\n"), nil
}

// Stop 关闭设备并丢弃内存队列。
func Stop() error { return DeviceStop(0) }

// DeviceStop 关闭指定句柄的设备并丢弃内存队列。
func DeviceStop(handle int32) error {
	mu.Lock()
	defer mu.Unlock()
	if d := devFor(handle); d != nil {
		d.Close()
		delete(devs, handle)
	}
	if handle == 0 {
		resetDevice()
	}
	ReleaseDevice(handle)
	logf("[wg] 设备已停止 handle=%d", handle)
	return nil
}

// Status 返回 wireguard-go 的运行时配置（UAPI 格式）。
// 其中 last_handshake_time_sec / rx_bytes / tx_bytes 可用于判断连通性。
func Status() string { return DeviceStatus(0) }

// DeviceStatus 返回指定句柄设备的运行时配置（UAPI 格式）。
func DeviceStatus(handle int32) string {
	mu.Lock()
	d := devFor(handle)
	mu.Unlock()
	if d == nil {
		return ""
	}
	s, err := d.IpcGet()
	if err != nil {
		return ""
	}
	return s
}

// Version 返回桥接层版本，用于启动时打日志确认链接成功。
func Version() string {
	return version
}

// 日志走标准 log（写到 stderr）。gobind 无法绑定 func 参数，
// 所以不做 Swift 侧注入；需要更细的日志时由 Swift 层自己记录。
func logf(format string, args ...any) {
	log.Printf("[wgbridge] "+format, args...)
}

// ---- WARP reserved ----

// reservedBind 改写每个出站包的 1..3 字节。
//
// WireGuard 报文头是 4 字节小端类型字段，协议规定后三字节恒为 0。
// Cloudflare WARP 把这三字节挪作客户端标识，边缘据此识别是哪个 WARP
// 注册；不带上就会被拒握手。标准服务端则要求它们为 0，所以只在用户
// 显式配了 reserved 时才启用。
type reservedBind struct {
	conn.Bind
	reserved [3]byte
}

func (b *reservedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, pkt := range bufs {
		if len(pkt) > 3 {
			pkt[1] = b.reserved[0]
			pkt[2] = b.reserved[1]
			pkt[3] = b.reserved[2]
		}
	}
	return b.Bind.Send(bufs, ep)
}

// extractReserved 从 UAPI 文本里摘出 `reserved=1,2,3` 这一行。
func extractReserved(uapi string) (string, [3]byte, bool) {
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
	_ = zero
	if !found {
		return uapi, zero, false
	}
	return strings.Join(kept, "\n"), out, true
}
