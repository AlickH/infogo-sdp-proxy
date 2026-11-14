package wgbridge

// 本文件实现「内存 tun 设备」：让 wireguard-go 不依赖真实 utun 文件描述符。
//
// 为什么需要它：
//   - wireguard-go 官方入口 `wgTurnOn(settings, tun_fd)` 只接受**真实 utun fd**，
//     WireGuardAdapter 甚至是靠扫描 fd 0~1024 找 com.apple.net.utun_control 来定位的。
//   - 想把 WireGuard 并进「一个系统扩展 + 一个 packet flow + 内部分类器」的架构，
//     就必须能像 hev / tsnet 那样，用内存队列把裸 IP 包喂给引擎。
//
// 参考：同仓库 tsbridge/packetdevice.go（tsnet 版本，接口是 Tailscale 的 fork），
// 这里用的是上游 github.com/metacubex/wireguard-go，tun.Device 的 Read 签名不同。

import (
	"errors"
	"io"
	"os"
	"sync"

	"github.com/metacubex/wireguard-go/tun"
)

const (
	packetQueueDepth = 512
	// 与 Swift 侧 NEPacketTunnelNetworkSettings.mtu 保持一致
	tunnelMTU = 1420
)

// packetDevice 实现 tun.Device，把 IP 包读写桥接到 Swift 侧的分类器。
// 非导出：tun.Device 的 Read 含切片参数、Events 返回 channel，gobind 无法绑定，
// 因此只通过 bridge.go 里的顶层函数暴露给 Swift。
type packetDevice struct {
	in     chan []byte // Swift → Go：待加密发送的包，供 Read 消费
	out    chan []byte // Go → Swift：已解密的包，供 ReadOutboundPacket 取出
	closed chan struct{}
	events chan tun.Event
	wmu    sync.Mutex
	once   sync.Once
}

// 多实例支持。
//
// 原先只有一个全局 device，意味着同一时刻只能跑一个 WireGuard 节点。
// 改成「句柄 → 设备」的注册表后，可以同时存在多个独立实例，
// Swift 侧每次操作都带上自己的句柄。
//
// 句柄 0 保留给「默认实例」，`getDevice()` 走的仍是它，
// 因此旧的无参 API（DeliverInboundPacket / ReadOutboundPacket）
// 行为完全不变，现有代码不需要改。
var (
	deviceMu  sync.Mutex
	globalDev *packetDevice
	devices   = map[int32]*packetDevice{}
	nextID    int32 = 1
)

func getDevice() *packetDevice {
	deviceMu.Lock()
	defer deviceMu.Unlock()
	if globalDev == nil {
		globalDev = newPacketDevice()
	}
	return globalDev
}

func resetDevice() {
	deviceMu.Lock()
	defer deviceMu.Unlock()
	globalDev = nil
}

// NewDevice 创建一个独立实例并返回句柄（>= 1）。
func NewDevice() int32 {
	deviceMu.Lock()
	defer deviceMu.Unlock()
	id := nextID
	nextID++
	devices[id] = newPacketDevice()
	return id
}

// deviceFor 按句柄取实例；句柄 0 表示默认实例。
func deviceFor(handle int32) *packetDevice {
	if handle == 0 {
		return getDevice()
	}
	deviceMu.Lock()
	defer deviceMu.Unlock()
	return devices[handle]
}

// ReleaseDevice 销毁实例，并让所有阻塞中的读操作立即返回。
func ReleaseDevice(handle int32) {
	if handle == 0 {
		resetDevice()
		return
	}
	deviceMu.Lock()
	d := devices[handle]
	delete(devices, handle)
	deviceMu.Unlock()
	if d != nil {
		_ = d.Close()
	}
}

func newPacketDevice() *packetDevice {
	d := &packetDevice{
		in:     make(chan []byte, packetQueueDepth),
		out:    make(chan []byte, packetQueueDepth),
		closed: make(chan struct{}),
		events: make(chan tun.Event, 1),
	}
	// wireguard-go 会等设备上线事件，否则不会开始收发
	d.events <- tun.EventUp
	return d
}

// Read 阻塞等待 Swift 投递的裸 IP 包（待加密）。
//
// metacubex 的 wireguard-go 用**批量接口**：一次可以要多个包。
// 这里仍按单包生产：拿到第一个就返回 n=1，剩余位置留给后续调用。
func (d *packetDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	// 先做一次非阻塞检查：Close 后 in 可能仍可写，select 会随机选中写入分支
	select {
	case <-d.closed:
		return 0, io.EOF
	default:
	}
	if len(bufs) == 0 {
		return 0, nil
	}

	var pkt []byte
	select {
	case <-d.closed:
		return 0, io.EOF
	case pkt = <-d.in:
	}

	n := copy(bufs[0][offset:], pkt)
	if n < len(pkt) {
		return 0, errors.New("wgbridge: read buffer too small")
	}
	sizes[0] = n
	return 1, nil
}

// Write 由 wireguard-go 的接收协程调用，必须线程安全。
//
// 批量接口：bufs 里可能有多个已解密的包，逐个投给 Swift 侧。
// 队列满时丢弃单包，绝不阻塞 wireguard-go 的接收协程。
func (d *packetDevice) Write(bufs [][]byte, offset int) (int, error) {
	d.wmu.Lock()
	defer d.wmu.Unlock()

	select {
	case <-d.closed:
		return 0, io.EOF
	default:
	}

	written := 0
	for _, buf := range bufs {
		pkt := append([]byte(nil), buf[offset:]...)
		if len(pkt) == 0 { continue }
		select {
		case d.out <- pkt:
			written++
		default:
			// 丢包
		}
	}
	return written, nil
}

func (d *packetDevice) File() *os.File           { return nil }
func (d *packetDevice) MTU() (int, error)        { return tunnelMTU, nil }
func (d *packetDevice) Name() (string, error)    { return "sdp-wireguard", nil }
func (d *packetDevice) Events() <-chan tun.Event { return d.events }

// BatchSize 是 wireguard-go 建议的单次批量上限。内存队列逐包消费，
// 给个适中值即可，过大会让单次阻塞等待更久。
func (d *packetDevice) BatchSize() int { return 32 }

func (d *packetDevice) Close() error {
	d.once.Do(func() {
		close(d.closed)
		close(d.events)
	})
	return nil
}

// ---- 导出的数据面 API ----
//
// 每个函数都有两个版本：旧的无参版操作默认实例（句柄 0），
// 新的带 handle 版操作指定实例。Swift 侧多节点时用后者。

// DeliverInboundPacket 把分类器交过来的裸 IP 包放进「待加密」队列（默认实例）。
func DeliverInboundPacket(pkt []byte) error { return DeviceDeliverInboundPacket(0, pkt) }

// DeviceDeliverInboundPacket 同上，操作指定句柄的实例。
func DeviceDeliverInboundPacket(handle int32, pkt []byte) error {
	d := deviceFor(handle)
	if d == nil {
		return errors.New("wgbridge: no such device")
	}
	select {
	case <-d.closed:
		return errors.New("wgbridge: device closed")
	default:
	}
	// 不再自己复制一遍。
	//
	// cgo 传进来的切片指向的是这次调用期间有效的 Go 内存，本函数会一直
	// 持有它直到 wireguard-go 加密完成，因此必须复制——但**一次就够**：
	// 下面的 append 是那次唯一必要的复制。原先的写法多复制了一次，
	// 每个包因此白白多一份内存搬运与分配。
	select {
	case d.in <- append([]byte(nil), pkt...):
		return nil
	case <-d.closed:
		return errors.New("wgbridge: device closed")
	default:
		return errors.New("wgbridge: inbound queue full")
	}
}

// ReadOutboundPacket 阻塞取出一个已解密的裸 IP 包（默认实例）；设备关闭后返回 nil。
func ReadOutboundPacket() []byte { return DeviceReadOutboundPacket(0) }

// DeviceReadOutboundPacket 同上，操作指定句柄的实例。
func DeviceReadOutboundPacket(handle int32) []byte {
	d := deviceFor(handle)
	if d == nil {
		return nil
	}
	select {
	case <-d.closed:
		return nil
	default:
	}
	select {
	case <-d.closed:
		return nil
	case pkt := <-d.out:
		return pkt
	}
}
