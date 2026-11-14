package tsbridge

// 本文件实现 WireGuard 的「内存 tun 设备」（与 tsnet 的设备同包共存）：让 wireguard-go 不依赖真实 utun 文件描述符。
//
// 为什么需要它：
//   - wireguard-go 官方入口 `wgTurnOn(settings, tun_fd)` 只接受**真实 utun fd**，
//     WireGuardAdapter 甚至是靠扫描 fd 0~1024 找 com.apple.net.utun_control 来定位的。
//   - 想把 WireGuard 并进「一个系统扩展 + 一个 packet flow + 内部分类器」的架构，
//     就必须能像 hev / tsnet 那样，用内存队列把裸 IP 包喂给引擎。
//
// 参考：同仓库 tsbridge/packetdevice.go（tsnet 版本，接口是 Tailscale 的 fork），
// 这里用 metacubex/wireguard-go 的 tun（批量接口），与 tsbridge 里 tsnet 那套分开。

import (
	"sync/atomic"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	wgTun "github.com/metacubex/wireguard-go/tun"
)

const (
	wgQueueDepth = 512
	// 与 Swift 侧 NEPacketTunnelNetworkSettings.mtu 保持一致
	wgTunnelMTU = 1420
)

// wgPacketDevice 实现 wgTun.Device，把 IP 包读写桥接到 Swift 侧的分类器。
// 非导出：wgTun.Device 的 Read 含切片参数、Events 返回 channel，gobind 无法绑定，
// 因此只通过 bridge.go 里的顶层函数暴露给 Swift。
type wgPacketDevice struct {
	in     chan []byte // Swift → Go：待加密发送的包，供 Read 消费
	out    chan []byte // Go → Swift：已解密的包，供 WgReadOutboundPacket 取出
	closed chan struct{}
	events chan wgTun.Event
	wmu    sync.Mutex
	once   sync.Once
}

var (
	wgDeviceMu  sync.Mutex
	wgGlobalDev *wgPacketDevice
)

// 多实例：句柄 0 = 默认实例（旧无参 API 用它），其它句柄对应独立节点。
var (
	wgDevices = map[int32]*wgPacketDevice{}
	wgNextID  int32 = 1
)

func wgGetDevice() *wgPacketDevice {
	wgDeviceMu.Lock()
	defer wgDeviceMu.Unlock()
	if wgGlobalDev == nil {
		wgGlobalDev = newWgPacketDevice()
	}
	return wgGlobalDev
}

func wgResetDevice() {
	wgDeviceMu.Lock()
	defer wgDeviceMu.Unlock()
	wgGlobalDev = nil
}

// wgNewDevice 创建独立实例并返回句柄。
func wgNewDevice() int32 {
	wgDeviceMu.Lock()
	defer wgDeviceMu.Unlock()
	id := wgNextID
	wgNextID++
	wgDevices[id] = newWgPacketDevice()
	return id
}

// wgDeviceFor 按句柄取设备；句柄 0 表示默认实例。
func wgDeviceFor(handle int32) *wgPacketDevice {
	if handle == 0 {
		return wgGetDevice()
	}
	wgDeviceMu.Lock()
	defer wgDeviceMu.Unlock()
	return wgDevices[handle]
}

// wgReleaseDevice 销毁并关闭指定句柄的设备。
func wgReleaseDevice(handle int32) {
	if handle == 0 {
		wgResetDevice()
		return
	}
	wgDeviceMu.Lock()
	d := wgDevices[handle]
	delete(wgDevices, handle)
	wgDeviceMu.Unlock()
	if d != nil {
		_ = d.Close()
	}
}

func newWgPacketDevice() *wgPacketDevice {
	d := &wgPacketDevice{
		in:     make(chan []byte, wgQueueDepth),
		out:    make(chan []byte, wgQueueDepth),
		closed: make(chan struct{}),
		events: make(chan wgTun.Event, 1),
	}
	// wireguard-go 会等设备上线事件，否则不会开始收发
	d.events <- wgTun.EventUp
	return d
}

// Read 阻塞等待 Swift 投递的一个裸 IP 包（待加密）。
// 当前 wireguard-go 的 tun.Device 是批量接口；BatchSize() 返回 1，
// 所以每次只会读写 bufs[0]。
func (d *wgPacketDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	// 先做一次非阻塞检查：Close 后 in 可能仍可写，select 会随机选中写入分支
	select {
	case <-d.closed:
		return 0, io.EOF
	default:
	}
	var pkt []byte
	select {
	case <-d.closed:
		return 0, io.EOF
	case pkt = <-d.in:
	}
	if len(bufs) == 0 || len(sizes) == 0 {
		return 0, errors.New("sdbridge: empty read buffers")
	}
	n := copy(bufs[0][offset:], pkt)
	sizes[0] = n
	return 1, nil
}

// Write 由 wireguard-go 的接收协程调用，必须线程安全。
func (d *wgPacketDevice) Write(bufs [][]byte, offset int) (int, error) {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	select {
	case <-d.closed:
		return 0, io.EOF
	default:
	}
	count := 0
	for _, buf := range bufs {
		pkt := append([]byte(nil), buf[offset:]...)
		if len(pkt) == 0 {
			continue
		}
		select {
		case d.out <- pkt:
			count++
			wgOutCount.Add(1)
		default:
			// 队列满：丢弃单包，不阻塞 wireguard-go 的接收协程
			wgOutDropped.Add(1)
		}
	}
	return count, nil
}

func (d *wgPacketDevice) File() *os.File             { return nil }
func (d *wgPacketDevice) MTU() (int, error)          { return wgTunnelMTU, nil }
func (d *wgPacketDevice) Name() (string, error)      { return "sdp-wireguard", nil }
func (d *wgPacketDevice) Events() <-chan wgTun.Event { return d.events }
func (d *wgPacketDevice) BatchSize() int             { return 1 }

func (d *wgPacketDevice) Close() error {
	d.once.Do(func() {
		close(d.closed)
		close(d.events)
	})
	return nil
}

// ---- 导出的数据面 API ----

// WgDeliverInboundPacket 把分类器交过来的裸 IP 包放进「待加密」队列。
func WgDeliverInboundPacket(pkt []byte) error { return WgDeliverInboundPacketOn(0, pkt) }

// WgDeliverInboundPacketOn 把裸 IP 包交给指定句柄的设备加密。
func WgDeliverInboundPacketOn(handle int32, pkt []byte) error {
	d := wgDeviceFor(handle)
	if d == nil {
		return fmt.Errorf("tsbridge/wg: no such device %d", handle)
	}
	select {
	case <-d.closed:
		return errors.New("sdbridge: device closed")
	default:
	}
	select {
	case d.in <- append([]byte(nil), pkt...):
		return nil
	case <-d.closed:
		return errors.New("sdbridge: device closed")
	default:
		return errors.New("sdbridge: inbound queue full")
	}
}

// 解密产出计数：Write 由 wireguard-go 收到并解密成功才会被调用，
// 用它区分「对端没回包」和「回了但写不回系统」。
var wgOutCount, wgOutDropped atomic.Int64

// WgDecryptedCount 已解密并投进 out 队列的包数（wireguard-go 解密成功才会累加）。
func WgDecryptedCount() int64 { return wgOutCount.Load() }

// WgDroppedCount out 队列满被丢弃的包数。
func WgDroppedCount() int64 { return wgOutDropped.Load() }

// WgReadOutboundPacket 阻塞取出一个已解密的裸 IP 包；设备关闭后返回 nil。
func WgReadOutboundPacket() []byte { return WgReadOutboundPacketOn(0) }

// WgReadOutboundPacketOn 阻塞取出指定句柄设备的一个已解密包。
func WgReadOutboundPacketOn(handle int32) []byte {
	d := wgDeviceFor(handle)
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
