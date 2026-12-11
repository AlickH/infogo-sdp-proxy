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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	wgTun "github.com/metacubex/wireguard-go/tun"
	tsTun "github.com/tailscale/wireguard-go/tun"
)

const (
	wgQueueDepth = 512
	// wgBatchSize 是内存 TUN 每轮最多交接的包数。
	//
	// wireguard-go 的 Device.BatchSize() = max(bind.BatchSize(), tun.BatchSize())。
	// 这里原来是 1：TUN reader 每轮只读一个包，每包一次 channel 接收 + 一次
	// 循环开销。批量后一轮把队列里已就绪的包一起交出去。
	wgBatchSize = 32
	// 与 Swift 侧 NEPacketTunnelNetworkSettings.mtu 保持一致
	wgTunnelMTU = 1420
)

// wgPacketDevice 实现 wgTun.Device，把 IP 包读写桥接到 Swift 侧的分类器。
// 非导出：wgTun.Device 的 Read 含切片参数、Events 返回 channel，gobind 无法绑定，
// 因此只通过 bridge.go 里的顶层函数暴露给 Swift。
type wgPacketDevice struct {
	in      chan []byte // Swift → Go：待加密发送的包，供 Read 消费
	out     chan []byte // Go → Swift：已解密的包，供 WgReadOutboundPacket 取出
	closed  chan struct{}
	events  chan wgTun.Event
	wmu     sync.Mutex
	eventMu sync.Mutex
	once    sync.Once

	// 数据面计数（诊断用）。per-device，避免多实例互相污染；
	// 只用原子操作，不加锁、不进热路径日志。
	inEnqueued  atomic.Int64 // Swift → 内存 tun 成功入队
	inDropped   atomic.Int64 // Swift → 内存 tun 队列满丢弃
	outEnqueued atomic.Int64 // 解密完成、投进 out 队列
	outDropped  atomic.Int64 // out 队列满丢弃

	// 可选的 gVisor netstack（L3 dialStream）。未初始化时零开销：
	// 热路径只做一次 atomic.Pointer 读。nsMu 保护「Write 正在注入」与
	// Close 关闭 netstack 之间的竞态（否则 Close 会 send on closed channel）。
	nsMu    sync.RWMutex
	nsState atomic.Pointer[wgNetstackState]
}

// wgNetstackState 是 netstack 的运行时状态。发布后只读，Close 时置 nil。
type wgNetstackState struct {
	dev     tsTun.Device
	net     *netStack
	local   netip.Addr
	portsMu sync.RWMutex
	// netstack 主动发出的 (proto<<16 | srcPort) 集合，
	// 避免 Write() 把所有目的地址为 local 的 OS L3 回包误吞给 netstack。
	ports map[uint32]struct{}
}

// setupNetstack 初始化 netstack；重复调用是幂等的。
func (d *wgPacketDevice) setupNetstack(local netip.Addr, dns []netip.Addr, mtu int) error {
	d.nsMu.Lock()
	defer d.nsMu.Unlock()
	if d.nsState.Load() != nil {
		return nil
	}
	dev, stack, err := createNetTUN([]netip.Addr{local}, dns, mtu)
	if err != nil {
		return err
	}
	state := &wgNetstackState{dev: dev, net: stack, local: local, ports: make(map[uint32]struct{})}
	d.nsState.Store(state)
	go d.pumpNetstack(state)
	return nil
}

func (s *wgNetstackState) noteOutboundPort(pkt []byte) {
	key, ok := packetPortKey(pkt, true)
	if !ok {
		return
	}
	s.portsMu.Lock()
	if len(s.ports) > 4096 {
		s.ports = make(map[uint32]struct{})
	}
	s.ports[key] = struct{}{}
	s.portsMu.Unlock()
}

func (s *wgNetstackState) ownsInboundPort(pkt []byte) bool {
	key, ok := packetPortKey(pkt, false)
	if !ok {
		return false
	}
	s.portsMu.RLock()
	_, exists := s.ports[key]
	s.portsMu.RUnlock()
	return exists
}

// packetPortKey 提取 TCP/UDP 的 (proto<<16 | port)；outbound=true 取源端口，false 取目的端口。
func packetPortKey(pkt []byte, outbound bool) (uint32, bool) {
	if len(pkt) < 20 {
		return 0, false
	}
	switch pkt[0] >> 4 {
	case 4:
		proto := pkt[9]
		if proto != 6 && proto != 17 {
			return 0, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+4 {
			return 0, false
		}
		off := ihl
		if !outbound {
			off += 2
		}
		port := binary.BigEndian.Uint16(pkt[off : off+2])
		return uint32(proto)<<16 | uint32(port), true
	case 6:
		if len(pkt) < 44 {
			return 0, false
		}
		proto := pkt[6]
		if proto != 6 && proto != 17 {
			return 0, false
		}
		off := 40
		if !outbound {
			off += 2
		}
		port := binary.BigEndian.Uint16(pkt[off : off+2])
		return uint32(proto)<<16 | uint32(port), true
	default:
		return 0, false
	}
}

// pumpNetstack 把 netstack 出向的包塞进同一个 in 队列，wg 的 Read 不需要
// 知道包的来源，同时登记源端口供 Write() 精确分流回包。
func (d *wgPacketDevice) pumpNetstack(state *wgNetstackState) {
	const spacing = tsTun.ReadPacketSpacing
	buf := make([]byte, 65536+2*spacing)
	pkts := make([]tsTun.ReadPacket, 1)
	for {
		n, err := state.dev.Read(buf, pkts)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			off, size := pkts[i].Offset, pkts[i].Size
			if off < 0 || size <= 0 || off+size > len(buf) {
				continue
			}
			pkt := append([]byte(nil), buf[off:off+size]...)
			state.noteOutboundPort(pkt)
			select {
			case <-d.closed:
				return
			case d.in <- pkt:
				d.inEnqueued.Add(1)
			default:
				d.inDropped.Add(1)
			}
		}
	}
}

func (d *wgPacketDevice) closeNetstack() {
	d.nsMu.Lock()
	defer d.nsMu.Unlock()
	state := d.nsState.Swap(nil)
	if state == nil {
		return
	}
	_ = state.dev.Close()
}

// isForNetstack 判断包是否该交给 netstack。
//
// 必须同时满足「目的地址等于隧道接口地址」且「(proto, dstPort) 属于 netstack
// 主动发起过的本地端口」。原先只判断 dstIP == local，会把所有 OS L3 隧道回包
// （目的地址同样是 local）全部吞进 netstack，导致系统侧 WG 流量彻底断流。
func isForNetstack(pkt []byte, state *wgNetstackState) bool {
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 || (pkt[9] != 6 && pkt[9] != 17) {
			return false
		}
		addr := netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]})
		return addr == state.local && state.ownsInboundPort(pkt)
	case 6:
		if len(pkt) < 40 || (pkt[6] != 6 && pkt[6] != 17) {
			return false
		}
		var raw [16]byte
		copy(raw[:], pkt[24:40])
		return netip.AddrFrom16(raw) == state.local && state.ownsInboundPort(pkt)
	default:
		return false
	}
}

// wgDeviceTable 是设备表的只读快照。
//
// 为什么需要：WgDeliverInboundPacketOn / WgReadOutboundPacketOn 是逐包热路径，
// 之前每次都要拿 wgDeviceMu（句柄 0 走 wgGetDevice 也拿锁），多节点时所有
// 队列共用同一把全局锁。设备表只在 start/stop 时变化，运行期只读，所以
// 改成「发布不可变快照 + 热路径 atomic.Load」。
type wgDeviceTable struct {
	global   *wgPacketDevice
	byHandle map[int32]*wgPacketDevice
}

var (
	wgDeviceMu  sync.Mutex
	wgGlobalDev *wgPacketDevice
	// 多实例：句柄 0 = 默认实例（旧无参 API 用它），其它句柄对应独立节点。
	wgDevices       = map[int32]*wgPacketDevice{}
	wgNextID  int32 = 1
	wgTable   atomic.Pointer[wgDeviceTable]
)

func init() {
	wgTable.Store(&wgDeviceTable{byHandle: map[int32]*wgPacketDevice{}})
}

// wgPublishLocked 用当前设备表生成只读快照。调用方必须持有 wgDeviceMu。
func wgPublishLocked() {
	table := &wgDeviceTable{
		global:   wgGlobalDev,
		byHandle: make(map[int32]*wgPacketDevice, len(wgDevices)),
	}
	for id, d := range wgDevices {
		table.byHandle[id] = d
	}
	wgTable.Store(table)
}

func wgGetDevice() *wgPacketDevice {
	if table := wgTable.Load(); table.global != nil {
		return table.global
	}
	wgDeviceMu.Lock()
	defer wgDeviceMu.Unlock()
	if wgGlobalDev == nil {
		wgGlobalDev = newWgPacketDevice()
		wgPublishLocked()
	}
	return wgGlobalDev
}

func wgResetDevice() {
	wgDeviceMu.Lock()
	defer wgDeviceMu.Unlock()
	wgGlobalDev = nil
	wgPublishLocked()
}

// wgNewDevice 创建独立实例并返回句柄。
func wgNewDevice() int32 {
	wgDeviceMu.Lock()
	defer wgDeviceMu.Unlock()
	id := wgNextID
	wgNextID++
	wgDevices[id] = newWgPacketDevice()
	wgPublishLocked()
	return id
}

// wgDeviceFor 按句柄取设备；句柄 0 表示默认实例。
//
// 逐包热路径：只读原子快照，不加锁、不创建设备。句柄不存在返回 nil，
// 由调用方给出明确错误（不再像以前那样在读路径上隐式创建默认设备）。
func wgDeviceFor(handle int32) *wgPacketDevice {
	table := wgTable.Load()
	if handle == 0 {
		return table.global
	}
	return table.byHandle[handle]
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
	wgPublishLocked()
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
	// 不在这里投递 EventUp：wireguard-go/amneziawg-go 的事件 worker 一收到
	// EventUp 就会把设备 Up。AmneziaWG 的混淆参数（s4 传输填充等）是之后
	// IpcSet 才生效的，设备提前 Up 会让 TUN reader 预建 element 的 padding
	// 取到 0，首个传输包不带 s4 前缀（服务端按 s4 解析失败，丢首包）。
	// 上线事件统一由 WgStartOn 在 IpcSet 成功后投递（markUp）。
	return d
}

// markUp 在 IpcSet 成功之后投递上线事件：此时 AmneziaWG 参数已生效，
// 设备再 Up 时 TUN reader 拿到的 padding 才是配置值。
func (d *wgPacketDevice) markUp() {
	// close(events) 与发送必须互斥，否则“检查 closed 之后、发送之前”
	// 设备被 Close 会 panic: send on closed channel。
	d.eventMu.Lock()
	defer d.eventMu.Unlock()
	select {
	case <-d.closed:
		return
	default:
	}
	select {
	case d.events <- wgTun.EventUp:
	default:
	}
}

// primeTUNReader 让 wireguard-go/amneziawg-go 的 TUN reader 重新读一次
// AmneziaWG 传输填充参数。
//
// 上游 RoutineReadFromTUN 在 NewDevice 时就启动：每一轮循环开头把
// `paddings.transport`（s4）快照成 offset 后**阻塞在 Read**。IpcSet 是之后
// 才发生的，所以第一轮循环的 offset 是 0（s4 未生效）；等第一个真实包到达时，
// 它已经按旧 offset 落位、elem.padding 也是 0 → 首个传输包不带 s4 前缀，
// 服务端按 s4 解析失败丢首包（后续包正常）。
//
// 这里在 IpcSet + Up 之后投递一个 1 字节的无效 IP 包（首字节 0x00：版本号
// 既不是 4 也不是 6，RoutineReadFromTUN 会直接 continue），让 reader 消费掉
// 这一轮、进入下一轮时重新加载 s4。该包不会进入任何 peer 的发送队列。
func (d *wgPacketDevice) primeTUNReader() {
	select {
	case <-d.closed:
		return
	default:
	}
	select {
	case d.in <- []byte{0x00}:
	default:
	}
}

// Read 阻塞等待第一个待加密包，之后非阻塞地尽量多取（最多 len(bufs) 个）。
//
// wireguard-go 的 tun.Device 是批量接口，Device.BatchSize() 取 bind 与 tun
// 的最大值；这里返回 wgBatchSize，TUN reader 每轮就能把已就绪的包一起处理，
// 而不是每包醒一次。
func (d *wgPacketDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	// 先做一次非阻塞检查：Close 后 in 可能仍可写，select 会随机选中写入分支
	select {
	case <-d.closed:
		return 0, io.EOF
	default:
	}
	if len(bufs) == 0 || len(sizes) == 0 {
		return 0, errors.New("sdbridge: empty read buffers")
	}
	limit := len(bufs)
	if len(sizes) < limit {
		limit = len(sizes)
	}
	var pkt []byte
	select {
	case <-d.closed:
		return 0, io.EOF
	case pkt = <-d.in:
	}
	count := 0
	for {
		if len(pkt) > 0 {
			sizes[count] = copy(bufs[count][offset:], pkt)
			count++
		}
		// 必须先判满再取下一个：先取再判会把「多取的这一个包」丢掉
		// （Go 单测 TestWgPacketDeviceBatchReadNoLoss 抓到过：每个读满的
		// 批次泄漏 1 个包，100 包冻结成死等）。
		if count >= limit {
			return count, nil
		}
		select {
		case <-d.closed:
			return count, nil
		case pkt = <-d.in:
		default:
			return count, nil
		}
	}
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
	d.nsMu.RLock()
	state := d.nsState.Load()
	for _, buf := range bufs {
		pkt := append([]byte(nil), buf[offset:]...)
		if len(pkt) == 0 {
			continue
		}
		if state != nil && isForNetstack(pkt, state) {
			// netstack 的连接由它自己消费；不能再投给 Swift，否则 OS 会对
			// 一个并不存在的连接回 RST。
			_, _ = state.dev.Write([][]byte{pkt}, 0)
			continue
		}
		select {
		case d.out <- pkt:
			count++
			d.outEnqueued.Add(1)
		default:
			// 队列满：丢弃单包，不阻塞 wireguard-go 的接收协程
			d.outDropped.Add(1)
		}
	}
	d.nsMu.RUnlock()
	return count, nil
}

func (d *wgPacketDevice) File() *os.File             { return nil }
func (d *wgPacketDevice) MTU() (int, error)          { return wgTunnelMTU, nil }
func (d *wgPacketDevice) Name() (string, error)      { return "sdp-wireguard", nil }
func (d *wgPacketDevice) Events() <-chan wgTun.Event { return d.events }
func (d *wgPacketDevice) BatchSize() int             { return wgBatchSize }

func (d *wgPacketDevice) Close() error {
	d.once.Do(func() {
		d.closeNetstack()
		d.eventMu.Lock()
		close(d.closed)
		close(d.events)
		d.eventMu.Unlock()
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
		d.inEnqueued.Add(1)
		return nil
	case <-d.closed:
		return errors.New("sdbridge: device closed")
	default:
		d.inDropped.Add(1)
		return errors.New("sdbridge: inbound queue full")
	}
}

// ---- 批量跨界 API ----
//
// gobind 只支持 byte slice，不支持 [][]byte / []Data，所以多包必须打包成
// 一块 []byte：每帧 = 4 字节大端长度 + 包体。返回值用同一帧格式。
//
// 为什么值得：单包跨界一次 cgo 调用约 1–2µs（见 scripts/run-wg-bench.sh 的
// deliver 指标），64 包一次投递能把这一项摊到每个包几十 ns。

// WgDeliverInboundPacketsOn 一次投递多包（帧格式见上），返回成功入队数量。
//
// 队列满时停止投递并返回已入队数量与错误——剩余包计入 in_dropped。
func WgDeliverInboundPacketsOn(handle int32, blob []byte) (int, error) {
	d := wgDeviceFor(handle)
	if d == nil {
		return 0, fmt.Errorf("tsbridge/wg: no such device %d", handle)
	}
	queued := 0
	for off := 0; off+4 <= len(blob); {
		size := int(binary.BigEndian.Uint32(blob[off:]))
		off += 4
		if size <= 0 || off+size > len(blob) {
			return queued, errors.New("sdbridge: malformed batch frame")
		}
		pkt := blob[off : off+size]
		off += size
		select {
		case <-d.closed:
			return queued, errors.New("sdbridge: device closed")
		default:
		}
		select {
		case d.in <- append([]byte(nil), pkt...):
			d.inEnqueued.Add(1)
			queued++
		case <-d.closed:
			return queued, errors.New("sdbridge: device closed")
		default:
			d.inDropped.Add(1)
			return queued, errors.New("sdbridge: inbound queue full")
		}
	}
	return queued, nil
}

// WgReadOutboundPacketsOn 批量取出已解密包：阻塞等到第一个包，之后非阻塞
// 尽量多取，最多 max 个，返回帧格式（与投递侧相同）。设备关闭返回 nil。
func WgReadOutboundPacketsOn(handle int32, max int32) []byte {
	d := wgDeviceFor(handle)
	if d == nil {
		return nil
	}
	limit := int(max)
	if limit <= 0 {
		limit = 1
	}
	select {
	case <-d.closed:
		return nil
	default:
	}
	var first []byte
	select {
	case <-d.closed:
		return nil
	case first = <-d.out:
	}
	out := make([]byte, 0, len(first)+4)
	appendFrame := func(p []byte) {
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], uint32(len(p)))
		out = append(out, h[:]...)
		out = append(out, p...)
	}
	appendFrame(first)
	count := 1
drain:
	for count < limit {
		select {
		case more := <-d.out:
			if more == nil {
				break drain
			}
			appendFrame(more)
			count++
		default:
			break drain
		}
	}
	return out
}

// wgAllDevices 返回当前所有设备的快照（含句柄 0）。只用于统计，不创建设备。
func wgAllDevices() []*wgPacketDevice {
	wgDeviceMu.Lock()
	defer wgDeviceMu.Unlock()
	list := make([]*wgPacketDevice, 0, len(wgDevices)+1)
	if wgGlobalDev != nil {
		list = append(list, wgGlobalDev)
	}
	for _, d := range wgDevices {
		list = append(list, d)
	}
	return list
}

// wgDeviceSnapshot 按句柄取设备但不创建；句柄不存在返回 nil。
func wgDeviceSnapshot(handle int32) *wgPacketDevice {
	return wgDeviceFor(handle)
}

// WgDecryptedCount 已解密并投进 out 队列的包数（wireguard-go 解密成功才会累加）。
//
// Write 由 wireguard-go 收到并解密成功才会被调用，用它区分「对端没回包」
// 和「回了但写不回系统」。历史 API 无 handle 参数，这里对全部设备求和。
func WgDecryptedCount() int64 {
	var total int64
	for _, d := range wgAllDevices() {
		total += d.outEnqueued.Load()
	}
	return total
}

// WgDroppedCount out 队列满被丢弃的包数（全部设备求和，兼容旧 API）。
func WgDroppedCount() int64 {
	var total int64
	for _, d := range wgAllDevices() {
		total += d.outDropped.Load()
	}
	return total
}

// WgStatsOn 返回指定句柄设备的数据面计数（`key=value` 行）。
//
// 为什么要单独暴露：吞吐下降时首先要能区分「对端没回包」和「回了但队列满
// 丢包」。队列满丢包目前是静默的（入方向的 error 在 Swift 侧只被采样日志
// 消费），没有这组计数就无法归因。设备不存在返回空串，与 WgStatusOn 一致。
func WgStatsOn(handle int32) string {
	d := wgDeviceSnapshot(handle)
	if d == nil {
		return ""
	}
	return fmt.Sprintf(
		"in_enqueued=%d\nin_dropped=%d\nin_queue=%d\n"+
			"out_enqueued=%d\nout_dropped=%d\nout_queue=%d\n"+
			"queue_depth=%d\n",
		d.inEnqueued.Load(), d.inDropped.Load(), len(d.in),
		d.outEnqueued.Load(), d.outDropped.Load(), len(d.out),
		wgQueueDepth,
	)
}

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
