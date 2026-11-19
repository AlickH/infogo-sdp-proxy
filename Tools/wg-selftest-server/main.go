// wg-selftest-server 是 WireGuard 选项 E2E 的「独立服务端」。
//
// 它不是 SDPNE 的代码路径：不经过 Tsbridge、不经过 WGEngine，直接用
// metacubex/amneziawg-go（以及标准 metacubex/wireguard-go）的 device 建一个
// 内存 tun 的 WireGuard 服务端，用来验证「我们的客户端（Swift WGEngine 生成的
// UAPI）能否真正和别的实现握手并搬运数据」。
//
// 为什么不用 sing-box 的 wireguard inbound：
//   - sing-box 1.13+ 只有 wireguard endpoint（客户端语义），没有 inbound；
//   - 1.14.4 的 endpoint 需要 with_gvisor 构建标签，本机 /tmp/sing-box 是
//     官方 Release 构建（tags: with_quic,with_utls），缺 gvisor，起不来；
//   - AmneziaWG 混淆参数 sing-box 完全不支持。
//
// 内存 tun 上实现了一个最小回显：UDP 目标端口 = echo_port 的包原样回显
// （含 IP 分片，分片按地址交换回显），ICMP echo request 回 echo reply。
// 服务端只做「解密 → 回显 → 加密」，因此客户端收到的回包一定经过完整
// WireGuard 握手、传输加密与对端解密。
//
// 用法：
//
//	wg-selftest-server -config server.json
//	wg-selftest-server -genkey
//
// server.json:
//
//	{
//	  "impl": "standard" | "amnezia-v3" | "amnezia-v1",
//	  "private_key": "<base64>",
//	  "listen_port": 51820,
//	  "peers": [{"public_key": "<base64>", "preshared_key": "<base64>",
//	             "allowed_ips": ["10.66.0.9/32"]}],
//	  "amnezia": {"jc": "6", "jmin": "40", ...},   // UAPI 原样键值
//	                                             // （header_protection_key 要 hex，
//	                                             //  不是 Swift 配置里的 base64）
//	  "echo_port": 7801,
//	  "status_file": "/tmp/wg-status.json",
//	  "packet_log": "/tmp/wg-packets.log",
//	  "run_seconds": 120
//	}
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	awgdevicev1 "github.com/metacubex/amneziawg-go/device_v1"
	awgdevicev3 "github.com/metacubex/amneziawg-go/device"
	wgconn "github.com/metacubex/wireguard-go/conn"
	wgdevice "github.com/metacubex/wireguard-go/device"
	wgtun "github.com/metacubex/wireguard-go/tun"
	"golang.org/x/crypto/curve25519"
)

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

type peerConfig struct {
	PublicKey    string   `json:"public_key"`
	PresharedKey string   `json:"preshared_key"`
	AllowedIPs   []string `json:"allowed_ips"`
}

type serverConfig struct {
	Impl       string            `json:"impl"`
	PrivateKey string            `json:"private_key"`
	ListenPort int               `json:"listen_port"`
	Peers      []peerConfig      `json:"peers"`
	Amnezia    map[string]string `json:"amnezia"`
	EchoPort   int               `json:"echo_port"`
	StatusFile string            `json:"status_file"`
	PacketLog  string            `json:"packet_log"`
	RunSeconds int               `json:"run_seconds"`
}

// ---------------------------------------------------------------------------
// 内存 tun（wireguard-go tun.Device）
// ---------------------------------------------------------------------------

type memTun struct {
	// fromPeer：解密后的明文包（对端 → 我们），服务端在这里回显
	fromPeer chan []byte
	// toPeer：待加密的明文包（我们 → 对端）
	toPeer chan []byte

	events chan wgtun.Event
	closed chan struct{}
	once   sync.Once

	echoPort int
	logger   *log.Logger

	inPkts  atomic.Int64 // 收到的解密包（= 对端发来的明文包）
	outPkts atomic.Int64 // 已排队的回显包
	echoed  atomic.Int64 // 成功回显
	dropped atomic.Int64 // 不匹配（非 echo_port / 非 IPv4 / 未知协议）

	bufPool sync.Pool
}

func newMemTun(echoPort int, logger *log.Logger) *memTun {
	t := &memTun{
		fromPeer: make(chan []byte, 1024),
		toPeer:   make(chan []byte, 1024),
		events:   make(chan wgtun.Event, 1),
		closed:   make(chan struct{}),
		echoPort: echoPort,
		logger:   logger,
	}
	// wireguard-go 要等 EventUp 才开始收发
	t.events <- wgtun.EventUp
	return t
}

func (t *memTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
	}
	var pkt []byte
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	case pkt = <-t.toPeer:
	}
	if len(bufs) == 0 || len(sizes) == 0 {
		return 0, fmt.Errorf("empty read buffers")
	}
	size := copy(bufs[0][offset:], pkt)
	sizes[0] = size
	return 1, nil
}

// Write 由 wireguard-go 的接收协程调用：bufs 是从对端解密出来的明文 IP 包。
func (t *memTun) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
	}
	count := 0
	for _, buf := range bufs {
		pkt := buf[offset:]
		if len(pkt) == 0 {
			continue
		}
		t.inPkts.Add(1)
		reply := t.buildReply(pkt)
		if reply == nil {
			t.dropped.Add(1)
			continue
		}
		select {
		case t.toPeer <- reply:
			t.outPkts.Add(1)
			t.echoed.Add(1)
		default:
			t.dropped.Add(1)
		}
		count++
	}
	return count, nil
}

func (t *memTun) File() *os.File             { return nil }
func (t *memTun) MTU() (int, error)          { return 1420, nil }
func (t *memTun) Name() (string, error)      { return "wg-selftest-server", nil }
func (t *memTun) Events() <-chan wgtun.Event { return t.events }
func (t *memTun) BatchSize() int             { return 1 }
func (t *memTun) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

// buildReply 交换源/目的地址后回显。支持：
//   - IPv4 分片（offset != 0 或 MF）：只换地址，原样回显；
//   - UDP 且目的端口 == echoPort：UDP 层回显；
//   - ICMP echo request：回 echo reply。
//
// 其他包返回 nil（计入 dropped），让测试能看出「数据到了但对端语义不匹配」。
func (t *memTun) buildReply(pkt []byte) []byte {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return nil
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return nil
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		totalLen = len(pkt)
	}
	proto := pkt[9]
	fragField := binary.BigEndian.Uint16(pkt[6:8])
	fragOffset := fragField & 0x1fff
	moreFragments := fragField&0x2000 != 0

	// 分片：不是首片（或还有后续片）时只交换地址回显，不做传输层解析。
	// 首片里带着 UDP 头，端口要换过来（真实主机的回包端口就是 echo 端口），
	// 但 UDP 校验和覆盖整个 datagram，单片无法重算 → 置 0（IPv4 允许）。
	if fragOffset != 0 || moreFragments {
		out := make([]byte, totalLen)
		copy(out, pkt[:totalLen])
		copy(out[12:16], pkt[16:20])
		copy(out[16:20], pkt[12:16])
		if fragOffset == 0 && proto == 17 && totalLen >= ihl+8 {
			sport := binary.BigEndian.Uint16(out[ihl : ihl+2])
			dport := binary.BigEndian.Uint16(out[ihl+2 : ihl+4])
			binary.BigEndian.PutUint16(out[ihl:ihl+2], dport)
			binary.BigEndian.PutUint16(out[ihl+2:ihl+4], sport)
			out[ihl+6], out[ihl+7] = 0, 0
		}
		out[10], out[11] = 0, 0 // 清 IP 校验和
		recomputeIPChecksum(out)
		return out
	}

	switch proto {
	case 17: // UDP
		if len(pkt) < ihl+8 {
			return nil
		}
		sport := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
		dport := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
		if dport != uint16(t.echoPort) || udpLen < 8 || ihl+udpLen > totalLen {
			return nil
		}
		payload := pkt[ihl+8 : ihl+udpLen]
		out := make([]byte, 20+8+len(payload))
		out[0] = 0x45
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		out[8] = 64   // TTL
		out[9] = 17   // UDP
		copy(out[12:16], pkt[16:20])
		copy(out[16:20], pkt[12:16])
		recomputeIPChecksum(out)
		binary.BigEndian.PutUint16(out[20:22], uint16(t.echoPort))
		binary.BigEndian.PutUint16(out[22:24], sport)
		binary.BigEndian.PutUint16(out[24:26], uint16(8+len(payload)))
		copy(out[28:], payload)
		recomputeUDPChecksum(out, 20, 8+len(payload))
		return out

	case 1: // ICMP
		if len(pkt) < ihl+8 {
			return nil
		}
		if pkt[ihl] != 8 || pkt[ihl+1] != 0 { // echo request only
			return nil
		}
		icmpLen := totalLen - ihl
		out := make([]byte, 20+icmpLen)
		out[0] = 0x45
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		out[8] = 64
		out[9] = 1
		copy(out[12:16], pkt[16:20])
		copy(out[16:20], pkt[12:16])
		recomputeIPChecksum(out)
		copy(out[20:], pkt[ihl:ihl+icmpLen])
		out[20] = 0 // echo reply
		out[22], out[23] = 0, 0
		binary.BigEndian.PutUint16(out[22:24], checksum(out[20:20+icmpLen]))
		return out
	}
	return nil
}

// ---------------------------------------------------------------------------
// 抓包 bind：记录每个 UDP datagram 的方向/长度/头部字节
// ---------------------------------------------------------------------------

type loggingBind struct {
	inner wgconn.Bind
	logf  func(dir string, size int, head []byte, ep string)
}

func (b *loggingBind) Open(port uint16) ([]wgconn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]wgconn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		recv := fn
		wrapped[i] = func(bufs [][]byte, sizes []int, eps []wgconn.Endpoint) (int, error) {
			n, err := recv(bufs, sizes, eps)
			for j := 0; j < n; j++ {
				head := bufs[j][:sizes[j]]
				if len(head) > 32 {
					head = head[:32]
				}
				ep := ""
				if eps != nil && j < len(eps) && eps[j] != nil {
					ep = eps[j].DstToString()
				}
				b.logf("c2s", sizes[j], head, ep)
			}
			return n, err
		}
	}
	return wrapped, actual, nil
}

func (b *loggingBind) Close() error                     { return b.inner.Close() }
func (b *loggingBind) SetMark(mark uint32) error        { return b.inner.SetMark(mark) }
func (b *loggingBind) BatchSize() int                   { return b.inner.BatchSize() }
func (b *loggingBind) ParseEndpoint(s string) (wgconn.Endpoint, error) {
	return b.inner.ParseEndpoint(s)
}

func (b *loggingBind) Send(bufs [][]byte, ep wgconn.Endpoint) error {
	for _, buf := range bufs {
		head := buf
		if len(head) > 32 {
			head = head[:32]
		}
		dst := ""
		if ep != nil {
			dst = ep.DstToString()
		}
		b.logf("s2c", len(buf), head, dst)
	}
	return b.inner.Send(bufs, ep)
}

// ---------------------------------------------------------------------------
// 主流程
// ---------------------------------------------------------------------------

func main() {
	genkey := flag.Bool("genkey", false, "生成一对 WireGuard 密钥并以 JSON 输出")
	cfgPath := flag.String("config", "", "服务端配置 JSON")
	flag.Parse()

	if *genkey {
		out, err := generateKey()
		if err != nil {
			fmt.Fprintln(os.Stderr, "genkey:", err)
			os.Exit(1)
		}
		fmt.Println(string(out))
		return
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "用法：wg-selftest-server -config server.json | -genkey")
		os.Exit(2)
	}
	data, err := os.ReadFile(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "读配置:", err)
		os.Exit(1)
	}
	var cfg serverConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		fmt.Fprintln(os.Stderr, "解析配置:", err)
		os.Exit(1)
	}
	if err := runServer(&cfg); err != nil {
		fmt.Fprintln(os.Stderr, "server:", err)
		os.Exit(1)
	}
}

func generateKey() ([]byte, error) {
	var priv [32]byte
	if _, err := readRand(priv[:]); err != nil {
		return nil, err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	var psk [32]byte
	if _, err := readRand(psk[:]); err != nil {
		return nil, err
	}
	out, _ := json.Marshal(map[string]string{
		"private_key": base64.StdEncoding.EncodeToString(priv[:]),
		"public_key":  base64.StdEncoding.EncodeToString(pub),
		"preshared_key": base64.StdEncoding.EncodeToString(psk[:]),
	})
	return out, nil
}

func runServer(cfg *serverConfig) error {
	if cfg.EchoPort == 0 {
		cfg.EchoPort = 7801
	}
	logger := log.New(os.Stdout, "[server] ", log.LstdFlags|log.Lmicroseconds)
	statusMu := &sync.Mutex{}
	var packetLines []string
	packetLinesMu := &sync.Mutex{}

	recordPacket := func(dir string, size int, head []byte, ep string) {
		packetLinesMu.Lock()
		line := fmt.Sprintf("%s %s %d %s\n", time.Now().Format("15:04:05.000000"), dir, size, hex.EncodeToString(head))
		if len(packetLines) < 20000 {
			packetLines = append(packetLines, line)
		}
		packetLinesMu.Unlock()
		_ = statusMu
	}

	var bind wgconn.Bind = &loggingBind{inner: wgconn.NewStdNetBind(), logf: recordPacket}
	tunDev := newMemTun(cfg.EchoPort, logger)

	var (
		device     deviceIface
		deviceName string
	)
	newLogger := &wgdevice.Logger{
		Verbosef: func(format string, args ...any) { logger.Printf("%s", fmt.Sprintf(format, args...)) },
		Errorf:   func(format string, args ...any) { logger.Printf("ERROR "+format, args...) },
	}
	switch cfg.Impl {
	case "standard", "":
		deviceName = "standard"
		device = wgdevice.NewDevice(tunDev, bind, newLogger, 0)
	case "amnezia-v3":
		deviceName = "amnezia-v3"
		device = awgdevicev3.NewDevice(tunDev, bind, newLogger, 0)
	case "amnezia-v1":
		deviceName = "amnezia-v1"
		device = awgdevicev1.NewDevice(tunDev, bind, newLogger, 0)
	default:
		return fmt.Errorf("未知 impl %q（standard / amnezia-v3 / amnezia-v1）", cfg.Impl)
	}

	uapi, err := buildUAPI(cfg)
	if err != nil {
		return err
	}
	if err := device.IpcSet(uapi); err != nil {
		return fmt.Errorf("IpcSet: %w", err)
	}
	device.Up()
	defer device.Close()

	// AmneziaWG 的 s1-s4 是 IpcSet 才生效的，而 TUN reader 在 NewDevice 时
	// 已经启动：它每一轮循环开头把 `paddings.transport`（s4）快照成 offset，
	// 然后阻塞在 Read。NewDevice → IpcSet 之间那第一轮拿到的 offset 是 0，
	// 于是 IpcSet 之后到达的第一个待发明文包会按 s4=0 落位、不带传输前缀，
	// 对端（按 s4>0 解析）会把它丢掉。
	//
	// 这里在 IpcSet + Up 之后塞一个 1 字节无效 IP 包（版本号 0，会被
	// RoutineReadFromTUN 直接 continue），让 reader 消费掉第一轮、进入下一
	// 轮时重新加载 s4。tsbridge 的 wgPacketDevice.primeTUNReader 是同一原因。
	select {
	case tunDev.toPeer <- []byte{0x00}:
	default:
	}

	logger.Printf("ready impl=%s listen_port=%d peers=%d echo_port=%d amnezia=%v",
		deviceName, cfg.ListenPort, len(cfg.Peers), cfg.EchoPort, cfg.Amnezia)

	// 周期写状态文件：握手/收发计数 + 回显计数 + 抓到的 datagram。
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				writeStatus(cfg, deviceName, device, tunDev, packetLinesMu, &packetLines, statusMu)
				return
			case <-ticker.C:
				writeStatus(cfg, deviceName, device, tunDev, packetLinesMu, &packetLines, statusMu)
				// 抓包日志按需落盘：让脚本能在测试中途读。
				if cfg.PacketLog != "" {
					packetLinesMu.Lock()
					if len(packetLines) > 0 {
						_ = os.WriteFile(cfg.PacketLog, []byte(strings.Join(packetLines, "")), 0o644)
					}
					packetLinesMu.Unlock()
				}
			}
		}
	}()

	// 收到信号或超时退出。
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	if cfg.RunSeconds > 0 {
		select {
		case <-sig:
		case <-time.After(time.Duration(cfg.RunSeconds) * time.Second):
		}
	} else {
		<-sig
	}
	close(stop)
	wg.Wait()
	logger.Printf("exit in=%d echoed=%d dropped=%d", tunDev.inPkts.Load(), tunDev.echoed.Load(), tunDev.dropped.Load())
	return nil
}

type deviceIface interface {
	IpcSet(string) error
	IpcGet() (string, error)
	Up() error
	Close()
}

func buildUAPI(cfg *serverConfig) (string, error) {
	var b strings.Builder
	if cfg.PrivateKey == "" {
		return "", fmt.Errorf("缺 private_key")
	}
	priv, err := base64.StdEncoding.DecodeString(cfg.PrivateKey)
	if err != nil || len(priv) != 32 {
		return "", fmt.Errorf("private_key 不是 32 字节 base64")
	}
	b.WriteString("private_key=" + hex.EncodeToString(priv) + "\n")
	if cfg.ListenPort != 0 {
		b.WriteString("listen_port=" + strconv.Itoa(cfg.ListenPort) + "\n")
	}
	keys := make([]string, 0, len(cfg.Amnezia))
	for k := range cfg.Amnezia {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString(k + "=" + cfg.Amnezia[k] + "\n")
	}
	for i, peer := range cfg.Peers {
		pub, err := base64.StdEncoding.DecodeString(peer.PublicKey)
		if err != nil || len(pub) != 32 {
			return "", fmt.Errorf("peer %d public_key 不是 32 字节 base64", i)
		}
		b.WriteString("public_key=" + hex.EncodeToString(pub) + "\n")
		if peer.PresharedKey != "" {
			psk, err := base64.StdEncoding.DecodeString(peer.PresharedKey)
			if err != nil || len(psk) != 32 {
				return "", fmt.Errorf("peer %d preshared_key 不是 32 字节 base64", i)
			}
			b.WriteString("preshared_key=" + hex.EncodeToString(psk) + "\n")
		}
		if len(peer.AllowedIPs) == 0 {
			return "", fmt.Errorf("peer %d 缺 allowed_ips", i)
		}
		for _, cidr := range peer.AllowedIPs {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return "", fmt.Errorf("peer %d allowed_ip %q 非法: %w", i, cidr, err)
			}
			b.WriteString("allowed_ip=" + cidr + "\n")
		}
	}
	return b.String(), nil
}

func writeStatus(cfg *serverConfig, impl string, dev deviceIface, tunDev *memTun,
	packetMu *sync.Mutex, packetLines *[]string, statusMu *sync.Mutex) {
	statusMu.Lock()
	defer statusMu.Unlock()
	if cfg.StatusFile == "" {
		return
	}
	var handshake int64
	var rx, tx int64
	var endpoint string
	var lastHandshake time.Time
	if uapi, err := dev.IpcGet(); err == nil {
		for _, line := range strings.Split(uapi, "\n") {
			kv := strings.SplitN(line, "=", 2)
			if len(kv) != 2 {
				continue
			}
			switch kv[0] {
			case "last_handshake_time_sec":
				handshake, _ = strconv.ParseInt(kv[1], 10, 64)
			case "last_handshake_time_nsec":
				nsec, _ := strconv.ParseInt(kv[1], 10, 64)
				if handshake != 0 {
					lastHandshake = time.Unix(handshake, nsec)
				}
			case "rx_bytes":
				rx, _ = strconv.ParseInt(kv[1], 10, 64)
			case "tx_bytes":
				tx, _ = strconv.ParseInt(kv[1], 10, 64)
			case "endpoint":
				endpoint = kv[1]
			}
		}
	}
	packetMu.Lock()
	packets := strings.Join(*packetLines, "")
	packetMu.Unlock()
	status := map[string]any{
		"impl":             impl,
		"pid":              os.Getpid(),
		"listen_port":      cfg.ListenPort,
		"handshake_epoch":  handshake,
		"last_handshake":   lastHandshake.Format(time.RFC3339Nano),
		"rx_bytes":         rx,
		"tx_bytes":         tx,
		"endpoint":         endpoint,
		"decrypted_packets": tunDev.inPkts.Load(),
		"echoed_packets":   tunDev.echoed.Load(),
		"dropped_packets":  tunDev.dropped.Load(),
		"packet_log_lines": len(strings.Split(strings.TrimSpace(packets), "\n")),
	}
	if err := os.WriteFile(cfg.StatusFile, mustJSON(status), 0o644); err != nil {
		log.Printf("写状态文件失败: %v", err)
	}
}

func mustJSON(v any) []byte {
	out, _ := json.Marshal(v)
	return append(out, '\n')
}

var randMu sync.Mutex

func readRand(b []byte) (int, error) {
	randMu.Lock()
	defer randMu.Unlock()
	return readCryptoRand(b)
}

func readCryptoRand(b []byte) (int, error) {
	f, err := os.Open("/dev/urandom")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return f.Read(b)
}

// ---------------------------------------------------------------------------
// 校验和
// ---------------------------------------------------------------------------

func checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func recomputeIPChecksum(pkt []byte) {
	ihl := int(pkt[0]&0x0f) * 4
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:12], checksum(pkt[:ihl]))
}

func recomputeUDPChecksum(pkt []byte, udpOff, udpLen int) {
	// 伪首部：src(4) dst(4) zero(1) proto(1) udpLen(2)
	var pseudo bytes.Buffer
	pseudo.Write(pkt[12:20])
	pseudo.WriteByte(0)
	pseudo.WriteByte(17)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(udpLen))
	pseudo.Write(l[:])
	pkt[udpOff+6], pkt[udpOff+7] = 0, 0
	sum := checksum(append(pseudo.Bytes(), pkt[udpOff:udpOff+udpLen]...))
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[udpOff+6:udpOff+8], sum)
}
