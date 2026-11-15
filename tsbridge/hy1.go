package tsbridge

// Hysteria v1 原生客户端。
//
// ── 为什么不是直接引 github.com/apernet/hysteria/core v1.3.5 ─────────────
//
// 那个库锁死了 apernet/quic-go v0.34（2023），而 v0.34 在 Go 1.21+ 上
// 直接编译失败（internal/qtls 的版本闸门）。把 quic-go 钉回去会连累
// hysteria2（v2 core 需要 v0.63 的 API），所以这里按 v1 的线上协议
// （cs/protocol.go、client.go、stream.go）在现代 quic-go 上重写了客户端。
//
// 协议本身很简单，全部是 QUIC 应用层：
//
//   控制流（客户端开的第一条双向流）：
//     u8  version=3
//     u64 sendBPS | u64 recvBPS | u16 authLen | auth
//     ← u8 ok | u64 sendBPS | u64 recvBPS | u16 msgLen | msg
//
//   TCP：新开一条双向流，写 clientRequest{UDP:false, host, port}，
//        读 serverResponse{ok, udpSessionID, msg}；之后就是裸字节。
//
//   UDP：新开一条双向流，写 clientRequest{UDP:true}，读 serverResponse
//        拿到 udpSessionID；载荷走 QUIC DATAGRAM，帧格式 udpMessage
//        （sessionID/host/port/msgID/fragID/fragCount/data）。
//
// 与 v1 官方客户端的差异：不实现 Brutal 拥塞控制（客户端侧退化为
// quic-go 默认 CC；服务端仍按协商速率发送，功能不受影响）、不实现
// XPlus 混淆 / wechat、faketcp / 端口跳跃——这些配置在 Hy1New 里明确报错，
// 不做静默降级。

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go"
)

const hy1ProtocolVersion = uint8(3)

type hy1Config struct {
	Server     string
	Port       int
	Auth       []byte
	SNI        string
	Insecure   bool
	ALPN       []string
	UpBps      uint64
	DownBps    uint64
	FastOpen   bool
	DisableMTU bool
	Protocol   string
	Obfs       string
	Ports      string
}

type hy1Proxy struct {
	mu   sync.Mutex
	cfg  hy1Config
	conn *quic.Conn
}

var (
	hy1Mu      sync.Mutex
	hy1Proxies       = map[int32]*hy1Proxy{}
	hy1Next    int32 = 1
)

// Hy1New 解析 hysteria v1 配置并返回句柄；不会发起网络连接。
func Hy1New(configJSON string) (int32, error) {
	var mapping map[string]any
	if err := json.Unmarshal([]byte(configJSON), &mapping); err != nil {
		return -1, fmt.Errorf("配置解析失败: %w", err)
	}
	cfg, err := parseHy1Config(mapping)
	if err != nil {
		return -1, err
	}

	hy1Mu.Lock()
	id := hy1Next
	hy1Next++
	hy1Proxies[id] = &hy1Proxy{cfg: cfg}
	hy1Mu.Unlock()
	plogf("[hy1] 创建 handle=%d %s:%d", id, cfg.Server, cfg.Port)
	return id, nil
}

// Hy1Close 关闭句柄及其 QUIC 连接。
func Hy1Close(handle int32) {
	hy1Mu.Lock()
	p := hy1Proxies[handle]
	delete(hy1Proxies, handle)
	hy1Mu.Unlock()
	if p != nil {
		p.reset()
	}
}

// Hy1Dial 通过 hysteria v1 建立到 host:port 的 TCP 连接，返回 conn 句柄。
// 失败返回 -1（与 ProxyDial 一致）。
func Hy1Dial(handle int32, host string, port int32, timeoutMS int32) int32 {
	p := lookupHy1(handle)
	if p == nil {
		plogf("[hy1] 句柄 %d 不存在", handle)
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
		conn, err := p.dial(target, timeout)
		select {
		case ch <- dialResult{conn: conn, err: err}:
		case <-done:
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()

	var result dialResult
	select {
	case result = <-ch:
	case <-time.After(timeout):
		close(done)
		plogf("[hy1] 连接 %s 超时", target)
		return -1
	}
	close(done)
	if result.err != nil {
		plogf("[hy1] 连接 %s 失败: %v", target, result.err)
		return -1
	}

	connMu.Lock()
	id := connNext
	connNext++
	conns[id] = result.conn
	connClosed[id] = false
	connMu.Unlock()
	plogf("[hy1] 连接 %s handle=%d conn=%d", target, handle, id)
	return id
}

// Hy1Test 通过 hysteria v1 连接目标并返回耗时（毫秒）；失败返回 -1。
func Hy1Test(handle int32, host string, port int32, timeoutMS int32) int64 {
	start := time.Now()
	id := Hy1Dial(handle, host, port, timeoutMS)
	if id < 0 {
		return -1
	}
	ConnClose(id)
	return time.Since(start).Milliseconds()
}

func lookupHy1(handle int32) *hy1Proxy {
	hy1Mu.Lock()
	defer hy1Mu.Unlock()
	return hy1Proxies[handle]
}

func (p *hy1Proxy) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil {
		_ = p.conn.CloseWithError(0, "")
		p.conn = nil
	}
}

func (p *hy1Proxy) dial(target string, timeout time.Duration) (net.Conn, error) {
	conn, err := p.ensureConn(timeout)
	if err != nil {
		return nil, err
	}
	c, err := p.dialStream(conn, target, timeout)
	if err != nil {
		// 连接可能已失效（服务器重启/NAT 超时）：重连一次。
		p.reset()
		conn, err = p.ensureConn(timeout)
		if err != nil {
			return nil, err
		}
		return p.dialStream(conn, target, timeout)
	}
	return c, nil
}

func (p *hy1Proxy) dialStream(conn *quic.Conn, target string,
	timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("hysteria1 打开流失败: %w", err)
	}
	host, port := splitHostPortU16(target)
	request := make([]byte, 0, 5+len(host))
	request = append(request, 0) // UDP=false
	request = binary.BigEndian.AppendUint16(request, uint16(len(host)))
	request = append(request, host...)
	request = binary.BigEndian.AppendUint16(request, port)
	if _, err := stream.Write(request); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("hysteria1 发送请求失败: %w", err)
	}
	connWrap := &hy1TCPConn{stream: stream, conn: conn, fastOpen: p.cfg.FastOpen}
	if !p.cfg.FastOpen {
		if err := connWrap.readResponse(); err != nil {
			_ = connWrap.Close()
			return nil, err
		}
	}
	return connWrap, nil
}

func (p *hy1Proxy) ensureConn(timeout time.Duration) (*quic.Conn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil {
		return p.conn, nil
	}
	tlsConfig := &tls.Config{
		ServerName:         p.cfg.SNI,
		InsecureSkipVerify: p.cfg.Insecure,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         p.cfg.ALPN,
	}
	quicConfig := &quic.Config{
		InitialStreamReceiveWindow:     4 * 1024 * 1024,
		MaxStreamReceiveWindow:         16 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		KeepAlivePeriod:                10 * time.Second,
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           1200,
		DisablePathMTUDiscovery:        p.cfg.DisableMTU,
	}
	addr := net.JoinHostPort(p.cfg.Server, strconv.Itoa(p.cfg.Port))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, tlsConfig, quicConfig)
	if err != nil {
		return nil, fmt.Errorf("hysteria1 连接失败: %w", err)
	}
	if err := hy1ControlHandshake(conn, p.cfg.Auth, p.cfg.UpBps, p.cfg.DownBps, timeout); err != nil {
		_ = conn.CloseWithError(2, "auth error")
		return nil, err
	}
	p.conn = conn
	plogf("[hy1] 已连接 %s:%d", p.cfg.Server, p.cfg.Port)
	return conn, nil
}

// hy1ControlHandshake 完成 v1 的版本 + 认证 + 速率协商。
func hy1ControlHandshake(conn *quic.Conn, auth []byte, up, down uint64,
	timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("hysteria1 控制流失败: %w", err)
	}
	defer stream.Close()

	hello := make([]byte, 0, 1+8+8+2+len(auth))
	hello = append(hello, hy1ProtocolVersion)
	hello = binary.BigEndian.AppendUint64(hello, up)
	hello = binary.BigEndian.AppendUint64(hello, down)
	hello = binary.BigEndian.AppendUint16(hello, uint16(len(auth)))
	hello = append(hello, auth...)
	if _, err := stream.Write(hello); err != nil {
		return fmt.Errorf("hysteria1 认证请求失败: %w", err)
	}

	header := make([]byte, 1+8+8+2)
	if _, err := io.ReadFull(stream, header); err != nil {
		return fmt.Errorf("hysteria1 读取认证响应失败: %w", err)
	}
	ok := header[0] != 0
	messageLen := binary.BigEndian.Uint16(header[17:19])
	message := make([]byte, messageLen)
	if messageLen > 0 {
		if _, err := io.ReadFull(stream, message); err != nil {
			return fmt.Errorf("hysteria1 读取认证消息失败: %w", err)
		}
	}
	if !ok {
		return fmt.Errorf("hysteria1 认证失败: %s", string(message))
	}
	return nil
}

// MARK: - TCP 连接

type hy1TCPConn struct {
	stream      *quic.Stream
	conn        *quic.Conn
	fastOpen    bool
	established bool
	closeOnce   sync.Once
}

func (c *hy1TCPConn) readResponse() error {
	if c.established {
		return nil
	}
	header := make([]byte, 1+4+2)
	if _, err := io.ReadFull(c.stream, header); err != nil {
		return fmt.Errorf("hysteria1 读取响应失败: %w", err)
	}
	ok := header[0] != 0
	messageLen := binary.BigEndian.Uint16(header[5:7])
	message := make([]byte, messageLen)
	if messageLen > 0 {
		if _, err := io.ReadFull(c.stream, message); err != nil {
			return fmt.Errorf("hysteria1 读取响应消息失败: %w", err)
		}
	}
	if !ok {
		return fmt.Errorf("hysteria1 服务端拒绝: %s", string(message))
	}
	c.established = true
	return nil
}

func (c *hy1TCPConn) Read(b []byte) (int, error) {
	if !c.established {
		if err := c.readResponse(); err != nil {
			return 0, err
		}
	}
	return c.stream.Read(b)
}

func (c *hy1TCPConn) Write(b []byte) (int, error) {
	return c.stream.Write(b)
}

// Close 关闭整条连接（读侧也要取消，否则 relay 的 io.Copy 会永远阻塞）。
func (c *hy1TCPConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.stream.CancelRead(0)
		err = c.stream.Close()
	})
	return err
}

// CloseWrite 只发 FIN，读侧保持可用（relay 依赖半关闭）。
func (c *hy1TCPConn) CloseWrite() error {
	return c.stream.Close()
}

func (c *hy1TCPConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *hy1TCPConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

func (c *hy1TCPConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *hy1TCPConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *hy1TCPConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

// MARK: - UDP（QUIC DATAGRAM）

type hy1UDPSession struct {
	stream    *quic.Stream
	conn      *quic.Conn
	sessionID uint32
	messages  chan hy1UDPMessage
	closed    chan struct{}
	closeOnce sync.Once
}

type hy1UDPMessage struct {
	Host string
	Port uint16
	Data []byte
}

var (
	hy1UDPMu   sync.Mutex
	hy1UDPs          = map[int32]*hy1UDPSession{}
	hy1UDPNext int32 = 1
	// 每条 QUIC 连接只允许一个 ReceiveDatagram 在途；这些循环按
	// sessionID 分发到各自的会话。
	hy1UDPLoops = map[*quic.Conn]struct{}{}
)

// Hy1UDPNew 为句柄创建一个 Hysteria v1 UDP 会话（QUIC DATAGRAM）。
func Hy1UDPNew(handle int32) (int32, error) {
	p := lookupHy1(handle)
	if p == nil {
		return -1, fmt.Errorf("hysteria1 句柄 %d 不存在", handle)
	}
	session, err := p.openUDPSession()
	if err != nil {
		// 连接可能已失效：重置后重试一次（与 TCP 的 dial 一致）。
		p.reset()
		session, err = p.openUDPSession()
		if err != nil {
			return -1, err
		}
	}

	hy1UDPMu.Lock()
	startLoop := false
	if _, ok := hy1UDPLoops[session.conn]; !ok {
		hy1UDPLoops[session.conn] = struct{}{}
		startLoop = true
	}
	id := hy1UDPNext
	hy1UDPNext++
	hy1UDPs[id] = session
	hy1UDPMu.Unlock()

	if startLoop {
		go hy1UDPReceiveLoop(session.conn)
	}
	plogf("[hy1] UDP 会话 handle=%d session=%d udp=%d", handle, session.sessionID, id)
	return id, nil
}

func (p *hy1Proxy) openUDPSession() (*hy1UDPSession, error) {
	timeout := 15 * time.Second
	conn, err := p.ensureConn(timeout)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("hysteria1 UDP 流失败: %w", err)
	}
	// clientRequest{UDP:true, hostLen:0, port:0}
	request := []byte{1, 0, 0, 0, 0}
	if _, err := stream.Write(request); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("hysteria1 UDP 请求失败: %w", err)
	}
	// serverResponse{OK, UDPSessionID, MessageLen, Message}
	header := make([]byte, 1+4+2)
	if _, err := io.ReadFull(stream, header); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("hysteria1 UDP 响应失败: %w", err)
	}
	if header[0] == 0 {
		messageLen := binary.BigEndian.Uint16(header[5:7])
		message := make([]byte, messageLen)
		if messageLen > 0 {
			_, _ = io.ReadFull(stream, message)
		}
		_ = stream.Close()
		return nil, fmt.Errorf("hysteria1 UDP 被拒绝: %s", string(message))
	}
	return &hy1UDPSession{
		stream:    stream,
		conn:      conn,
		sessionID: binary.BigEndian.Uint32(header[1:5]),
		messages:  make(chan hy1UDPMessage, 1024),
		closed:    make(chan struct{}),
	}, nil
}

// hy1Defragger 按官方 v1 客户端的语义重组分片（msgID 标识一组分片）。
type hy1Defragger struct {
	msgID uint16
	frags []*hy1UDPMessage
	count uint8
}

func (d *hy1Defragger) Feed(frame hy1UDPFrame) *hy1UDPMessage {
	message := frame.message
	if frame.fragCount <= 1 {
		return &message
	}
	if frame.fragID >= frame.fragCount {
		return nil
	}
	if frame.msgID != d.msgID || frame.fragCount != uint8(len(d.frags)) {
		d.msgID = frame.msgID
		d.frags = make([]*hy1UDPMessage, frame.fragCount)
		d.count = 1
		d.frags[frame.fragID] = &message
	} else if d.frags[frame.fragID] == nil {
		d.frags[frame.fragID] = &message
		d.count++
		if int(d.count) == len(d.frags) {
			var data []byte
			for _, fragment := range d.frags {
				data = append(data, fragment.Data...)
			}
			message.Data = data
			return &message
		}
	}
	return nil
}

// hy1UDPReceiveLoop 读取连接级 DATAGRAM，重组后按 session 分发。
func hy1UDPReceiveLoop(conn *quic.Conn) {
	defraggers := map[uint32]*hy1Defragger{}
	for {
		payload, err := conn.ReceiveDatagram(context.Background())
		if err != nil {
			break
		}
		frame, ok := parseHy1UDPFrame(payload)
		if !ok {
			continue
		}
		defragger := defraggers[frame.sessionID]
		if defragger == nil {
			defragger = &hy1Defragger{}
			defraggers[frame.sessionID] = defragger
		}
		message := defragger.Feed(frame)
		if message == nil {
			continue
		}
		hy1UDPMu.Lock()
		var target *hy1UDPSession
		for _, session := range hy1UDPs {
			if session.conn == conn && session.sessionID == frame.sessionID {
				target = session
				break
			}
		}
		hy1UDPMu.Unlock()
		if target == nil {
			continue
		}
		select {
		case target.messages <- *message:
		default:
			// 队列满时丢弃（与官方客户端一致，避免拖垮整个连接）。
		}
	}
	// 连接结束：这条连接上的所有会话关闭。
	hy1UDPMu.Lock()
	sessions := make([]*hy1UDPSession, 0)
	for id, session := range hy1UDPs {
		if session.conn == conn {
			sessions = append(sessions, session)
			delete(hy1UDPs, id)
		}
	}
	delete(hy1UDPLoops, conn)
	hy1UDPMu.Unlock()
	for _, session := range sessions {
		session.close()
	}
}

// Hy1UDPSend 发送一个 UDP 载荷到 host:port。
func Hy1UDPSend(udp int32, host string, port int32, payload []byte) error {
	hy1UDPMu.Lock()
	session := hy1UDPs[udp]
	hy1UDPMu.Unlock()
	if session == nil {
		return fmt.Errorf("hysteria1 UDP 会话 %d 不存在", udp)
	}
	return session.send(host, uint16(port), payload)
}

// Hy1UDPRead 阻塞读取一个 UDP 响应；返回 JSON：
// {"data":"<base64>","addr":"host:port"}（与 Hy2UDPRead 同格式）。
func Hy1UDPRead(udp int32) (string, error) {
	hy1UDPMu.Lock()
	session := hy1UDPs[udp]
	hy1UDPMu.Unlock()
	if session == nil {
		return "", fmt.Errorf("hysteria1 UDP 会话 %d 不存在", udp)
	}
	select {
	case message := <-session.messages:
		out, err := json.Marshal(map[string]string{
			"data": base64.StdEncoding.EncodeToString(message.Data),
			"addr": net.JoinHostPort(message.Host, strconv.Itoa(int(message.Port))),
		})
		if err != nil {
			return "", err
		}
		return string(out), nil
	case <-session.closed:
		return "", fmt.Errorf("hysteria1 UDP 会话已关闭")
	}
}

// Hy1UDPClose 关闭一个 UDP 会话。
func Hy1UDPClose(udp int32) {
	hy1UDPMu.Lock()
	session := hy1UDPs[udp]
	delete(hy1UDPs, udp)
	hy1UDPMu.Unlock()
	if session != nil {
		session.close()
	}
}

func (s *hy1UDPSession) send(host string, port uint16, payload []byte) error {
	message := hy1UDPMessage{Host: host, Port: port, Data: payload}
	frame := encodeHy1UDPMessage(s.sessionID, message, 0, 0, 1)
	if err := s.conn.SendDatagram(frame); err != nil {
		var tooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &tooLarge) {
			return err
		}
		fragments := fragmentHy1UDPMessage(s.sessionID, message,
			int(tooLarge.MaxDatagramPayloadSize))
		for _, fragment := range fragments {
			if err := s.conn.SendDatagram(fragment); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *hy1UDPSession) close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.stream.CancelRead(0)
		_ = s.stream.Close()
	})
}

// udpMessage 的线上编码（v1 的 struc 结构，大端）：
//
//	u32 sessionID | u16 hostLen | host | u16 port | u16 msgID |
//	u8 fragID | u8 fragCount | u16 dataLen | data
const hy1UDPMessageHeaderSize = 13

func encodeHy1UDPMessage(sessionID uint32, message hy1UDPMessage,
	msgID uint16, fragID, fragCount uint8) []byte {
	host := []byte(message.Host)
	out := make([]byte, 0, hy1UDPMessageHeaderSize+len(host)+len(message.Data))
	out = binary.BigEndian.AppendUint32(out, sessionID)
	out = binary.BigEndian.AppendUint16(out, uint16(len(host)))
	out = append(out, host...)
	out = binary.BigEndian.AppendUint16(out, message.Port)
	out = binary.BigEndian.AppendUint16(out, msgID)
	out = append(out, fragID, fragCount)
	out = binary.BigEndian.AppendUint16(out, uint16(len(message.Data)))
	out = append(out, message.Data...)
	return out
}

type hy1UDPFrame struct {
	sessionID uint32
	msgID     uint16
	fragID    uint8
	fragCount uint8
	message   hy1UDPMessage
}

func parseHy1UDPFrame(payload []byte) (hy1UDPFrame, bool) {
	if len(payload) < hy1UDPMessageHeaderSize {
		return hy1UDPFrame{}, false
	}
	frame := hy1UDPFrame{sessionID: binary.BigEndian.Uint32(payload[0:4])}
	pos := 4
	hostLen := int(binary.BigEndian.Uint16(payload[pos:]))
	pos += 2
	if len(payload) < pos+hostLen+hy1UDPMessageHeaderSize-6 {
		return hy1UDPFrame{}, false
	}
	frame.message.Host = string(payload[pos : pos+hostLen])
	pos += hostLen
	frame.message.Port = binary.BigEndian.Uint16(payload[pos:])
	pos += 2
	frame.msgID = binary.BigEndian.Uint16(payload[pos:])
	pos += 2
	frame.fragID = payload[pos]
	frame.fragCount = payload[pos+1]
	pos += 2
	payloadLen := int(binary.BigEndian.Uint16(payload[pos:]))
	pos += 2
	if len(payload) < pos+payloadLen {
		return hy1UDPFrame{}, false
	}
	frame.message.Data = payload[pos : pos+payloadLen]
	return frame, true
}

func fragmentHy1UDPMessage(sessionID uint32, message hy1UDPMessage,
	maxSize int) [][]byte {
	headerSize := hy1UDPMessageHeaderSize + len(message.Host)
	if maxSize <= headerSize+1 {
		return nil
	}
	maxPayload := maxSize - headerSize
	count := (len(message.Data) + maxPayload - 1) / maxPayload
	if count > 255 {
		return nil
	}
	msgID := uint16(1)
	fragments := make([][]byte, 0, count)
	for index := 0; index < count; index++ {
		offset := index * maxPayload
		take := len(message.Data) - offset
		if take > maxPayload {
			take = maxPayload
		}
		fragment := message
		fragment.Data = message.Data[offset : offset+take]
		fragments = append(fragments, encodeHy1UDPMessage(sessionID, fragment,
			msgID, uint8(index), uint8(count)))
	}
	return fragments
}

func splitHostPortU16(target string) (string, uint16) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return target, 0
	}
	port, _ := strconv.Atoi(portText)
	return host, uint16(port)
}

func parseHy1Config(m map[string]any) (hy1Config, error) {
	cfg := hy1Config{
		Server:     stringField(m, "server"),
		Port:       intField(m, "port"),
		SNI:        stringField(m, "sni"),
		Insecure:   boolField(m, "skip-cert-verify", "insecure"),
		UpBps:      hy1Bandwidth(m, "up", "up-speed"),
		DownBps:    hy1Bandwidth(m, "down", "down-speed"),
		FastOpen:   boolField(m, "fast-open"),
		DisableMTU: boolField(m, "disable-mtu-discovery"),
		Protocol:   strings.ToLower(stringField(m, "protocol", "obfs-protocol")),
		Obfs:       stringField(m, "obfs"),
		Ports:      stringField(m, "ports"),
	}
	if cfg.Server == "" {
		return cfg, fmt.Errorf("hysteria 缺少 server")
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return cfg, fmt.Errorf("hysteria 端口无效")
	}
	if cfg.SNI == "" {
		cfg.SNI = cfg.Server
	}
	if cfg.Protocol != "" && cfg.Protocol != "udp" {
		return cfg, fmt.Errorf("hysteria 原生只支持 protocol=udp，收到 %q", cfg.Protocol)
	}
	if cfg.Obfs != "" {
		return cfg, fmt.Errorf("hysteria 原生不支持 obfs（XPlus）")
	}
	if cfg.Ports != "" {
		return cfg, fmt.Errorf("hysteria 原生未实现端口跳跃（ports）")
	}
	if cfg.UpBps == 0 || cfg.DownBps == 0 {
		return cfg, fmt.Errorf("hysteria 需要 up/down（例如 \"100 Mbps\"）")
	}
	cfg.ALPN = stringListField(m, "alpn")
	if len(cfg.ALPN) == 0 {
		cfg.ALPN = []string{"hysteria"}
	}

	authString := firstString(m, "auth-str")
	if raw := firstString(m, "auth"); raw != "" {
		decoded, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return cfg, fmt.Errorf("hysteria auth 不是合法 base64: %w", err)
		}
		cfg.Auth = decoded
	} else {
		cfg.Auth = []byte(authString)
	}
	return cfg, nil
}

// hy1Bandwidth 读 mihomo 的 up/down（字符串，如 "100 Mbps"）或
// Stash 兼容写法 up-speed/down-speed（Mbps 整数）。
func hy1Bandwidth(m map[string]any, key, speedKey string) uint64 {
	if raw, ok := m[speedKey]; ok {
		switch n := raw.(type) {
		case float64:
			if n > 0 {
				return uint64(n * 125000)
			}
		case int:
			if n > 0 {
				return uint64(n) * 125000
			}
		case string:
			if parsed, err := strconv.Atoi(strings.TrimSpace(n)); err == nil && parsed > 0 {
				return uint64(parsed) * 125000
			}
		}
	}
	return bandwidthField(m, key)
}
