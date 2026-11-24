// gRPC 传输自检用的最小 h2c（HTTP/2 cleartext）服务端。
//
// 只服务我们自己的客户端探针，故意不引 x/net：
//   - HEADERS 里只解基础的字面量编码（客户端发的就是 literal-new-name），
//     拿到 :path 与 user-agent；
//   - 首个响应消息是 `META user-agent=<ua>`，之后把收到的每条 gRPC 消息
//     （protobuf Hunk{ data }）原样回显；
//   - PING 计数：默认回 ACK；`-no-ack` 时不回（用来验证客户端 ping 超时）；
//     `-ping-visible` 时把 PING 事件作为一条 DATA 消息发回，方便脚本断言；
//   - 连接/stream 统计（gun 连接池自检用）：每条 TCP 连接一个编号，统计该
//     连接上的总 stream 数、最大并发 stream 数；收到 SIGTERM/SIGINT 时打印
//     `SUMMARY tcp_conns=… max_conn_active=… total_streams=…`；
//   - `-idle-close-seconds N`：N 秒没有收到任何帧就主动关连接（验证客户端
//     连接池在服务端断开后能自愈）。
//
// 用法：
//
//	grpc-opts-server -listen 127.0.0.1:PORT [-no-ack] [-ping-visible]
//	                 [-idle-close-seconds N]
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

var (
	noAck       = flag.Bool("no-ack", false, "不回复 PING ACK（验证客户端超时）")
	pingVisible = flag.Bool("ping-visible", false, "把 PING 事件作为数据消息发回")
	idleClose   = flag.Int("idle-close-seconds", 0,
		">0 时连接空闲这么多秒后主动关闭（验证连接池自愈）")
)

type stats struct {
	mu            sync.Mutex
	tcpConns      int
	totalStreams  int
	maxConnActive int
}

var global stats

type h2Server struct {
	conn       net.Conn
	id         int
	writeCh    chan []byte
	streams    map[uint32]bool
	lastStream uint32
	ua         string
	pings      int
	maxActive  int
	total      int
}

func (s *stats) connOpened() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tcpConns++
	return s.tcpConns
}

func (s *stats) streamOpened() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.totalStreams++
}

func (s *stats) connClosed(maxActive int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxActive > s.maxConnActive {
		s.maxConnActive = maxActive
	}
}

func (s *stats) summary() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprintf("SUMMARY tcp_conns=%d max_conn_active=%d total_streams=%d",
		s.tcpConns, s.maxConnActive, s.totalStreams)
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "监听地址")
	flag.Parse()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		fmt.Println(global.summary())
		os.Exit(0)
	}()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("READY %s\n", ln.Addr().String())
	for {
		conn, err := ln.Accept()
		if err != nil {
			fmt.Fprintf(os.Stderr, "accept: %v\n", err)
			os.Exit(1)
		}
		go serve(conn, global.connOpened())
	}
}

func serve(conn net.Conn, id int) {
	defer conn.Close()
	s := &h2Server{
		conn:    conn,
		id:      id,
		writeCh: make(chan []byte, 256),
		streams: map[uint32]bool{},
	}
	go s.writer()
	fmt.Printf("CONN #%d remote=%s\n", id, conn.RemoteAddr())

	defer func() {
		global.connClosed(s.maxActive)
		fmt.Printf("CONN_CLOSED #%d max_active=%d total_streams=%d\n",
			id, s.maxActive, s.total)
	}()

	buf := make([]byte, len(preface))
	if _, err := io.ReadFull(conn, buf); err != nil {
		fmt.Printf("ERROR 读 preface: %v\n", err)
		return
	}
	if string(buf) != preface {
		fmt.Printf("ERROR preface 不匹配: %q\n", string(buf))
		return
	}
	// 服务端 SETTINGS：INITIAL_WINDOW_SIZE=1MB、MAX_CONCURRENT_STREAMS=100。
	settings := []byte{0x00, 0x04, 0x00, 0x10, 0x00, 0x00,
		0x00, 0x03, 0x00, 0x00, 0x00, 0x64}
	s.queueFrame(0x4, 0, 0, settings)

	for {
		if *idleClose > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(
				time.Duration(*idleClose) * time.Second))
		}
		header := make([]byte, 9)
		if _, err := io.ReadFull(conn, header); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				fmt.Printf("IDLE_CLOSE #%d\n", id)
			} else if err != io.EOF {
				fmt.Printf("ERROR 读帧头: %v\n", err)
			}
			return
		}
		length := int(header[0])<<16 | int(header[1])<<8 | int(header[2])
		ftype := header[3]
		flags := header[4]
		stream := binary.BigEndian.Uint32(header[5:9]) & 0x7fffffff
		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(conn, payload); err != nil {
				fmt.Printf("ERROR 读帧体: %v\n", err)
				return
			}
		}
		switch ftype {
		case 0x4: // SETTINGS
			if flags&0x1 == 0 {
				s.queueFrame(0x4, 0x1, 0, nil)
			}
		case 0x1: // HEADERS
			s.handleHeaders(stream, flags, payload)
		case 0x0: // DATA
			if length > 0 {
				var wu [4]byte
				binary.BigEndian.PutUint32(wu[:], uint32(length)&0x7fffffff)
				s.queueFrame(0x8, 0, 0, wu[:])
				if stream != 0 {
					s.queueFrame(0x8, 0, stream, wu[:])
				}
			}
			s.handleData(stream, flags, payload)
		case 0x3: // RST_STREAM
			s.closeStream(stream)
		case 0x6: // PING
			if flags&0x1 != 0 {
				continue
			}
			s.pings++
			fmt.Printf("PING %d\n", s.pings)
			if !*noAck {
				s.queueFrame(0x6, 0x1, 0, payload)
				if *pingVisible {
					s.sendMessage(s.lastStream, fmt.Sprintf("PING %d\n", s.pings))
				}
			}
		case 0x7: // GOAWAY
			fmt.Printf("GOAWAY #%d\n", id)
			return
		default:
			// PRIORITY / WINDOW_UPDATE / 未知：忽略
		}
	}
}

func (s *h2Server) writer() {
	for frame := range s.writeCh {
		if _, err := s.conn.Write(frame); err != nil {
			return
		}
	}
}

func (s *h2Server) queueFrame(ftype, flags byte, stream uint32, payload []byte) {
	length := len(payload)
	frame := make([]byte, 9+length)
	frame[0] = byte(length >> 16)
	frame[1] = byte(length >> 8)
	frame[2] = byte(length)
	frame[3] = ftype
	frame[4] = flags
	binary.BigEndian.PutUint32(frame[5:9], stream&0x7fffffff)
	copy(frame[9:], payload)
	s.writeCh <- frame
}

func (s *h2Server) openStream(stream uint32) {
	if s.streams[stream] {
		return
	}
	s.streams[stream] = true
	s.lastStream = stream
	s.total++
	global.streamOpened()
	if len(s.streams) > s.maxActive {
		s.maxActive = len(s.streams)
	}
	fmt.Printf("STREAM_OPEN conn=#%d stream=%d active=%d\n",
		s.id, stream, len(s.streams))
}

func (s *h2Server) closeStream(stream uint32) {
	if !s.streams[stream] {
		return
	}
	delete(s.streams, stream)
	fmt.Printf("STREAM_CLOSE conn=#%d stream=%d active=%d\n",
		s.id, stream, len(s.streams))
}

// decodeHeaders 只解客户端用到的字面量编码：0x00 + len(name) + name + len(value) + value。
func decodeHeaders(payload []byte) map[string]string {
	headers := map[string]string{}
	for len(payload) > 0 {
		if payload[0] != 0x00 || len(payload) < 2 {
			break
		}
		nameLen := int(payload[1])
		if len(payload) < 2+nameLen+1 {
			break
		}
		name := string(payload[2 : 2+nameLen])
		offset := 2 + nameLen
		valueLen := int(payload[offset])
		offset++
		if len(payload) < offset+valueLen {
			break
		}
		headers[strings.ToLower(name)] = string(payload[offset : offset+valueLen])
		payload = payload[offset+valueLen:]
	}
	return headers
}

func (s *h2Server) handleHeaders(stream uint32, flags byte, payload []byte) {
	headers := decodeHeaders(payload)
	s.openStream(stream)
	if ua, ok := headers["user-agent"]; ok {
		s.ua = ua
	}
	fmt.Printf("REQUEST path=%s user-agent=%q\n",
		headers[":path"], headers["user-agent"])

	if strings.HasPrefix(headers[":path"], "/") {
		// 响应头：:status 200 + content-type application/grpc
		var block []byte
		appendLiteral := func(name, value string) {
			block = append(block, 0x00, byte(len(name)))
			block = append(block, []byte(name)...)
			block = append(block, byte(len(value)))
			block = append(block, []byte(value)...)
		}
		appendLiteral(":status", "200")
		appendLiteral("content-type", "application/grpc")
		s.queueFrame(0x1, 0x4, stream, block)
		s.sendMessage(stream, "META user-agent="+headers["user-agent"]+"\n")
	}
	if flags&0x1 != 0 { // HEADERS 带 END_STREAM
		s.closeStream(stream)
	}
}

func (s *h2Server) handleData(stream uint32, flags byte, payload []byte) {
	s.openStream(stream)
	for len(payload) >= 5 {
		length := int(binary.BigEndian.Uint32(payload[1:5]))
		if length < 0 || len(payload) < 5+length {
			return
		}
		body := payload[5 : 5+length]
		payload = payload[5+length:]
		if data, ok := hunkData(body); ok {
			fmt.Printf("DATA %d\n", len(data))
			s.sendMessage(stream, string(data))
		}
	}
	if flags&0x1 != 0 { // END_STREAM
		s.closeStream(stream)
	}
}

// hunkData 解 protobuf Hunk{ data: bytes }（field 1, wire type 2）。
func hunkData(body []byte) ([]byte, bool) {
	offset := 0
	for offset < len(body) {
		tag, n := readVarint(body[offset:])
		if n <= 0 {
			return nil, false
		}
		offset += n
		field := tag >> 3
		wire := tag & 7
		switch wire {
		case 0:
			_, n = readVarint(body[offset:])
			if n <= 0 {
				return nil, false
			}
			offset += n
		case 2:
			length, n := readVarint(body[offset:])
			if n <= 0 || offset+n+int(length) > len(body) {
				return nil, false
			}
			offset += n
			data := body[offset : offset+int(length)]
			offset += int(length)
			if field == 1 {
				return data, true
			}
		default:
			return nil, false
		}
	}
	return nil, false
}

func readVarint(data []byte) (uint64, int) {
	var result uint64
	var shift uint
	for i, b := range data {
		result |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return result, i + 1
		}
		shift += 7
		if shift > 63 {
			return 0, -1
		}
	}
	return 0, -1
}

func appendVarint(dst []byte, value int) []byte {
	v := uint64(value)
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		dst = append(dst, b)
		if v == 0 {
			return dst
		}
	}
}

// sendMessage 发一条 gRPC 消息：0x00 + u32(protoLen) + protobuf Hunk{data}。
func (s *h2Server) sendMessage(stream uint32, text string) {
	if stream == 0 || !s.streams[stream] {
		return
	}
	data := []byte(text)
	proto := []byte{0x0a}
	proto = appendVarint(proto, len(data))
	proto = append(proto, data...)
	message := make([]byte, 5+len(proto))
	message[0] = 0x00
	binary.BigEndian.PutUint32(message[1:5], uint32(len(proto)))
	copy(message[5:], proto)
	s.queueFrame(0x0, 0, stream, message)
}
