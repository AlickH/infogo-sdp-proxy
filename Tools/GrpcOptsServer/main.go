// gRPC 传输自检用的最小 h2c（HTTP/2 cleartext）服务端。
//
// 只服务我们自己的客户端探针，故意不引 x/net：
//   - HEADERS 里只解基础的字面量编码（客户端发的就是 literal-new-name），
//     拿到 :path 与 user-agent；
//   - 首个响应消息是 `META user-agent=<ua>`，之后把收到的每条 gRPC 消息
//     （protobuf Hunk{ data }）原样回显；
//   - PING 计数：默认回 ACK；`-no-ack` 时不回（用来验证客户端 ping 超时）；
//     `-ping-visible` 时把 PING 事件作为一条 DATA 消息发回，方便脚本断言。
//
// 用法：
//   grpc-opts-server -listen 127.0.0.1:PORT [-no-ack] [-ping-visible]
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

var (
	noAck       = flag.Bool("no-ack", false, "不回复 PING ACK（验证客户端超时）")
	pingVisible = flag.Bool("ping-visible", false, "把 PING 事件作为数据消息发回")
)

type h2Server struct {
	conn    net.Conn
	writeCh chan []byte
	streams      map[uint32]bool
	activeStream uint32
	ua           string
	pings   int
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "监听地址")
	flag.Parse()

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
		go serve(conn)
	}
}

func serve(conn net.Conn) {
	defer conn.Close()
	s := &h2Server{
		conn:    conn,
		writeCh: make(chan []byte, 64),
		streams: map[uint32]bool{},
	}
	go s.writer()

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
		header := make([]byte, 9)
		if _, err := io.ReadFull(conn, header); err != nil {
			if err != io.EOF {
				fmt.Printf("ERROR 读帧头: %v\n", err)
			}
			break
		}
		length := int(header[0])<<16 | int(header[1])<<8 | int(header[2])
		ftype := header[3]
		flags := header[4]
		stream := binary.BigEndian.Uint32(header[5:9]) & 0x7fffffff
		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(conn, payload); err != nil {
				fmt.Printf("ERROR 读帧体: %v\n", err)
				break
			}
		}
		switch ftype {
		case 0x4: // SETTINGS
			if flags&0x1 == 0 {
				s.queueFrame(0x4, 0x1, 0, nil)
			}
		case 0x1: // HEADERS
			s.handleHeaders(stream, payload)
		case 0x0: // DATA
			s.handleData(stream, payload)
		case 0x6: // PING
			if flags&0x1 != 0 {
				continue
			}
			s.pings++
			fmt.Printf("PING %d\n", s.pings)
			if !*noAck {
				s.queueFrame(0x6, 0x1, 0, payload)
				if *pingVisible {
					s.sendMessage(s.activeStream, fmt.Sprintf("PING %d\n", s.pings))
				}
			}
		case 0x7: // GOAWAY
			fmt.Println("GOAWAY")
			return
		default:
			// PRIORITY / RST_STREAM / WINDOW_UPDATE / 未知：忽略
		}
	}
	fmt.Printf("STATS user-agent=%q pings=%d\n", s.ua, s.pings)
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

func (s *h2Server) handleHeaders(stream uint32, payload []byte) {
	headers := decodeHeaders(payload)
	s.streams[stream] = true
	s.activeStream = stream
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
}

func (s *h2Server) handleData(stream uint32, payload []byte) {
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
	if !s.streams[stream] {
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
