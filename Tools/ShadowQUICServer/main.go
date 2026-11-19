// ShadowQuic 自检用的最小 Go 服务端：JLS + QUIC + TCP connect 回显。
//
// 这不是生产服务端，只用于验证原生客户端的 JLS 握手、命令字与流语义：
//   - 服务端用 metacubex/jls-tls 的 JLSConfig 校验 ClientHello/ServerHello
//     的 random 认证，客户端未通过 JLS 时握手直接失败；
//   - 每条 QUIC 流读首字节 command（0x01）+ SOCKS5 地址，拨号后双向转发；
//   - 内置一个 TCP echo 服务，供 1MB 回显测试使用。
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	quic "github.com/metacubex/jls-quic-go"
	jlstls "github.com/metacubex/jls-tls"
)

var jlsUser jlstls.JLSUser

func main() {
	addr := flag.String("addr", "127.0.0.1:14433", "QUIC listen address")
	echoAddr := flag.String("echo", "127.0.0.1:18080", "built-in TCP echo address")
	udpEchoAddr := flag.String("udp-echo", "", "built-in UDP echo address (empty disables)")
	username := flag.String("user", "alice", "JLS username")
	password := flag.String("pass", "s3cret", "JLS password")
	allow0RTT := flag.Bool("allow-0rtt", false,
		"accept 0-RTT and issue 0-RTT-capable tickets")
	ticketKey := flag.String("ticket-key", "",
		"fixed 32-byte TLS session ticket key as 64 hex chars (survives restart)")
	flag.Parse()
	jlsUser = jlstls.JLSUser{Username: *username, Password: *password}

	echoListener, err := net.Listen("tcp", *echoAddr)
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			conn, err := echoListener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				io.Copy(conn, conn)
			}(conn)
		}
	}()

	if *udpEchoAddr != "" {
		udpConn, err := net.ListenPacket("udp", *udpEchoAddr)
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			buf := make([]byte, 65535)
			for {
				n, from, err := udpConn.ReadFrom(buf)
				if err != nil {
					return
				}
				udpConn.WriteTo(buf[:n], from)
			}
		}()
	}

	cert, err := selfSigned()
	if err != nil {
		log.Fatal(err)
	}
	tlsConfig := &jlstls.Config{
		Certificates: []jlstls.Certificate{cert},
		NextProtos:   []string{"h3"},
		MinVersion:   jlstls.VersionTLS13,
		JLSConfig: &jlstls.JLSConfig{
			Enable: true,
			Users:  []jlstls.JLSUser{jlsUser},
		},
	}
	if *ticketKey != "" {
		raw, err := hex.DecodeString(*ticketKey)
		if err != nil || len(raw) != len(tlsConfig.SessionTicketKey) {
			log.Fatalf("ticket-key 必须是 %d 个 hex 字符", len(tlsConfig.SessionTicketKey)*2)
		}
		copy(tlsConfig.SessionTicketKey[:], raw)
	}

	packetConn, err := net.ListenPacket("udp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	listener, err := quic.Listen(packetConn, tlsConfig, &quic.Config{
		MaxIncomingStreams: 1024,
		Allow0RTT:          *allow0RTT,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("READY quic=%s echo=%s\n", *addr, *echoAddr)
	os.Stdout.Sync()
	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			log.Printf("accept: %v", err)
			return
		}
		go handleConnection(conn)
	}
}

func handleConnection(conn *quic.Conn) {
	state := conn.ConnectionState()
	fmt.Printf("CONN jls=%d user=%q sni=%q alpn=%q 0rtt=%t resumed=%t\n",
		state.TLS.JLS.Status, state.TLS.JLS.User, state.TLS.ServerName,
		state.TLS.NegotiatedProtocol, state.Used0RTT, state.TLS.DidResume)
	os.Stdout.Sync()
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go handleStream(conn, stream)
	}
}

func handleStream(conn *quic.Conn, stream *quic.Stream) {
	defer stream.Close()
	var command [1]byte
	if _, err := io.ReadFull(stream, command[:]); err != nil {
		return
	}
	target, err := readSocksAddr(stream)
	if err != nil {
		log.Printf("read addr: %v", err)
		return
	}
	fmt.Printf("STREAM cmd=%#x target=%s 0rtt=%t\n", command[0], target,
		conn.ConnectionState().Used0RTT)
	os.Stdout.Sync()
	if command[0] == 0x04 {
		// CommandAssociateStream：控制流后续是「地址 + u16 id」映射。
		handleUDPAssociation(conn, stream)
		return
	}
	if command[0] != 0x01 {
		return
	}
	remote, err := net.Dial("tcp", target)
	if err != nil {
		log.Printf("dial %s: %v", target, err)
		return
	}
	defer remote.Close()
	done := make(chan struct{})
	go func() {
		io.Copy(remote, stream)
		if tcp, ok := remote.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
		close(done)
	}()
	io.Copy(stream, remote)
	<-done
}

func readSocksAddr(reader io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(reader, atyp[:]); err != nil {
		return "", err
	}
	var host string
	switch atyp[0] {
	case 0x01:
		raw := make([]byte, 4)
		if _, err := io.ReadFull(reader, raw); err != nil {
			return "", err
		}
		host = net.IP(raw).String()
	case 0x03:
		var length [1]byte
		if _, err := io.ReadFull(reader, length[:]); err != nil {
			return "", err
		}
		raw := make([]byte, int(length[0]))
		if _, err := io.ReadFull(reader, raw); err != nil {
			return "", err
		}
		host = string(raw)
	case 0x04:
		raw := make([]byte, 16)
		if _, err := io.ReadFull(reader, raw); err != nil {
			return "", err
		}
		host = net.IP(raw).String()
	default:
		return "", fmt.Errorf("bad atyp %#x", atyp[0])
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(reader, portBytes[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", binary.BigEndian.Uint16(portBytes[:]))), nil
}

// writeSocksAddr writes a SOCKS5 address (ATYP + addr + u16 port) to the control
// stream, matching mihomo's WriteUDPControl.
func writeSocksAddr(w io.Writer, address string) error {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("bad port %q", portText)
	}
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, 0x01)
			out = append(out, ip4...)
		} else {
			out = append(out, 0x04)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("host too long: %s", host)
		}
		out = append(out, 0x03, byte(len(host)))
		out = append(out, []byte(host)...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	out = append(out, portBytes[:]...)
	_, err = w.Write(out)
	return err
}

// handleUDPAssociation implements the ShadowQuic UDP "stream" association used
// by the native client: the control stream carries (socks5 addr, id) pairs and
// the client sends datagrams on unidirectional streams as u16 len + payload.
// Replies use a server-allocated id, mirroring mihomo: the server first writes
// (reply addr, id) on the control stream, then returns each reply on its own
// unidirectional stream (u16 id header, then u16 len + payload).
func handleUDPAssociation(conn *quic.Conn, control *quic.Stream) {
	assoc := &udpAssociation{
		conn:    conn,
		control: control,
		targets: make(map[uint16]string),
		udp:     make(map[uint16]*net.UDPConn),
		send:    make(map[uint16]*quic.SendStream),
		sendIDs: make(map[string]uint16),
	}
	defer assoc.close()

	go assoc.controlLoop(control)
	for {
		stream, err := conn.AcceptUniStream(context.Background())
		if err != nil {
			return
		}
		go assoc.uniLoop(stream)
	}
}

type udpAssociation struct {
	conn *quic.Conn

	mu      sync.Mutex
	targets map[uint16]string
	udp     map[uint16]*net.UDPConn
	send    map[uint16]*quic.SendStream

	// 与 mihomo transport/shadowquic 一致：服务端回包使用自己分配的 u16 id，
	// 先把「目标地址 + id」写到控制流，再在单向流首 2 字节写同一个 id。
	control    *quic.Stream
	controlMu  sync.Mutex
	nextSendID uint16
	sendIDs    map[string]uint16
}

func (a *udpAssociation) controlLoop(control *quic.Stream) {
	for {
		addr, err := readSocksAddr(control)
		if err != nil {
			return
		}
		var idBytes [2]byte
		if _, err := io.ReadFull(control, idBytes[:]); err != nil {
			return
		}
		id := binary.BigEndian.Uint16(idBytes[:])
		a.mu.Lock()
		a.targets[id] = addr
		a.mu.Unlock()
		fmt.Printf("UDPMAP id=%d target=%s\n", id, addr)
		os.Stdout.Sync()
	}
}

func (a *udpAssociation) target(id uint16) (string, bool) {
	for i := 0; i < 200; i++ {
		a.mu.Lock()
		addr, ok := a.targets[id]
		a.mu.Unlock()
		if ok {
			return addr, true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return "", false
}

func (a *udpAssociation) uniLoop(stream *quic.ReceiveStream) {
	var idBytes [2]byte
	if _, err := io.ReadFull(stream, idBytes[:]); err != nil {
		return
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	addr, ok := a.target(id)
	if !ok {
		log.Printf("udp id %d has no target", id)
		return
	}
	remote, err := net.Dial("udp", addr)
	if err != nil {
		log.Printf("udp dial %s: %v", addr, err)
		return
	}
	a.mu.Lock()
	a.udp[id] = remote.(*net.UDPConn)
	a.mu.Unlock()
	go a.readReplies(id, remote.(*net.UDPConn))

	fmt.Printf("UDPSTREAM id=%d target=%s\n", id, addr)
	os.Stdout.Sync()
	for {
		var lenBytes [2]byte
		if _, err := io.ReadFull(stream, lenBytes[:]); err != nil {
			return
		}
		payload := make([]byte, int(binary.BigEndian.Uint16(lenBytes[:])))
		if _, err := io.ReadFull(stream, payload); err != nil {
			return
		}
		if _, err := remote.Write(payload); err != nil {
			return
		}
	}
}

func (a *udpAssociation) readReplies(id uint16, remote *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, err := remote.Read(buf)
		if err != nil {
			return
		}
		a.mu.Lock()
		addr := a.targets[id]
		a.mu.Unlock()
		if err := a.sendReply(addr, buf[:n]); err != nil {
			return
		}
	}
}

func (a *udpAssociation) sendReply(addr string, payload []byte) error {
	a.mu.Lock()
	serverID, ok := a.sendIDs[addr]
	if !ok {
		serverID = a.nextSendID
		a.nextSendID++
		a.sendIDs[addr] = serverID
	}
	stream := a.send[serverID]
	if stream == nil {
		var err error
		// 先通告映射（服务端回包 id），再开单向流，保证客户端能按 id 路由。
		a.controlMu.Lock()
		err = writeSocksAddr(a.control, addr)
		if err == nil {
			var idBytes [2]byte
			binary.BigEndian.PutUint16(idBytes[:], serverID)
			_, err = a.control.Write(idBytes[:])
		}
		a.controlMu.Unlock()
		if err != nil {
			a.mu.Unlock()
			return err
		}
		stream, err = a.conn.OpenUniStreamSync(context.Background())
		if err != nil {
			a.mu.Unlock()
			return err
		}
		var header [2]byte
		binary.BigEndian.PutUint16(header[:], serverID)
		if _, err = stream.Write(header[:]); err != nil {
			a.mu.Unlock()
			return err
		}
		a.send[serverID] = stream
	}
	a.mu.Unlock()

	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(payload)))
	if _, err := stream.Write(length[:]); err != nil {
		return err
	}
	_, err := stream.Write(payload)
	return err
}

func (a *udpAssociation) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, conn := range a.udp {
		conn.Close()
	}
	for _, stream := range a.send {
		stream.Close()
	}
	a.udp = make(map[uint16]*net.UDPConn)
	a.send = make(map[uint16]*quic.SendStream)
	fmt.Printf("UDPCLOSE\n")
	os.Stdout.Sync()
}

func selfSigned() (jlstls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return jlstls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return jlstls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return jlstls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return jlstls.X509KeyPair(certPEM, keyPEM)
}
