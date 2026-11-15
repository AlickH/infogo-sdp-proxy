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
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"time"

	quic "github.com/metacubex/jls-quic-go"
	jlstls "github.com/metacubex/jls-tls"
)

var jlsUser jlstls.JLSUser

func main() {
	addr := flag.String("addr", "127.0.0.1:14433", "QUIC listen address")
	echoAddr := flag.String("echo", "127.0.0.1:18080", "built-in TCP echo address")
	username := flag.String("user", "alice", "JLS username")
	password := flag.String("pass", "s3cret", "JLS password")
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

	packetConn, err := net.ListenPacket("udp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	listener, err := quic.Listen(packetConn, tlsConfig, &quic.Config{
		MaxIncomingStreams: 1024,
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
	state := conn.ConnectionState().TLS
	fmt.Printf("CONN jls=%d user=%q sni=%q alpn=%q\n",
		state.JLS.Status, state.JLS.User, state.ServerName, state.NegotiatedProtocol)
	os.Stdout.Sync()
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go handleStream(stream)
	}
}

func handleStream(stream *quic.Stream) {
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
	fmt.Printf("STREAM cmd=%#x target=%s\n", command[0], target)
	os.Stdout.Sync()
	if command[0] != 0x01 {
		// 只实现 TCP connect；0x03/0x04 UDP 不在本自检范围。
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
