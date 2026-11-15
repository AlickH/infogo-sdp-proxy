// REALITY 自检用的本机服务端组件（仅测试，不链接进 App）：
//
//   -mode dest    普通的 TLS 1.3 HTTPS 服务端，作为 REALITY 的 fallback dest
//   -mode echo    TCP 回显
//   -mode tlsfake 先发一条伪造的 TLS 1.3 ServerHello 记录，再回显
//                 （用来触发 xtls-rprx-vision 的 Direct 切换：
//                  服务端看到"内层 TLS 1.3"后会在下行发 cmd=2 并绕过外层 TLS）
//   -mode alpnsnoop TLS 1.3 服务端，只打印 ClientHello 里的 ALPN 后断开
//                 （REALITY 客户端会认证失败，用来核对它按 network 请求的 ALPN）
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	mode := flag.String("mode", "echo", "dest | echo | tlsfake | alpnsnoop")
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	flag.Parse()

	var ln net.Listener
	var err error
	switch *mode {
	case "dest":
		ln, err = tls.Listen("tcp", *addr, &tls.Config{
			Certificates: []tls.Certificate{selfSigned()},
			MinVersion:   tls.VersionTLS13,
		})
	default:
		ln, err = net.Listen("tcp", *addr)
	}
	if err != nil {
		panic(err)
	}
	fmt.Printf("READY %s\n", ln.Addr().String())
	os.Stdout.Sync()

	switch *mode {
	case "dest":
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "dest-ok\n")
		})}
		panic(srv.Serve(ln))
	case "alpnsnoop":
		cert := selfSigned()
		for {
			c, err := ln.Accept()
			if err != nil {
				continue
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				cfg := &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS13,
					GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
						fmt.Printf("ALPN %v\n", chi.SupportedProtos)
						os.Stdout.Sync()
						return nil, nil
					},
				}
				_ = tls.Server(c, cfg).Handshake()
			}(c)
		}
	case "tlsfake":
		for {
			c, err := ln.Accept()
			if err != nil {
				continue
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Minute))
				msg := fakeServerHello()
				msg = append(msg, fakeAppDataRecord()...)
				if _, err := c.Write(msg); err != nil {
					return
				}
				io.Copy(c, c)
			}(c)
		}
	default:
		for {
			c, err := ln.Accept()
			if err != nil {
				continue
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Minute))
				io.Copy(c, c)
			}(c)
		}
	}
}

// fakeAppDataRecord 一条完整的 TLS 应用数据记录（5 字节头 + 4096 字节），
// 让 xray 服务端的 vision writer 在一个写批次里正好看到"完整应用数据记录"，
// 从而在**下行**发出 Direct(0x02) 并切换到绕过外层 TLS 的裸写。
func fakeAppDataRecord() []byte {
	body := make([]byte, 4096)
	for i := range body {
		body[i] = byte((i*17 + 3) & 0xff)
	}
	record := []byte{0x17, 0x03, 0x03, 0x10, 0x00}
	return append(record, body...)
}

func selfSigned() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dest.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"dest.local"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// fakeServerHello 构造一条"看起来像 TLS 1.3 ServerHello"的记录：
// xray 的 XtlsFilterTls 只要看到 16 03 03 + type=0x02 + supported_versions
// (00 2b 00 02 03 04) 就认为内层是 TLS 1.3，从而启用 Direct。
func fakeServerHello() []byte {
	share := make([]byte, 32)
	rand.Read(share)
	ext := []byte{
		0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
		0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, // key_share: x25519
	}
	ext = append(ext, share...)
	body := []byte{0x03, 0x03}
	random := make([]byte, 32)
	rand.Read(random)
	body = append(body, random...)
	body = append(body, 0x20)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x13, 0x01, 0x00)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	msg := []byte{0x02, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	msg = append(msg, body...)
	record := []byte{0x16, 0x03, 0x03, byte(len(msg) >> 8), byte(len(msg))}
	record = append(record, msg...)
	_ = binary.BigEndian
	return record
}
