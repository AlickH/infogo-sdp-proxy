package tsbridge

// 代理桥接的隔离测试：完全不需要 NE 隧道，也不需要真实的代理服务器。
//
// 这是测试代理协议的**正确方式**——隧道测试要求独占网络（假 IP 段、
// DNS、默认路由都会和别的 VPN 冲突），而协议本身可以用本地起的假服务器
// 验证，与网络环境无关，可重复、可自动化。

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// startEchoServer 起一个本地 TCP 回显服务器，模拟「代理背后的目标服务」
func startEchoServer(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c) // 回显
			}(conn)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// startSOCKS5Server 起一个极简 SOCKS5 服务器（只支持 CONNECT），
// 用来验证「通过代理拨号」这条链路。
func startSOCKS5Server(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()

				// greeting
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, int(hdr[1]))); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}

				// request
				req := make([]byte, 4)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					ip := make([]byte, 4)
					if _, err := io.ReadFull(conn, ip); err != nil {
						return
					}
					host = net.IP(ip).String()
				case 0x03:
					l := make([]byte, 1)
					if _, err := io.ReadFull(conn, l); err != nil {
						return
					}
					d := make([]byte, int(l[0]))
					if _, err := io.ReadFull(conn, d); err != nil {
						return
					}
					host = string(d)
				default:
					return
				}
				p := make([]byte, 2)
				if _, err := io.ReadFull(conn, p); err != nil {
					return
				}
				port := int(p[0])<<8 | int(p[1])

				upstream, err := net.DialTimeout("tcp",
					net.JoinHostPort(host, fmt.Sprint(port)), 3*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer upstream.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

				go func() { _, _ = io.Copy(upstream, conn) }()
				_, _ = io.Copy(conn, upstream)
			}(c)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// TestProxyNewRejectsBadConfig 配置非法时应明确报错，而不是构造出坏实例
func TestProxyNewRejectsBadConfig(t *testing.T) {
	if _, err := ProxyNew("{not json"); err == nil {
		t.Fatal("非法 JSON 应该报错")
	}
	// 未知协议类型
	bad := map[string]any{"name": "x", "type": "no-such-proto", "server": "1.2.3.4", "port": 1}
	b, _ := json.Marshal(bad)
	if _, err := ProxyNew(string(b)); err == nil {
		t.Fatal("未知协议应该报错")
	}
}

// TestProxySocks5DialAndEcho 通过本地 SOCKS5 代理拨号并收发数据。
//
// 这条测试覆盖了从「配置 → 构造代理 → 拨号 → 读写」的完整链路，
// 完全不依赖 NE 隧道，因此可以在 Surge 运行、隧道启停间任意时刻跑。
func TestProxySocks5DialAndEcho(t *testing.T) {
	echoHost, echoPort := startEchoServer(t)
	proxyHost, proxyPort := startSOCKS5Server(t)

	cfg := map[string]any{
		"name":   "test-socks",
		"type":   "socks5",
		"server": proxyHost,
		"port":   proxyPort,
	}
	b, _ := json.Marshal(cfg)
	handle, err := ProxyNew(string(b))
	if err != nil {
		t.Fatalf("ProxyNew: %v", err)
	}
	defer ProxyClose(handle)

	if typ := ProxyType(handle); typ == "" {
		t.Fatal("ProxyType 返回空")
	}

	connHandle := ProxyDial(handle, echoHost, int32(echoPort), 3000)
	if connHandle < 0 {
		t.Fatal("通过 SOCKS5 拨号失败")
	}
	defer ConnClose(connHandle)

	payload := []byte("hello-through-proxy")
	if n := ConnWrite(connHandle, payload); int(n) != len(payload) {
		t.Fatalf("写入字节数不符: %d", n)
	}

	// 回显会有延迟，轮询读
	deadline := time.Now().Add(3 * time.Second)
	var got []byte
	for time.Now().Before(deadline) {
		if data := ConnRead(connHandle, 4096); len(data) > 0 {
			got = append(got, data...)
			if len(got) >= len(payload) {
				break
			}
		}
	}
	if string(got) != string(payload) {
		t.Fatalf("回显不符: got=%q want=%q", got, payload)
	}
}

// TestProxyTestMeasuresLatency 拨号测速应返回合理值
func TestProxyTestMeasuresLatency(t *testing.T) {
	echoHost, echoPort := startEchoServer(t)
	proxyHost, proxyPort := startSOCKS5Server(t)

	cfg := map[string]any{
		"name": "test-socks", "type": "socks5",
		"server": proxyHost, "port": proxyPort,
	}
	b, _ := json.Marshal(cfg)
	handle, err := ProxyNew(string(b))
	if err != nil {
		t.Fatalf("ProxyNew: %v", err)
	}
	defer ProxyClose(handle)

	ms := ProxyTest(handle, echoHost, int32(echoPort), 3000)
	if ms < 0 {
		t.Fatal("测速失败")
	}
	if ms > 3000 {
		t.Fatalf("测速结果异常: %dms", ms)
	}
	t.Logf("本地 SOCKS5 拨号耗时 %dms", ms)
}

// startHTTPProxy 起一个极简 HTTP CONNECT 代理
func startHTTPProxy(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				req := string(buf[:n])
				// 期望形如：CONNECT host:port HTTP/1.1\r\n\r\n
				var host, port string
				if _, err := fmt.Sscanf(req, "CONNECT %s", &port); err != nil {
					return
				}
				// 从 "host:port" 里拆出来
				for i := len(port) - 1; i >= 0; i-- {
					if port[i] == ':' {
						host = port[:i]
						port = port[i+1:]
						break
					}
				}
				if host == "" {
					return
				}
				upstream, err := net.DialTimeout("tcp",
					net.JoinHostPort(host, port), 3*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer upstream.Close()
				if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
					return
				}
				go func() { _, _ = io.Copy(upstream, conn) }()
				_, _ = io.Copy(conn, upstream)
			}(c)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// TestProxyHTTPConnect 验证 HTTP CONNECT 形态也在同一套接口下可用。
//
// 与 SOCKS5 走的是完全相同的 ProxyNew/ProxyDial/ConnRead/ConnWrite，
// 这就是「加协议不用改 Swift 代码」的实证。
func TestProxyHTTPConnect(t *testing.T) {
	echoHost, echoPort := startEchoServer(t)
	proxyHost, proxyPort := startHTTPProxy(t)

	cfg := map[string]any{
		"name":   "test-http",
		"type":   "http",
		"server": proxyHost,
		"port":   proxyPort,
	}
	b, _ := json.Marshal(cfg)
	handle, err := ProxyNew(string(b))
	if err != nil {
		t.Fatalf("ProxyNew: %v", err)
	}
	defer ProxyClose(handle)

	connHandle := ProxyDial(handle, echoHost, int32(echoPort), 3000)
	if connHandle < 0 {
		t.Fatal("通过 HTTP 代理拨号失败")
	}
	defer ConnClose(connHandle)

	payload := []byte("via-http-connect")
	if n := ConnWrite(connHandle, payload); int(n) != len(payload) {
		t.Fatalf("写入字节数不符: %d", n)
	}

	deadline := time.Now().Add(3 * time.Second)
	var got []byte
	for time.Now().Before(deadline) {
		if data := ConnRead(connHandle, 4096); len(data) > 0 {
			got = append(got, data...)
			if len(got) >= len(payload) {
				break
			}
		}
	}
	if string(got) != string(payload) {
		t.Fatalf("回显不符: got=%q want=%q", got, payload)
	}
	t.Logf("HTTP CONNECT 回显成功: %q", got)
}
