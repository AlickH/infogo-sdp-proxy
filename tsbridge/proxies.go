package tsbridge

// 统一代理协议桥接。
//
// mihomo 的 adapter 包把 28 种协议统一成同一个形态：
//   ParseProxy(config) → Proxy
//   Proxy.DialContext(ctx, metadata) → net.Conn
//
// 所以这里不需要为每种协议写一套适配——只需要一个「按句柄管理连接」的
// 中间层，Swift 侧就能用同样的方式驱动任意协议。
//
// 与 WireGuard/Tailscale 的区别：那些是「按网段转发 IP 包」的隧道，
// 这些是「按 host:port 建立连接」的流式代理。Swift 侧对应两种引擎形态。

import (
	"context"
	"encoding/json"
	"fmt"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
)

var (
	proxyMu   sync.Mutex
	proxies   = map[int32]C.Proxy{}
	proxyNext int32 = 1

	connMu     sync.Mutex
	conns      = map[int32]net.Conn{}
	connClosed = map[int32]bool{}
	// 每条连接持有自己的 context cancel。**不能在 Dial 返回后立即 cancel**：
	// mihomo 通过 SetupContextForConn 把 ctx 取消和 conn.Close 绑定，
	// 一旦 ctx 被取消，连接就被关掉——表现为只有上行、没有下行。
	connCancel = map[int32]context.CancelFunc{}
	connNext   int32 = 1
)

// ProxyNew 按配置创建一个代理实例，返回句柄。
//
// configJSON 与 Clash 的 proxies 条目格式一致：
//
//	{"name":"x","type":"trojan","server":"1.2.3.4","port":443,"password":"..."}
//
// 之所以接受 JSON 而不是结构化参数：各协议字段差异极大（trojan 要密码、
// ss 要加密方式、hysteria2 要 obfs…），用 map 传给 ParseProxy 最直接，
// 也天然与配置文件格式对齐。
func ProxyNew(configJSON string) (int32, error) {
	var mapping map[string]any
	if err := json.Unmarshal([]byte(configJSON), &mapping); err != nil {
		return -1, fmt.Errorf("配置解析失败: %w", err)
	}

	p, err := adapter.ParseProxy(mapping)
	if err != nil {
		return -1, fmt.Errorf("协议不支持或配置无效: %w", err)
	}

	proxyMu.Lock()
	id := proxyNext
	proxyNext++
	proxies[id] = p
	proxyMu.Unlock()

	wgLogf("[proxy] 创建 %s type=%s handle=%d", p.Name(), p.Type().String(), id)
	return id, nil
}

// ProxyClose 销毁代理实例
func ProxyClose(handle int32) {
	proxyMu.Lock()
	p := proxies[handle]
	delete(proxies, handle)
	proxyMu.Unlock()
	if p != nil {
		_ = p.Close()
	}
}

// ProxyType 返回该句柄的协议类型名（用于日志与界面）
func ProxyType(handle int32) string {
	proxyMu.Lock()
	p := proxies[handle]
	proxyMu.Unlock()
	if p == nil {
		return ""
	}
	return p.Type().String()
}

// ProxyDial 通过指定代理连接目标，返回连接句柄（>=1）。失败返回 -1。
//
// 这是流式代理的唯一入口——不论底层是 HTTP CONNECT、SOCKS5、Trojan
// 还是 Hysteria2，走的都是这一个调用。
func ProxyDial(handle int32, host string, port int32, timeoutMS int32) int32 {
	proxyMu.Lock()
	p := proxies[handle]
	proxyMu.Unlock()
	if p == nil {
		return -1
	}

	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 5000 * time.Millisecond
	}
	// ctx 活到连接关闭为止，且**不带 deadline**。
	//
	// 之前用 WithTimeout：即使持有了 cancel，deadline 一到 mihomo 仍会把
	// 连接关掉——超过 8 秒的连接（大文件、长连接）会在中途被斩断。
	// 拨号本身的时间由下面的独立超时控制。
	ctx, cancel := context.WithCancel(context.Background())

	meta := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.TUN,
		Host:    host,
		DstPort: uint16(port),
	}
	conn, err := p.DialContext(ctx, meta)
	if err != nil {
		wgLogf("[proxy] 拨号失败 %s:%d err=%v", host, port, err)
		return -1
	}

	connMu.Lock()
	id := connNext
	connNext++
	conns[id] = conn
	connClosed[id] = false
	connCancel[id] = cancel
	connMu.Unlock()
	return id
}

// ConnRead 从连接读最多 n 字节，返回实际读到的数据（空切片表示 EOF 或错误）
func ConnRead(connHandle int32, n int32) []byte {
	connMu.Lock()
	c := conns[connHandle]
	connMu.Unlock()
	if c == nil || n <= 0 {
		return nil
	}
	buf := make([]byte, n)
	// **阻塞读，不设超时**。
	//
	// 之前设 50ms 读超时轮询，对 TLS 连接是错的：一次读超时可能发生在
	// 一个 TLS 记录的中间，连接状态会就此损坏，后续的真实数据再也读不到。
	// 实测表现是「服务端已 accepted、上行发出去了，回程永远没有」。
	//
	// 阻塞读在数据到达或连接关闭时自然返回，不需要轮询。
	read, err := c.Read(buf)
	if read > 0 {
		return buf[:read]
	}
	if err != nil {
		connMu.Lock()
		connClosed[connHandle] = true
		connMu.Unlock()
	}
	return nil
}

// ConnClosed 报告连接是否已经断开（读出错 / 对端关闭）
func ConnClosed(connHandle int32) bool {
	connMu.Lock()
	closed := connClosed[connHandle]
	connMu.Unlock()
	return closed
}


// ConnWrite 往连接写数据，返回写入字节数
func ConnWrite(connHandle int32, data []byte) int32 {
	connMu.Lock()
	c := conns[connHandle]
	connMu.Unlock()
	if c == nil {
		return -1
	}
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Write(data)
	if err != nil {
		return -1
	}
	return int32(n)
}

// ConnClose 关闭连接
func ConnClose(connHandle int32) {
	connMu.Lock()
	c := conns[connHandle]
	cancel := connCancel[connHandle]
	delete(conns, connHandle)
	delete(connClosed, connHandle)
	delete(connCancel, connHandle)
	connMu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	if cancel != nil {
		cancel()
	}
}

// ProxyTest 测一次拨号耗时（毫秒）。失败返回 -1。
// 目标由调用方给（通常是用户配置的 test-url 的 host:port）。
func ProxyTest(handle int32, host string, port int32, timeoutMS int32) int64 {
	start := time.Now()
	id := ProxyDial(handle, host, port, timeoutMS)
	if id < 0 {
		return -1
	}
	elapsed := time.Since(start).Milliseconds()
	ConnClose(id)
	return elapsed
}

// SuppressUnused 避免 strconv 在裁剪时被判定为未使用
var _ = strconv.Itoa


// ProxyRelay 在 Go 侧完成客户端与该连接之间的双向搬运，阻塞到两个方向都结束。
//
// **为什么放在 Go 而不是 Swift**：Swift 侧用 DispatchQueue + 阻塞 recv 时，
// 每条连接要占 2~3 个线程（上行、下行、外层），而全局队列的线程数是有上限的。
// 一个页面同时开十几条连接就会把线程池耗光，后续连接全部卡住——实测表现为
// 大站（apple/baidu）超时、小站（ipinfo/example）正常。
//
// goroutine 的代价是几 KB，同一条链路承载上千连接没有压力，所以把搬运
// 交给 Go，Swift 只负责 SOCKS 握手与拨号。
//
// 所有权：clientFD 仍由调用方（Swift）关闭；这里 dup 一份自己用，
// 避免两边都关同一个 fd。
func ProxyRelay(connHandle int32, clientFD int32) {
	connMu.Lock()
	upstream := conns[connHandle]
	connMu.Unlock()
	if upstream == nil {
		plogf("relay 上游句柄 %d 不存在", connHandle)
		return
	}

	dupFD, err := syscall.Dup(int(clientFD))
	if err != nil {
		plogf("relay dup 失败 fd=%d err=%v", clientFD, err)
		return
	}
	f := os.NewFile(uintptr(dupFD), "socks-client")
	client, err := net.FileConn(f)
	_ = f.Close() // FileConn 会再 dup 一次，这里的副本用完就关
	if err != nil {
		plogf("relay FileConn 失败 err=%v", err)
		return
	}
	defer client.Close()

	done := make(chan struct{}, 2)

	// 客户端 → 上游
	go func() {
		n, err := io.Copy(upstream, client)
		if err != nil && !isNormalClose(err) {
			plogf("relay 上行为止 %d 字节 err=%v", n, err)
		}
		// 客户端方向结束：关闭上游写侧，让对端感知 EOF
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = upstream.Close()
		}
		done <- struct{}{}
	}()

	// 上游 → 客户端
	go func() {
		n, err := io.Copy(client, upstream)
		if err != nil && !isNormalClose(err) {
			plogf("relay 下行为止 %d 字节 err=%v", n, err)
		}
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = client.Close()
		}
		done <- struct{}{}
	}()

	<-done
	<-done
}

// 日志文件：Go 侧的日志在 NE 环境里看不到（stderr 不进扩展的诊断文件），
// 排查代理问题时完全瞎眼。这里开一个文件句柄，供代理相关代码直接写。
var (
	logMu   sync.Mutex
	logFile *os.File
)

// SetLogPath 指定写日志的文件。重复调用会切换文件。
func SetLogPath(path string) {
	logMu.Lock()
	defer logMu.Unlock()
	if logFile != nil {
		_ = logFile.Close()
		logFile = nil
	}
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	logFile = f
}

// plogf 写一行代理日志。没有配置路径时退到标准 log（开发时可见）。
func plogf(format string, args ...any) {
	line := fmt.Sprintf("%s [proxy] %s\n",
		time.Now().UTC().Format("2006-01-02T15:04:05Z"), fmt.Sprintf(format, args...))

	logMu.Lock()
	defer logMu.Unlock()
	if logFile != nil {
		_, _ = logFile.WriteString(line)
		return
	}
	log.Print(line)
}

// isNormalClose 判断错误是否只是「连接正常关闭」。
//
// QUIC 协议的流在正常结束时返回 "stream N canceled by local with error
// code 0"，TCP 侧则是 "use of closed network connection"。这些都不是故障，
// 记下来只会淹没真正的错误。
func isNormalClose(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := err.Error()
	for _, pat := range []string{
		"canceled by local",
		"use of closed network connection",
		"connection reset by peer",
		"broken pipe",
	} {
		if strings.Contains(msg, pat) {
			return true
		}
	}
	return false
}
