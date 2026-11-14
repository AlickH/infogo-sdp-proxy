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
	"net"
	"strconv"
	"sync"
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
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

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
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	read, err := c.Read(buf)
	if read > 0 {
		return buf[:read]
	}
	// 区分「读超时」和「连接已断」。超时返回 nil 让调用方继续等；
	// 断开则记下状态，调用方据此退出循环——否则回程转发会无限空转，
	// 每条连接泄漏一个线程直到超时。
	if err != nil && !isTimeout(err) {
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

func isTimeout(err error) bool {
	type timeout interface{ Timeout() bool }
	if t, ok := err.(timeout); ok {
		return t.Timeout()
	}
	return false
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
	delete(conns, connHandle)
	delete(connClosed, connHandle)
	connMu.Unlock()
	if c != nil {
		_ = c.Close()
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
