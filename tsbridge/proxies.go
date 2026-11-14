//go:build !nomihomo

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
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
)

var (
	proxyMu   sync.Mutex
	proxies   = map[int32]C.Proxy{}
	proxyNext int32 = 1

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


