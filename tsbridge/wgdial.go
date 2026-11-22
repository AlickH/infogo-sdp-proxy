package tsbridge

// L3 dialStream 的 Go 侧入口：在指定 WG device 上跑一个 gVisor netstack，
// 通过同一条隧道拨 TCP/UDP。Swift 侧用句柄调用 Read/Write/Close。
//
// 设计约束：
//   - netstack 与主数据面共享同一个 wgPacketDevice（同一 WireGuard device），
//     不能用第二个同密钥 device——那会和服务端抢 peer endpoint。
//   - 目的地址必须是 IP；域名解析由 Swift 侧/引擎 DNS 完成后再传进来。
//   - 句柄是 int64，gobind 不支持返回 Go 对象。

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	wgDialMu  sync.Mutex
	wgDials   = map[int64]net.Conn{}
	wgDialSeq atomic.Int64
)

// WgDialSetup 初始化指定 device 的 netstack。mtu<=0 时用 1420。
// 重复调用是幂等的；localAddr 是该节点的隧道接口地址（如 10.66.0.9），
// dnsCSV 是隧道内 DNS（逗号分隔的 IP，可空），用于解析目标域名。
func WgDialSetup(handle int32, localAddr, dnsCSV string, mtu int32) error {
	d := wgDeviceFor(handle)
	if d == nil {
		return fmt.Errorf("tsbridge/wg: no such device %d", handle)
	}
	addr, err := netip.ParseAddr(localAddr)
	if err != nil {
		return fmt.Errorf("tsbridge/wg: 本地地址无效: %w", err)
	}
	if mtu <= 0 {
		mtu = 1420
	}
	var dns []netip.Addr
	for _, item := range strings.Split(dnsCSV, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if a, err := netip.ParseAddr(item); err == nil {
			dns = append(dns, a)
		}
	}
	return d.setupNetstack(addr, dns, int(mtu))
}

// WgDialTCP 通过 netstack 拨一条 TCP 流，返回连接句柄。
func WgDialTCP(handle int32, host string, port int32) (int64, error) {
	return wgDial(handle, "tcp", host, port)
}

// WgDialUDP 通过 netstack 拨一个 UDP 会话（自检/后续 UDP 复用）。
func WgDialUDP(handle int32, host string, port int32) (int64, error) {
	return wgDial(handle, "udp", host, port)
}

func wgDial(handle int32, network, host string, port int32) (int64, error) {
	if port <= 0 || port > 65535 {
		return 0, fmt.Errorf("tsbridge/wg: 端口无效 %d", port)
	}
	d := wgDeviceFor(handle)
	if d == nil {
		return 0, fmt.Errorf("tsbridge/wg: no such device %d", handle)
	}
	state := d.nsState.Load()
	if state == nil {
		return 0, errors.New("tsbridge/wg: netstack 未初始化（先调用 WgDialSetup）")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// 走隧道内 DNS（WgDialSetup 传入）。解析失败就明确失败，不回落系统 DNS
		// ——系统 DNS 在 NE 里指向我们自己的 DNS 代理，会绕回隧道。
		addrs, err := state.net.LookupHost(host)
		if err != nil || len(addrs) == 0 {
			return 0, fmt.Errorf("tsbridge/wg: 隧道 DNS 解析 %s 失败: %v", host, err)
		}
		host = addrs[0]
		ip = net.ParseIP(host)
		if ip == nil {
			return 0, fmt.Errorf("tsbridge/wg: 隧道 DNS 返回非 IP: %s", host)
		}
	}
	target, err := netip.ParseAddrPort(net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		return 0, err
	}
	var conn net.Conn
	switch network {
	case "udp":
		conn, err = state.net.DialUDPAddrPort(netip.AddrPort{}, target)
	default:
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err = state.net.DialContextTCP(ctx,
			&net.TCPAddr{IP: ip, Port: int(port)})
	}
	if err != nil {
		return 0, err
	}
	id := wgDialSeq.Add(1)
	wgDialMu.Lock()
	wgDials[id] = conn
	wgDialMu.Unlock()
	return id, nil
}

func wgDialConn(handle int64) net.Conn {
	wgDialMu.Lock()
	defer wgDialMu.Unlock()
	return wgDials[handle]
}

// WgConnRead 阻塞读一段数据；连接关闭返回 error。
func WgConnRead(handle int64, max int32) ([]byte, error) {
	conn := wgDialConn(handle)
	if conn == nil {
		return nil, fmt.Errorf("tsbridge/wg: no such conn %d", handle)
	}
	if max <= 0 || max > 1<<20 {
		max = 64 << 10
	}
	buf := make([]byte, int(max))
	n, err := conn.Read(buf)
	if err == io.EOF {
		// 对端正常关闭：返回 (nil, nil)，Swift 侧据此区分 EOF 与真错误。
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// WgConnWrite 写完返回写入字节数。net.Conn 契约允许短写。
func WgConnWrite(handle int64, data []byte) (int32, error) {
	conn := wgDialConn(handle)
	if conn == nil {
		return 0, fmt.Errorf("tsbridge/wg: no such conn %d", handle)
	}
	n, err := conn.Write(data)
	return int32(n), err
}

// WgConnSetDeadline 设置读写 deadline（Unix 毫秒）；0 表示清除。
// Swift 侧取消连接前用它唤醒阻塞中的 Read。
func WgConnSetDeadline(handle int64, unixMilli int64) error {
	conn := wgDialConn(handle)
	if conn == nil {
		return fmt.Errorf("tsbridge/wg: no such conn %d", handle)
	}
	if unixMilli == 0 {
		return conn.SetDeadline(time.Time{})
	}
	return conn.SetDeadline(time.UnixMilli(unixMilli))
}

// WgConnCloseWrite 半关闭写侧（TCP FIN），读侧继续可用。
func WgConnCloseWrite(handle int64) error {
	conn := wgDialConn(handle)
	if conn == nil {
		return fmt.Errorf("tsbridge/wg: no such conn %d", handle)
	}
	type closeWriter interface{ CloseWrite() error }
	if cw, ok := conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return errors.New("tsbridge/wg: 该连接不支持半关闭")
}

// WgConnClose 关闭并释放连接句柄。重复调用是幂等的。
func WgConnClose(handle int64) {
	wgDialMu.Lock()
	conn := wgDials[handle]
	delete(wgDials, handle)
	wgDialMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}
