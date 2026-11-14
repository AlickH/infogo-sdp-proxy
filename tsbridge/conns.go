package tsbridge

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

var (
	connMu     sync.Mutex
	conns      = map[int32]net.Conn{}
	connClosed = map[int32]bool{}
	// 每条连接持有自己的 context cancel。**不能在 Dial 返回后立即 cancel**：
	// mihomo 通过 SetupContextForConn 把 ctx 取消和 conn.Close 绑定，
	// 一旦 ctx 被取消，连接就被关掉——表现为只有上行、没有下行。
	connCancel = map[int32]context.CancelFunc{}
	connNext   int32 = 1
)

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

