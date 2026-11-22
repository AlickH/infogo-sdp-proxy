// wg-netstack-server：给 L3 dialStream 的 TCP 端到端测试用的最小 WG 服务端。
//
// 与 Tools/wg-selftest-server 的区别：那个用自定义 memTun 只能回显 UDP/ICMP；
// 这个直接在 gVisor netstack 上跑 TCP echo，验证客户端的 WgDialTCP 真的
// 能在 WireGuard 隧道里建立 TCP 连接、收发和半关闭。
package main

import (
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/netstack"
)

func keyHex(name, b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", fmt.Errorf("%s base64: %w", name, err)
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("%s 长度 %d，期望 32", name, len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func main() {
	privateKey := flag.String("private-key", "", "服务端 WG 私钥（base64）")
	clientKey := flag.String("client-public-key", "", "客户端 WG 公钥（base64）")
	listenPort := flag.Int("listen-port", 51820, "服务端 UDP 端口")
	local := flag.String("local", "10.66.0.1", "隧道内服务端地址")
	echoPort := flag.Int("echo-port", 7802, "隧道内 TCP echo 端口")
	clientEndpoint := flag.String("client-endpoint", "", "客户端 UDP 地址（server 模式不学习 endpoint，必须显式给）")
	flag.Parse()

	privHex, err := keyHex("private-key", *privateKey)
	if err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
	pubHex, err := keyHex("client-public-key", *clientKey)
	if err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
	localAddr, err := netip.ParseAddr(*local)
	if err != nil {
		fmt.Println("FAIL local:", err)
		os.Exit(1)
	}

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{localAddr}, nil, 1420)
	if err != nil {
		fmt.Println("FAIL CreateNetTUN:", err)
		os.Exit(1)
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) { fmt.Printf("[wg-server] "+format+"\n", args...) },
		Errorf:   func(format string, args ...any) { fmt.Printf("[wg-server] "+format+"\n", args...) },
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\n",
		privHex, *listenPort, pubHex)
	if *clientEndpoint != "" {
		uapi += fmt.Sprintf("endpoint=%s\n", *clientEndpoint)
	}
	uapi += "replace_allowed_ips=true\nallowed_ip=10.66.0.9/32\npersistent_keepalive_interval=1\n"
	if err := dev.IpcSet(uapi); err != nil {
		fmt.Println("FAIL IpcSet:", err)
		os.Exit(1)
	}
	if err := dev.Up(); err != nil {
		fmt.Println("FAIL Up:", err)
		os.Exit(1)
	}
	defer dev.Close()

	ln, err := tnet.ListenTCP(&net.TCPAddr{IP: net.ParseIP(localAddr.String()), Port: *echoPort})
	if err != nil {
		fmt.Println("FAIL ListenTCP:", err)
		os.Exit(1)
	}
	defer ln.Close()
	fmt.Printf("READY tcp %s:%d udp %d\n", localAddr, *echoPort, *listenPort)

	var wg sync.WaitGroup
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				buf := make([]byte, 64*1024)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						if err != io.EOF {
							fmt.Println("[wg-server] read:", err)
						}
						return
					}
				}
			}(conn)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ln.Close()
	wg.Wait()
}
