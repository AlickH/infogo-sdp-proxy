// wg-netstack-probe 是 L3 dialStream 的可行性验证：
// 用 tailscale/wireguard-go 的 tun/netstack 建一个只走 WG 的 gVisor 用户态
// 网络栈，并向对端隧道内地址发 UDP echo。它不接 Swift、不注册协议，只证明
// 「同一份 WG 参数可以用 netstack 独立拨号」这条路成立。
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"time"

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
	privateKey := flag.String("private-key", "", "客户端 WG 私钥（base64）")
	peerKey := flag.String("peer-public-key", "", "服务端 WG 公钥（base64）")
	endpoint := flag.String("endpoint", "127.0.0.1:51820", "服务端 UDP 地址")
	local := flag.String("local", "10.66.0.9", "隧道内本地地址")
	target := flag.String("target", "10.66.0.1:7801", "隧道内 echo 目标（UDP）")
	allowedIP := flag.String("allowed-ip", "10.66.0.0/24", "走 WG 的网段")
	timeout := flag.Duration("timeout", 10*time.Second, "总超时")
	flag.Parse()

	privHex, err := keyHex("private-key", *privateKey)
	if err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
	pubHex, err := keyHex("peer-public-key", *peerKey)
	if err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
	localAddr, err := netip.ParseAddr(*local)
	if err != nil {
		fmt.Println("FAIL local:", err)
		os.Exit(1)
	}
	targetAddr, err := netip.ParseAddrPort(*target)
	if err != nil {
		fmt.Println("FAIL target:", err)
		os.Exit(1)
	}

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{localAddr}, nil, 1420)
	if err != nil {
		fmt.Println("FAIL CreateNetTUN:", err)
		os.Exit(1)
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {},
		Errorf:   func(format string, args ...any) { fmt.Printf("[wg] "+format+"\n", args...) },
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	uapi := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\n"+
		"persistent_keepalive_interval=1\nreplace_allowed_ips=true\nallowed_ip=%s\n",
		privHex, pubHex, *endpoint, *allowedIP)
	if err := dev.IpcSet(uapi); err != nil {
		fmt.Println("FAIL IpcSet:", err)
		os.Exit(1)
	}
	if err := dev.Up(); err != nil {
		fmt.Println("FAIL Up:", err)
		os.Exit(1)
	}
	defer dev.Close()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	udpConn, err := tnet.DialUDPAddrPort(netip.AddrPort{}, targetAddr)
	if err != nil {
		fmt.Println("FAIL DialUDP:", err)
		os.Exit(1)
	}
	defer udpConn.Close()
	deadline, _ := ctx.Deadline()
	_ = udpConn.SetDeadline(deadline)

	payload := []byte("hello-wg-netstack")
	if _, err := udpConn.Write(payload); err != nil {
		fmt.Println("FAIL write:", err)
		os.Exit(1)
	}
	buf := make([]byte, 256)
	n, err := udpConn.Read(buf)
	if err != nil {
		fmt.Println("FAIL read:", err)
		os.Exit(1)
	}
	if string(buf[:n]) != string(payload) {
		fmt.Printf("FAIL echo mismatch: %q\n", buf[:n])
		os.Exit(1)
	}
	fmt.Printf("PASS netstack WG UDP echo %dB\n", n)
}
