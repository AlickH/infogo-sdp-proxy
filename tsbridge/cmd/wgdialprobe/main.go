// wgdialprobe：验证「同一个 WG device + 共享 netstack」的 dial 路径。
//
// 与 Tools/wg-netstack-probe 的区别：那个用独立 device，只证明 netstack
// 可行；这个调用 tsbridge 的 WgDial* API，netstack 与主数据面共用同一个
// wgPacketDevice（入向按目的地址分发、出向合并到同一 in 队列）。
package main

import (
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"tsbridge"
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
	target := flag.String("target", "10.66.0.1:7801", "隧道内 UDP echo 目标")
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

	handle := tsbridge.WgNewDevice()
	uapi := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\n"+
		"persistent_keepalive_interval=1\nreplace_allowed_ips=true\nallowed_ip=10.66.0.0/24\n",
		privHex, pubHex, *endpoint)
	if err := tsbridge.WgStartOn(handle, uapi); err != nil {
		fmt.Println("FAIL WgStartOn:", err)
		os.Exit(1)
	}
	if err := tsbridge.WgDialSetup(handle, *local, "", 1420); err != nil {
		fmt.Println("FAIL WgDialSetup:", err)
		os.Exit(1)
	}

	host, portText, err := net.SplitHostPort(*target)
	if err != nil {
		fmt.Println("FAIL target:", err)
		os.Exit(1)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		fmt.Println("FAIL target port:", err)
		os.Exit(1)
	}

	conn, err := tsbridge.WgDialUDP(handle, host, int32(port))
	if err != nil {
		fmt.Println("FAIL WgDialUDP:", err)
		os.Exit(1)
	}
	defer tsbridge.WgConnClose(conn)
	_ = tsbridge.WgConnSetDeadline(conn, time.Now().Add(10*time.Second).UnixMilli())

	payload := []byte("hello-shared-netstack")
	if _, err := tsbridge.WgConnWrite(conn, payload); err != nil {
		fmt.Println("FAIL write:", err)
		os.Exit(1)
	}
	reply, err := tsbridge.WgConnRead(conn, 256)
	if err != nil {
		fmt.Println("FAIL read:", err)
		os.Exit(1)
	}
	if string(reply) != string(payload) {
		fmt.Printf("FAIL echo mismatch: %q\n", reply)
		os.Exit(1)
	}
	fmt.Printf("PASS shared-device netstack UDP echo %dB\n", len(reply))
}
