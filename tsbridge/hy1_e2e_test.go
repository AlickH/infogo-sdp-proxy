package tsbridge

// Hysteria v1 端到端测试：需要一台真实的 v1 服务端（脚本
// scripts/run-hy1-selftest.sh 会在本机编译并启动它）。
//
// 环境变量：
//
//	HY1_E2E_SERVER  服务端地址（不设置则跳过测试）
//	HY1_E2E_PORT    服务端端口
//	HY1_E2E_AUTH    认证字符串（auth-str）
//	HY1_E2E_SNI     TLS SNI，默认 localhost
//	HY1_E2E_INSECURE "1" 时跳过证书校验（默认 1，自签证书）
//
// 覆盖：认证握手、TCP 流、UDP（QUIC DATAGRAM）双向、延迟测量。

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

func hy1E2EConfig(t *testing.T) (string, uint16, string) {
	t.Helper()
	server := os.Getenv("HY1_E2E_SERVER")
	if server == "" {
		t.Skip("未设置 HY1_E2E_SERVER，跳过真实服务端测试")
	}
	portText := os.Getenv("HY1_E2E_PORT")
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		t.Fatalf("HY1_E2E_PORT 无效: %q", portText)
	}
	sni := os.Getenv("HY1_E2E_SNI")
	if sni == "" {
		sni = "localhost"
	}
	insecure := os.Getenv("HY1_E2E_INSECURE")
	if insecure == "" {
		insecure = "1"
	}
	auth := os.Getenv("HY1_E2E_AUTH")
	configJSON, err := json.Marshal(map[string]any{
		"server": server, "port": port,
		"auth-str": auth,
		"up":       "100 Mbps", "down": "100 Mbps",
		"sni": sni, "skip-cert-verify": insecure == "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(configJSON), uint16(port), auth
}

func TestHy1EndToEnd(t *testing.T) {
	configJSON, _, _ := hy1E2EConfig(t)
	echoHost, echoPort := startEchoServer(t)

	handle, err := Hy1New(configJSON)
	if err != nil {
		t.Fatalf("Hy1New: %v", err)
	}
	defer Hy1Close(handle)

	connID := Hy1Dial(handle, echoHost, int32(echoPort), 8000)
	if connID < 0 {
		t.Fatalf("Hy1Dial 失败")
	}
	payload := []byte("hello over hysteria v1")
	if n := ConnWrite(connID, payload); n != int32(len(payload)) {
		t.Fatalf("ConnWrite = %d", n)
	}
	got := readExactly(t, connID, len(payload))
	if string(got) != string(payload) {
		t.Fatalf("TCP 回显不一致: %q", got)
	}
	ConnClose(connID)
	t.Logf("TCP 回显 OK: %q", got)

	if ms := Hy1Test(handle, echoHost, int32(echoPort), 8000); ms < 0 {
		t.Fatalf("Hy1Test 失败")
	} else {
		t.Logf("Hy1Test = %d ms", ms)
	}

	// UDP：起一个本地 UDP 回显，经 hysteria v1 的 DATAGRAM 通道往返。
	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteTo(buf[:n], addr)
		}
	}()

	udpHandle, err := Hy1UDPNew(handle)
	if err != nil {
		t.Fatalf("Hy1UDPNew: %v", err)
	}
	defer Hy1UDPClose(udpHandle)
	udpPayload := []byte("hysteria-v1-udp")
	if err := Hy1UDPSend(udpHandle, "127.0.0.1",
		int32(udpEcho.LocalAddr().(*net.UDPAddr).Port), udpPayload); err != nil {
		t.Fatalf("Hy1UDPSend: %v", err)
	}
	type udpResult struct {
		json string
		err  error
	}
	done := make(chan udpResult, 1)
	go func() {
		out, err := Hy1UDPRead(udpHandle)
		done <- udpResult{json: out, err: err}
	}()
	select {
	case result := <-done:
		if result.err != nil {
			t.Fatalf("Hy1UDPRead: %v", result.err)
		}
		var reply map[string]string
		if err := json.Unmarshal([]byte(result.json), &reply); err != nil {
			t.Fatalf("UDP 响应 JSON 无效: %v", err)
		}
		data, err := base64.StdEncoding.DecodeString(reply["data"])
		if err != nil {
			t.Fatalf("UDP base64 无效: %v", err)
		}
		if string(data) != string(udpPayload) {
			t.Fatalf("UDP 回显不一致: %q addr=%s", data, reply["addr"])
		}
		t.Logf("UDP 回显 OK: %q addr=%s", data, reply["addr"])
	case <-time.After(10 * time.Second):
		t.Fatalf("UDP 回显超时")
	}
}
