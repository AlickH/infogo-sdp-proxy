package tsbridge

// Hysteria2（gecko 混淆 + 端口跳跃）端到端测试：需要一台真实的
// hysteria2 服务端（scripts/run-hy2-gecko-hop-selftest.sh 会启动它）。
//
// 环境变量：
//
//	HY2_E2E_SERVER   服务端地址（不设置则跳过）
//	HY2_E2E_PORT     服务端端口
//	HY2_E2E_AUTH     认证密码
//	HY2_E2E_OBFS     混淆类型：salamander / gecko（可选）
//	HY2_E2E_OBFS_PASSWORD 混淆密码
//	HY2_E2E_PORTS    端口跳跃列表/范围，如 "20000-20002"
//	HY2_E2E_HOP_SECONDS 跳跃间隔（默认 30，最小 5）
//	HY2_E2E_HOLD_SECONDS 首次成功后等待多少秒再验证一次（跨过跳跃点）
//
// 覆盖：gecko/salamander obfs、udphop、TCP 流、UDP、延迟测量。

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestHy2GeckoHopEndToEnd(t *testing.T) {
	server := os.Getenv("HY2_E2E_SERVER")
	if server == "" {
		t.Skip("未设置 HY2_E2E_SERVER，跳过真实服务端测试")
	}
	port, err := strconv.Atoi(os.Getenv("HY2_E2E_PORT"))
	if err != nil || port <= 0 {
		t.Fatalf("HY2_E2E_PORT 无效")
	}
	fields := map[string]any{
		"server": server, "port": port,
		"password": os.Getenv("HY2_E2E_AUTH"),
		"sni":      "localhost", "skip-cert-verify": true,
	}
	if obfs := os.Getenv("HY2_E2E_OBFS"); obfs != "" {
		fields["obfs"] = obfs
		fields["obfs-password"] = os.Getenv("HY2_E2E_OBFS_PASSWORD")
		if obfs == "gecko" {
			fields["obfs-min-packet-size"] = 512
			fields["obfs-max-packet-size"] = 1200
		}
	}
	if ports := os.Getenv("HY2_E2E_PORTS"); ports != "" {
		fields["ports"] = ports
	}
	if hopText := os.Getenv("HY2_E2E_HOP_SECONDS"); hopText != "" {
		hop, err := strconv.Atoi(hopText)
		if err != nil || hop <= 0 {
			t.Fatalf("HY2_E2E_HOP_SECONDS 无效")
		}
		fields["hop-interval"] = hop
	}
	configJSON, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}

	echoHost, echoPort := startEchoServer(t)
	handle, err := Hy2New(string(configJSON))
	if err != nil {
		t.Fatalf("Hy2New: %v", err)
	}
	defer Hy2Close(handle)

	roundTrip := func(label string) {
		t.Helper()
		id := Hy2Dial(handle, echoHost, int32(echoPort), 8000)
		if id < 0 {
			t.Fatalf("%s: Hy2Dial 失败", label)
		}
		defer ConnClose(id)
		payload := []byte("hy2 " + label)
		if n := ConnWrite(id, payload); n != int32(len(payload)) {
			t.Fatalf("%s: ConnWrite = %d", label, n)
		}
		if got := readExactly(t, id, len(payload)); string(got) != string(payload) {
			t.Fatalf("%s: 回显不一致 %q", label, got)
		}
		t.Logf("%s: TCP 回显 OK %q", label, payload)
	}
	roundTrip("initial")

	if ms := Hy2Test(handle, echoHost, int32(echoPort), 8000); ms < 0 {
		t.Fatalf("Hy2Test 失败")
	} else {
		t.Logf("Hy2Test = %d ms", ms)
	}

	if holdText := os.Getenv("HY2_E2E_HOLD_SECONDS"); holdText != "" {
		hold, err := strconv.Atoi(holdText)
		if err != nil || hold <= 0 {
			t.Fatalf("HY2_E2E_HOLD_SECONDS 无效")
		}
		t.Logf("等待 %ds 跨过端口跳跃点...", hold)
		time.Sleep(time.Duration(hold) * time.Second)
		roundTrip("after-hop")
	}

	// UDP：经 hysteria2 的 QUIC datagram 往返本地 UDP 回显。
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
	udpHandle, err := Hy2UDPNew(handle)
	if err != nil {
		t.Fatalf("Hy2UDPNew: %v", err)
	}
	defer Hy2UDPClose(udpHandle)
	payload := []byte("hy2-udp")
	if err := Hy2UDPSend(udpHandle, "127.0.0.1",
		int32(udpEcho.LocalAddr().(*net.UDPAddr).Port), payload); err != nil {
		t.Fatalf("Hy2UDPSend: %v", err)
	}
	out, err := Hy2UDPRead(udpHandle)
	if err != nil {
		t.Fatalf("Hy2UDPRead: %v", err)
	}
	var reply map[string]string
	if err := json.Unmarshal([]byte(out), &reply); err != nil {
		t.Fatalf("UDP 响应 JSON 无效: %v", err)
	}
	data, err := base64.StdEncoding.DecodeString(reply["data"])
	if err != nil || string(data) != string(payload) {
		t.Fatalf("UDP 回显不一致: %q err=%v", data, err)
	}
	t.Logf("UDP 回显 OK: %q addr=%s", data, reply["addr"])
}
