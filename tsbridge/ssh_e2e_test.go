package tsbridge

// SSH 端到端测试：需要一台真实的 OpenSSH 服务端（scripts/run-ssh-selftest.sh
// 会用系统 /usr/sbin/sshd 在高端口起一个非 root 实例）。
//
// 环境变量：
//
//	SSH_E2E_SERVER          服务端地址（不设置则跳过）
//	SSH_E2E_PORT            服务端端口
//	SSH_E2E_USER            用户名
//	SSH_E2E_PRIVATE_KEY     客户端私钥 PEM 内容
//	SSH_E2E_HOST_KEY        服务端 host key（authorized_keys 格式，可选）
//	SSH_E2E_WRONG_HOST_KEY  错误 host key（可选，验证 pin 拒绝）
//
// 覆盖：私钥认证、direct-tcpip 通道、host key pin、延迟测量。

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

func sshE2EConfig(t *testing.T, extra map[string]any) string {
	t.Helper()
	server := os.Getenv("SSH_E2E_SERVER")
	if server == "" {
		t.Skip("未设置 SSH_E2E_SERVER，跳过真实 sshd 测试")
	}
	port, err := strconv.Atoi(os.Getenv("SSH_E2E_PORT"))
	if err != nil || port <= 0 {
		t.Fatalf("SSH_E2E_PORT 无效")
	}
	fields := map[string]any{
		"server": server, "port": port,
		"username":    os.Getenv("SSH_E2E_USER"),
		"private-key": os.Getenv("SSH_E2E_PRIVATE_KEY"),
	}
	for key, value := range extra {
		fields[key] = value
	}
	configJSON, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(configJSON)
}

func TestSSHEndToEnd(t *testing.T) {
	echoHost, echoPort := startEchoServer(t)
	configJSON := sshE2EConfig(t, nil)

	handle, err := SSHNew(configJSON)
	if err != nil {
		t.Fatalf("SSHNew: %v", err)
	}
	defer SSHClose(handle)

	connID := SSHDial(handle, echoHost, int32(echoPort), 8000)
	if connID < 0 {
		t.Fatalf("SSHDial 失败（真实 sshd）")
	}
	payload := []byte("hello over real sshd")
	if n := ConnWrite(connID, payload); n != int32(len(payload)) {
		t.Fatalf("ConnWrite = %d", n)
	}
	if got := readExactly(t, connID, len(payload)); string(got) != string(payload) {
		t.Fatalf("回显不一致: %q", got)
	}
	ConnClose(connID)
	t.Logf("真实 sshd direct-tcpip 回显 OK: %q", payload)

	if ms := SSHTest(handle, echoHost, int32(echoPort), 8000); ms < 0 {
		t.Fatalf("SSHTest 失败")
	} else {
		t.Logf("SSHTest = %d ms", ms)
	}

	// host key pin：正确 pin 能连，错误 pin 必须拒绝。
	hostKey := os.Getenv("SSH_E2E_HOST_KEY")
	if hostKey != "" {
		pinned, err := SSHNew(sshE2EConfig(t, map[string]any{"host-key": hostKey}))
		if err != nil {
			t.Fatalf("SSHNew(pin): %v", err)
		}
		defer SSHClose(pinned)
		if id := SSHDial(pinned, echoHost, int32(echoPort), 8000); id < 0 {
			t.Fatalf("正确 host-key pin 仍失败")
		} else {
			ConnClose(id)
		}
		t.Logf("host key pin 通过")
	}
	wrongKey := os.Getenv("SSH_E2E_WRONG_HOST_KEY")
	if wrongKey != "" {
		rejected, err := SSHNew(sshE2EConfig(t, map[string]any{"host-key": wrongKey}))
		if err != nil {
			t.Fatalf("SSHNew(wrong pin): %v", err)
		}
		defer SSHClose(rejected)
		if id := SSHDial(rejected, echoHost, int32(echoPort), 8000); id >= 0 {
			ConnClose(id)
			t.Fatalf("错误 host-key pin 不应连接成功")
		}
		t.Logf("错误 host key pin 被拒绝")
	}
}
