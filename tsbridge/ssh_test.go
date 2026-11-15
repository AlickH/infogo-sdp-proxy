package tsbridge

// SSH 出站的本机端到端测试：在进程内起一个最小 sshd，验证
// 「SSHNew → SSHDial → 数据往返」整条链路（与 App 里走的代码完全一致）。

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type sshTestServer struct {
	listener net.Listener
	config   *ssh.ServerConfig
	mu       sync.Mutex
	closed   bool
}

func newSSHTestServer(t *testing.T) (*sshTestServer, string) {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if conn.User() == "tester" && string(password) == "secret" {
				return nil, nil
			}
			return nil, fmt.Errorf("认证失败")
		},
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == "keyuser" {
				return nil, nil
			}
			return nil, fmt.Errorf("认证失败")
		},
	}
	config.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &sshTestServer{listener: listener, config: config}
	go server.serve()
	t.Cleanup(server.close)
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	return server, fmt.Sprintf(`{"server":%q,"port":%s,"username":"tester","password":"secret"}`,
		host, port)
}

func (s *sshTestServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *sshTestServer) handle(raw net.Conn) {
	sshConn, chans, reqs, err := ssh.NewServerConn(raw, s.config)
	if err != nil {
		_ = raw.Close()
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)
	for newChannel := range chans {
		if newChannel.ChannelType() != "direct-tcpip" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "只支持 direct-tcpip")
			continue
		}
		var request sshDirectTCPIP
		if err := ssh.Unmarshal(newChannel.ExtraData(), &request); err != nil {
			_ = newChannel.Reject(ssh.ConnectionFailed, "参数错误")
			continue
		}
		target := net.JoinHostPort(request.Host, strconv.Itoa(int(request.Port)))
		upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			_ = newChannel.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			_ = upstream.Close()
			continue
		}
		go ssh.DiscardRequests(requests)
		go func() {
			defer upstream.Close()
			_, _ = io.Copy(upstream, channel)
		}()
		go func() {
			defer channel.Close()
			_, _ = io.Copy(channel, upstream)
		}()
	}
}

func (s *sshTestServer) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	_ = s.listener.Close()
}

func TestSSHDialThroughInProcessServer(t *testing.T) {
	_, jsonConfig := newSSHTestServer(t)
	echoHost, echoPort := startEchoServer(t)

	handle, err := SSHNew(jsonConfig)
	if err != nil {
		t.Fatalf("SSHNew: %v", err)
	}
	defer SSHClose(handle)

	id := SSHDial(handle, echoHost, int32(echoPort), 5000)
	if id < 0 {
		t.Fatalf("SSHDial 失败")
	}
	payload := []byte("hello over ssh")
	if n := ConnWrite(id, payload); n != int32(len(payload)) {
		t.Fatalf("ConnWrite = %d", n)
	}
	got := readExactly(t, id, len(payload))
	if string(got) != string(payload) {
		t.Fatalf("回显不一致: %q", got)
	}
	// 复用同一条 SSH 客户端的第二条通道（连接建立后 client 会被缓存）。
	second := SSHDial(handle, echoHost, int32(echoPort), 5000)
	if second < 0 {
		t.Fatalf("第二条 SSH 通道失败")
	}
	if n := ConnWrite(second, []byte("second")); n != 6 {
		t.Fatalf("第二条通道 ConnWrite = %d", n)
	}
	if got := readExactly(t, second, 6); string(got) != "second" {
		t.Fatalf("第二条通道回显不一致: %q", got)
	}
	ConnClose(second)
	ConnClose(id)

	// 测量耗时（SSHTest 内部会拨号并关闭）。
	if ms := SSHTest(handle, echoHost, int32(echoPort), 5000); ms < 0 {
		t.Fatalf("SSHTest 失败")
	}
}

func TestSSHBadPassword(t *testing.T) {
	_, jsonConfig := newSSHTestServer(t)
	var mapping map[string]any
	if err := json.Unmarshal([]byte(jsonConfig), &mapping); err != nil {
		t.Fatal(err)
	}
	mapping["password"] = "wrong"
	raw, _ := json.Marshal(mapping)
	handle, err := SSHNew(string(raw))
	if err != nil {
		t.Fatalf("SSHNew: %v", err)
	}
	defer SSHClose(handle)
	if id := SSHDial(handle, "127.0.0.1", 1, 3000); id >= 0 {
		ConnClose(id)
		t.Fatalf("错误密码不应拨号成功")
	}
}

func TestSSHPrivateKeyAuth(t *testing.T) {
	_, _ = newSSHTestServer(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "test")
	if err != nil {
		t.Fatal(err)
	}
	pem := pemEncode(block)
	_, jsonConfig := newSSHTestServerWithKey(t, pem)
	echoHost, echoPort := startEchoServer(t)
	handle, err := SSHNew(jsonConfig)
	if err != nil {
		t.Fatalf("SSHNew: %v", err)
	}
	defer SSHClose(handle)
	id := SSHDial(handle, echoHost, int32(echoPort), 5000)
	if id < 0 {
		t.Fatalf("私钥认证拨号失败")
	}
	ConnClose(id)
}

// newSSHTestServerWithKey 起一个只接受指定私钥对应公钥的 sshd。
func newSSHTestServerWithKey(t *testing.T, clientPrivateKeyPEM string) (*sshTestServer, string) {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.ParsePrivateKey([]byte(clientPrivateKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	allowed := clientSigner.PublicKey().Marshal()
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() != "keyuser" {
				return nil, fmt.Errorf("用户不存在")
			}
			if string(key.Marshal()) != string(allowed) {
				return nil, fmt.Errorf("公钥不匹配")
			}
			return nil, nil
		},
	}
	config.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &sshTestServer{listener: listener, config: config}
	go server.serve()
	t.Cleanup(server.close)
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	configJSON, _ := json.Marshal(map[string]any{
		"server": host, "port": port, "username": "keyuser",
		"private-key": clientPrivateKeyPEM,
	})
	return server, string(configJSON)
}

func pemEncode(block *pem.Block) string {
	return string(pem.EncodeToMemory(block))
}

func readExactly(t *testing.T, handle int32, size int) []byte {
	t.Helper()
	out := make([]byte, 0, size)
	deadline := time.Now().Add(5 * time.Second)
	for len(out) < size {
		if time.Now().After(deadline) {
			t.Fatalf("读取超时，已收到 %d/%d 字节", len(out), size)
		}
		chunk := ConnRead(handle, int32(size-len(out)))
		if len(chunk) == 0 {
			if ConnClosed(handle) {
				t.Fatalf("连接提前关闭，已收到 %d/%d 字节", len(out), size)
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		out = append(out, chunk...)
	}
	return out
}
