package tsbridge

// SSH 出站（mihomo adapter/outbound/ssh.go 的等价实现）。
//
// 用 golang.org/x/crypto/ssh（BSD）而不是 mihomo 的 fork：
//   - 只用到标准 SSH-2 客户端能力：密码 / 公钥认证、
//     direct-tcpip 通道、host key 校验；
//   - 与 Tailscale/ZeroTier 共用同一个 Go runtime；
//   - nomihomo 构建里不链接 mihomo。
//
// 生命周期：SSHNew 只解析/保存配置；首次 SSHDial/SSHTest 才真正连接
// （握手 + 认证），连接失败会重连一次。SSH 连接本身是多路复用的，
// 每条目标连接只是它上面的一条 direct-tcpip 通道，因此句柄只需保存
// 一份 *ssh.Client。
//
// 与 mihomo 的差异：mihomo 还会把客户端版本伪装成 OpenSSH；这里也给了
// 一个同样的 ClientVersion，避免个别服务端按版本做白名单时行为不同。

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type sshConfig struct {
	Server               string
	Port                 int
	UserName             string
	Password             string
	PrivateKey           string
	PrivateKeyPassphrase string
	HostKey              []string
	HostKeyAlgorithms    []string
}

type sshProxy struct {
	mu     sync.Mutex
	cfg    sshConfig
	client *ssh.Client
	config *ssh.ClientConfig
}

var (
	sshMu      sync.Mutex
	sshProxies       = map[int32]*sshProxy{}
	sshNext    int32 = 1
)

// SSHNew 解析 SSH 配置并返回句柄；不会发起网络连接。
func SSHNew(configJSON string) (int32, error) {
	var mapping map[string]any
	if err := json.Unmarshal([]byte(configJSON), &mapping); err != nil {
		return -1, fmt.Errorf("配置解析失败: %w", err)
	}
	cfg, err := parseSSHConfig(mapping)
	if err != nil {
		return -1, err
	}
	clientConfig, err := buildSSHClientConfig(cfg)
	if err != nil {
		return -1, err
	}

	sshMu.Lock()
	id := sshNext
	sshNext++
	sshProxies[id] = &sshProxy{cfg: cfg, config: clientConfig}
	sshMu.Unlock()
	plogf("[ssh] 创建 handle=%d %s@%s:%d", id, cfg.UserName, cfg.Server, cfg.Port)
	return id, nil
}

// SSHClose 关闭句柄及其 SSH 连接。
func SSHClose(handle int32) {
	sshMu.Lock()
	p := sshProxies[handle]
	delete(sshProxies, handle)
	sshMu.Unlock()
	if p != nil {
		p.reset()
	}
}

// SSHDial 通过 SSH 连接到 host:port，返回 conn 句柄。
// 失败返回 -1（与 ProxyDial 一致，Swift 侧用返回值判断）。
func SSHDial(handle int32, host string, port int32, timeoutMS int32) int32 {
	p := lookupSSH(handle)
	if p == nil {
		plogf("[ssh] 句柄 %d 不存在", handle)
		return -1
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	type dialResult struct {
		conn net.Conn
		err  error
	}
	done := make(chan struct{})
	ch := make(chan dialResult, 1)
	go func() {
		conn, err := p.dial(target, timeout)
		select {
		case ch <- dialResult{conn: conn, err: err}:
		case <-done:
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()

	var result dialResult
	select {
	case result = <-ch:
	case <-time.After(timeout):
		close(done)
		plogf("[ssh] 连接 %s 超时", target)
		return -1
	}
	close(done)
	if result.err != nil {
		plogf("[ssh] 连接 %s 失败: %v", target, result.err)
		return -1
	}

	connMu.Lock()
	id := connNext
	connNext++
	conns[id] = result.conn
	connClosed[id] = false
	connMu.Unlock()
	plogf("[ssh] 连接 %s handle=%d conn=%d", target, handle, id)
	return id
}

// SSHTest 通过 SSH 连接目标并返回耗时（毫秒）；失败返回 -1。
func SSHTest(handle int32, host string, port int32, timeoutMS int32) int64 {
	start := time.Now()
	id := SSHDial(handle, host, port, timeoutMS)
	if id < 0 {
		return -1
	}
	ConnClose(id)
	return time.Since(start).Milliseconds()
}

func lookupSSH(handle int32) *sshProxy {
	sshMu.Lock()
	defer sshMu.Unlock()
	return sshProxies[handle]
}

func (p *sshProxy) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client != nil {
		_ = p.client.Close()
		p.client = nil
	}
}

// ensureClient 返回可用的 SSH 客户端，必要时重新握手。
func (p *sshProxy) ensureClient(timeout time.Duration) (*ssh.Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client != nil {
		return p.client, nil
	}
	addr := net.JoinHostPort(p.cfg.Server, strconv.Itoa(p.cfg.Port))
	raw, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, fmt.Errorf("SSH 服务器连接失败: %w", err)
	}
	// 握手超时：net.DialTimeout 只管 TCP 建连，SSH 握手（KEX/认证）可能
	// 在已建连后卡住。超时后关掉底层连接让 NewClientConn 返回。
	timer := time.AfterFunc(timeout, func() { _ = raw.Close() })
	defer timer.Stop()

	clientConn, chans, reqs, err := ssh.NewClientConn(raw, addr, p.config)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("SSH 握手/认证失败: %w", err)
	}
	client := ssh.NewClient(clientConn, chans, reqs)
	p.client = client

	// 连接断开后清掉缓存，下次 dial 重新握手（与 mihomo 的
	// client.Wait 处理一致）。
	go func() {
		_ = client.Wait()
		_ = client.Close()
		p.mu.Lock()
		if p.client == client {
			p.client = nil
		}
		p.mu.Unlock()
	}()
	return client, nil
}

func (p *sshProxy) dial(target string, timeout time.Duration) (net.Conn, error) {
	client, err := p.ensureClient(timeout)
	if err != nil {
		return nil, err
	}
	channel, reqs, err := client.OpenChannel("direct-tcpip", ssh.Marshal(&sshDirectTCPIP{
		Host:       targetHost(target),
		Port:       targetPort(target),
		OriginHost: "127.0.0.1",
		OriginPort: 0,
	}))
	if err != nil {
		// 连接可能已失效（服务器重启/NAT 超时）：重连一次。
		p.reset()
		client, err = p.ensureClient(timeout)
		if err != nil {
			return nil, err
		}
		channel, reqs, err = client.OpenChannel("direct-tcpip", ssh.Marshal(&sshDirectTCPIP{
			Host:       targetHost(target),
			Port:       targetPort(target),
			OriginHost: "127.0.0.1",
			OriginPort: 0,
		}))
		if err != nil {
			return nil, fmt.Errorf("SSH direct-tcpip 失败: %w", err)
		}
	}
	go ssh.DiscardRequests(reqs)
	return &sshChannelConn{
		Channel: channel,
		local:   fakeAddr{network: "ssh", address: p.cfg.Server},
		remote:  fakeAddr{network: "ssh", address: target},
	}, nil
}

type sshDirectTCPIP struct {
	Host       string
	Port       uint32
	OriginHost string
	OriginPort uint32
}

func targetHost(target string) string {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return target
	}
	return host
}

func targetPort(target string) uint32 {
	_, port, err := net.SplitHostPort(target)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(port)
	return uint32(n)
}

// sshChannelConn 把一条 SSH 通道适配成 net.Conn。
//
// 为什么不需要 deadline：这条通道的读写是对端 SSH 服务器上的 TCP 连接，
// 阻塞读会在数据到达或通道关闭时返回。底层 SSH 连接是多路复用的，
// 在这里给共享连接设 deadline 会连带影响其它通道，所以 deadline 是空操作。
// 写侧的背压由 SSH 窗口控制，卡住时由 relay 的上层超时/关闭来收尾。
type sshChannelConn struct {
	ssh.Channel
	local  fakeAddr
	remote fakeAddr
}

func (c *sshChannelConn) LocalAddr() net.Addr              { return c.local }
func (c *sshChannelConn) RemoteAddr() net.Addr             { return c.remote }
func (c *sshChannelConn) SetDeadline(time.Time) error      { return nil }
func (c *sshChannelConn) SetReadDeadline(time.Time) error  { return nil }
func (c *sshChannelConn) SetWriteDeadline(time.Time) error { return nil }

func (c *sshChannelConn) CloseWrite() error {
	// ssh.Channel 的 CloseWrite 发 EOF；普通 Close 会同时关读侧，
	// relay 依赖半关闭让对端先看到 EOF。
	return c.Channel.CloseWrite()
}

type fakeAddr struct {
	network string
	address string
}

func (a fakeAddr) Network() string { return a.network }
func (a fakeAddr) String() string  { return a.address }

func parseSSHConfig(m map[string]any) (sshConfig, error) {
	cfg := sshConfig{
		Server:               stringField(m, "server"),
		Port:                 intField(m, "port"),
		UserName:             firstString(m, "username", "user"),
		Password:             stringField(m, "password"),
		PrivateKey:           stringField(m, "private-key"),
		PrivateKeyPassphrase: stringField(m, "private-key-passphrase"),
		HostKey:              stringListField(m, "host-key"),
		HostKeyAlgorithms:    stringListField(m, "host-key-algorithms"),
	}
	if cfg.Server == "" {
		return cfg, fmt.Errorf("ssh 缺少 server")
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return cfg, fmt.Errorf("ssh 端口无效")
	}
	if cfg.UserName == "" {
		return cfg, fmt.Errorf("ssh 缺少 username")
	}
	if cfg.Password == "" && cfg.PrivateKey == "" {
		return cfg, fmt.Errorf("ssh 需要 password 或 private-key")
	}
	return cfg, nil
}

func buildSSHClientConfig(cfg sshConfig) (*ssh.ClientConfig, error) {
	clientConfig := &ssh.ClientConfig{
		User:              cfg.UserName,
		HostKeyCallback:   ssh.InsecureIgnoreHostKey(),
		HostKeyAlgorithms: cfg.HostKeyAlgorithms,
		// mihomo 也伪装版本；部分老服务端会拒绝明显的非 OpenSSH 客户端。
		ClientVersion: "SSH-2.0-OpenSSH_9.6",
	}
	if cfg.PrivateKey != "" {
		var (
			signer ssh.Signer
			err    error
		)
		if cfg.PrivateKeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(
				[]byte(cfg.PrivateKey), []byte(cfg.PrivateKeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(cfg.PrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("ssh private-key 解析失败: %w", err)
		}
		clientConfig.Auth = append(clientConfig.Auth, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		clientConfig.Auth = append(clientConfig.Auth, ssh.Password(cfg.Password))
	}
	if len(cfg.HostKey) > 0 {
		keys := make([]ssh.PublicKey, 0, len(cfg.HostKey))
		for _, raw := range cfg.HostKey {
			key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(raw))
			if err != nil {
				return nil, fmt.Errorf("ssh host-key 解析失败: %w", err)
			}
			keys = append(keys, key)
		}
		clientConfig.HostKeyCallback = func(hostname string, remote net.Addr,
			key ssh.PublicKey) error {
			serverKey := key.Marshal()
			for _, pinned := range keys {
				if bytes.Equal(serverKey, pinned.Marshal()) {
					return nil
				}
			}
			return errors.New("ssh host key 不匹配")
		}
	}
	return clientConfig, nil
}

// stringListField 读字符串或字符串数组；gomobile 传到 Go 的 JSON 里
// 数组是 []any，配置里的单值也可能写成逗号分隔的字符串。
func stringListField(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch value := v.(type) {
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return value
	case string:
		var out []string
		for _, part := range strings.Split(value, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	}
	return nil
}
