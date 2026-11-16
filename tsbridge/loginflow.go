package tsbridge

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

// 交互式登录：在**宿主 App 进程**里跑一个不接 TUN 的 userspace tsnet。
//
// 存在意义：NE 扩展只在 VPN 连接时才启动，登录不必依赖隧道。这里用同一个
// stateDir 起一个临时 tsnet，把控制面返回的授权链接交给 App 直接打开浏览器；
// 用户完成 SSO 后节点密钥与 prefs 已落盘，随后关掉临时 server，NE 用同一
// stateDir 启动即可直接 Running，不需要再次授权。
//
// 约束：同一个 stateDir 不能被两个进程同时打开。登录期间不要启动 VPN；
// 若隧道已在运行，App 侧走 provider 命令通道，不会调用这里。

// loginSession 是一次临时登录会话。server 只在会话存活期间存在，
// 登录状态（tailscaled.state / profile-data）写在 Dir 里，关掉 server 不丢。
type loginSession struct {
	server *tsnet.Server
	cancel context.CancelFunc
	// done 在 Up 返回（登录完成或被取消）后关闭
	done chan struct{}

	mu     sync.Mutex
	status runtimeStatus
	err    error

	closeOnce sync.Once
	closeErr  error
}

func (s *loginSession) result() (runtimeStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status, s.err
}

// close 取消等待、关闭 server。可重复调用。
func (s *loginSession) close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		select {
		case <-s.done:
		case <-time.After(3 * time.Second):
		}
		s.closeErr = s.server.Close()
	})
	return s.closeErr
}

var (
	loginMu      sync.Mutex
	loginCurrent *loginSession
)

func loginLogf(format string, args ...any) {
	log.Printf("tsbridge-login: "+format, args...)
}

// LoginStart 在 stateDir 上启动临时 userspace tsnet 并触发交互式登录，
// 返回控制面下发的授权链接。
//
// 返回空串表示该 stateDir 已登录（无需授权，Up 直接 Running）。
// 已有进行中的会话时不重复创建，直接复用。
func LoginStart(stateDir, controlURL, hostname string) (string, error) {
	if stateDir == "" {
		return "", fmt.Errorf("tsbridge: login: stateDir is empty")
	}
	loginMu.Lock()
	existing := loginCurrent
	loginMu.Unlock()
	if existing != nil {
		return waitLoginAuthURL(existing, 10*time.Second)
	}

	preferRouteInterface()
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", fmt.Errorf("tsbridge: login: create state dir: %w", err)
	}
	// 不设 Tun：纯 userspace netstack，只跑控制面登录与 DERP，不接管本机流量。
	s := &tsnet.Server{
		Dir:        stateDir,
		Hostname:   hostname,
		ControlURL: controlURL,
		Logf:       loginLogf,
	}
	if err := s.Start(); err != nil {
		return "", fmt.Errorf("tsbridge: login: tsnet start: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	sess := &loginSession{
		server: s,
		cancel: cancel,
		done:   make(chan struct{}),
		status: emptyStatus(),
	}
	loginMu.Lock()
	loginCurrent = sess
	loginMu.Unlock()

	go func() {
		st, err := s.Up(ctx)
		loginSessMuStore(sess, st, err)
		close(sess.done)
	}()

	// 授权链接由控制面在初次 netmap 响应里下发，通常 1~3s；
	// 网络慢时多等一会，超时则明确失败并清理，避免留下无人使用的 server。
	return waitLoginAuthURL(sess, 30*time.Second)
}

func loginSessMuStore(sess *loginSession, st *ipnstate.Status, err error) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if err != nil {
		sess.err = err
		return
	}
	sess.status = convert(st)
}

// waitLoginAuthURL 等 Up 完成或授权链接出现。
func waitLoginAuthURL(sess *loginSession, timeout time.Duration) (string, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-sess.done:
			if _, err := sess.result(); err != nil {
				stopLoginSession(sess)
				return "", fmt.Errorf("tsbridge: login: %w", err)
			}
			// 已登录（state 里已有有效节点），无需授权链接。
			return "", nil
		case <-timer.C:
			stopLoginSession(sess)
			return "", fmt.Errorf("tsbridge: login: 等待授权链接超时（%s），请检查到控制面的网络", timeout)
		case <-ticker.C:
			if st, err := liveStatus(sess.server); err == nil && st.AuthURL != "" {
				return st.AuthURL, nil
			}
		}
	}
}

// LoginWait 阻塞等待登录完成（backend=Running），返回本机 IPv4 100.x 地址。
// timeoutMS <= 0 时默认 10 分钟（够用户完成一次 SSO）。
func LoginWait(timeoutMS int32) (string, error) {
	loginMu.Lock()
	sess := loginCurrent
	loginMu.Unlock()
	if sess == nil {
		return "", fmt.Errorf("tsbridge: login: not started")
	}
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-sess.done:
	case <-timer.C:
		return "", fmt.Errorf("tsbridge: login: 等待登录完成超时（%s）", timeout)
	}
	st, err := sess.result()
	if err != nil {
		return "", fmt.Errorf("tsbridge: login: %w", err)
	}
	for _, ip := range st.SelfIPs {
		if !strings.Contains(ip, ":") {
			return ip, nil
		}
	}
	if len(st.SelfIPs) > 0 {
		return st.SelfIPs[0], nil
	}
	return "", fmt.Errorf("tsbridge: login: 登录完成但控制面没有分配地址")
}

// LoginStatus 返回临时登录会话的运行时状态 JSON（字段同 Status）。
// 没有进行中的会话时返回 backendState=Stopped。
func LoginStatus() string {
	loginMu.Lock()
	sess := loginCurrent
	loginMu.Unlock()
	st := emptyStatus()
	if sess == nil {
		return encode(st)
	}
	live, err := liveStatus(sess.server)
	if err != nil {
		if done, doneErr := sess.result(); doneErr == nil && done.BackendState != "" {
			return encode(done)
		}
		st.Error = err.Error()
		return encode(st)
	}
	return encode(live)
}

// LoginStop 关闭临时登录 server。state 留在 stateDir 里供 NE 复用。
func LoginStop() error {
	loginMu.Lock()
	sess := loginCurrent
	loginCurrent = nil
	loginMu.Unlock()
	if sess == nil {
		return nil
	}
	return sess.close()
}

func stopLoginSession(sess *loginSession) {
	loginMu.Lock()
	if loginCurrent == sess {
		loginCurrent = nil
	}
	loginMu.Unlock()
	_ = sess.close()
}

// liveStatus 查一次指定 server 的实时状态。
func liveStatus(s *tsnet.Server) (runtimeStatus, error) {
	lc, err := s.LocalClient()
	if err != nil {
		return emptyStatus(), err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := lc.Status(ctx)
	if err != nil {
		return emptyStatus(), err
	}
	return convert(raw), nil
}
