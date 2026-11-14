package tsbridge

// VLESS REALITY（xtls-rprx-vision）的 Go 桥。
//
// 用 Xray-core（MPL-2.0）而不是 mihomo：配置照搬 Clash 的 vless + reality-opts，
// 启动一个只含 outbound 的 Xray 实例，core.Dial 直接得到 net.Conn，复用
// proxies.go 的 conns 表与 Swift 的 TsbridgeProxyRelay。
//
// MPL-2.0 允许静态链接；Xray-core 本身未修改，附带的 LICENSE/NOTICE 见
// Vendor/Xray-core-LICENSE。mihomo 仍为其他协议保留。

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/json"
)

type xrayConfig struct {
	Server    string
	Port      int
	UUID      string
	Flow      string
	SNI       string
	PublicKey string
	ShortID   string
}

type xrayProxy struct {
	cfg      xrayConfig
	mu       sync.Mutex
	instance *core.Instance
}

var (
	xrayMu   sync.Mutex
	xrays    = map[int32]*xrayProxy{}
	xrayNext int32 = 1
)

// XrayNew 按 Clash vless + reality-opts 配置启动一个 Xray outbound 实例。
func XrayNew(configJSON string) (int32, error) {
	var mapping map[string]any
	if err := json.Unmarshal([]byte(configJSON), &mapping); err != nil {
		return -1, fmt.Errorf("配置解析失败: %w", err)
	}
	cfg, err := parseXrayConfig(mapping)
	if err != nil {
		return -1, err
	}

	xrayMu.Lock()
	id := xrayNext
	xrayNext++
	xrays[id] = &xrayProxy{cfg: cfg}
	xrayMu.Unlock()
	wgLogf("[xray] 创建 handle=%d %s:%d sni=%s flow=%s", id, cfg.Server, cfg.Port, cfg.SNI, cfg.Flow)
	return id, nil
}

// XrayClose 关闭实例。
func XrayClose(handle int32) {
	xrayMu.Lock()
	p := xrays[handle]
	delete(xrays, handle)
	xrayMu.Unlock()
	if p != nil {
		p.mu.Lock()
		instance := p.instance
		p.instance = nil
		p.mu.Unlock()
		if instance != nil {
			_ = instance.Close()
		}
	}
}

// XrayDial 通过 VLESS REALITY 建立到 host:port 的 TCP 连接，返回 conn 句柄。
func XrayDial(handle int32, host string, port int32, timeoutMS int32) int32 {
	xrayMu.Lock()
	p := xrays[handle]
	xrayMu.Unlock()
	if p == nil {
		wgLogf("[xray] 句柄 %d 不存在", handle)
		return -1
	}
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dest := xnet.Destination{
		Network: xnet.Network_TCP,
		Address: xnet.ParseAddress(host),
		Port:    xnet.Port(port),
	}
	type dialResult struct {
		conn net.Conn
		err  error
	}
	done := make(chan struct{})
	ch := make(chan dialResult, 1)
	go func() {
		instance, err := p.ensureInstance()
		if err != nil {
			select {
			case ch <- dialResult{err: err}:
			case <-done:
			}
			return
		}
		conn, err := core.Dial(context.Background(), instance, dest)
		select {
		case ch <- dialResult{conn: conn, err: err}:
		case <-done:
			if conn != nil {
				conn.Close()
			}
		}
	}()
	var result dialResult
	select {
	case result = <-ch:
	case <-time.After(timeout):
		close(done)
		wgLogf("[xray] 连接 %s:%d 超时", host, port)
		return -1
	}
	close(done)
	if result.err != nil {
		wgLogf("[xray] 连接 %s:%d 失败: %v", host, port, result.err)
		return -1
	}
	connMu.Lock()
	id := connNext
	connNext++
	conns[id] = result.conn
	connClosed[id] = false
	connMu.Unlock()
	wgLogf("[xray] 连接 %s:%d handle=%d conn=%d", host, port, handle, id)
	return id
}

// XrayUDPDial 通过 VLESS REALITY 建一个到 host:port 的 UDP 连接，返回 conn 句柄。
// Xray 的 core.Dial 在 Network_UDP 下返回一个已绑定目标的 UDP 连接，
// Write/Read 是载荷本身（地址由 dest 固定），正好对上 UDPFlow 的 transport。
func XrayUDPDial(handle int32, host string, port int32, timeoutMS int32) int32 {
	xrayMu.Lock()
	p := xrays[handle]
	xrayMu.Unlock()
	if p == nil {
		wgLogf("[xray] 句柄 %d 不存在", handle)
		return -1
	}
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dest := xnet.Destination{
		Network: xnet.Network_UDP,
		Address: xnet.ParseAddress(host),
		Port:    xnet.Port(port),
	}
	type dialResult struct {
		conn net.Conn
		err  error
	}
	done := make(chan struct{})
	ch := make(chan dialResult, 1)
	go func() {
		instance, err := p.ensureInstance()
		if err != nil {
			select {
			case ch <- dialResult{err: err}:
			case <-done:
			}
			return
		}
		conn, err := core.Dial(context.Background(), instance, dest)
		select {
		case ch <- dialResult{conn: conn, err: err}:
		case <-done:
			if conn != nil {
				conn.Close()
			}
		}
	}()
	var result dialResult
	select {
	case result = <-ch:
	case <-time.After(timeout):
		close(done)
		wgLogf("[xray] UDP 连接 %s:%d 超时", host, port)
		return -1
	}
	close(done)
	if result.err != nil {
		wgLogf("[xray] UDP 连接 %s:%d 失败: %v", host, port, result.err)
		return -1
	}
	connMu.Lock()
	id := connNext
	connNext++
	conns[id] = result.conn
	connClosed[id] = false
	connMu.Unlock()
	wgLogf("[xray] UDP 连接 %s:%d handle=%d conn=%d", host, port, handle, id)
	return id
}

// XrayTest 通过 REALITY 连接目标并返回耗时（毫秒）；失败返回 -1。
func XrayTest(handle int32, host string, port int32, timeoutMS int32) int64 {
	start := time.Now()
	id := XrayDial(handle, host, port, timeoutMS)
	if id < 0 {
		return -1
	}
	ConnClose(id)
	return time.Since(start).Milliseconds()
}

func (p *xrayProxy) ensureInstance() (*core.Instance, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.instance != nil {
		return p.instance, nil
	}
	instance, err := core.StartInstance("json", buildXrayJSON(p.cfg))
	if err != nil {
		return nil, fmt.Errorf("Xray 启动失败: %w", err)
	}
	p.instance = instance
	return instance, nil
}

func parseXrayConfig(m map[string]any) (xrayConfig, error) {
	cfg := xrayConfig{
		Server: stringField(m, "server"),
		Port:   intField(m, "port"),
		UUID:   stringField(m, "uuid"),
		Flow:   stringField(m, "flow"),
		SNI:    firstString(m, "servername", "sni"),
	}
	reality, ok := m["reality-opts"].(map[string]any)
	if !ok {
		return cfg, fmt.Errorf("vless REALITY 缺少 reality-opts")
	}
	cfg.PublicKey = stringField(reality, "public-key", "publicKey")
	cfg.ShortID = stringField(reality, "short-id", "shortId")
	if cfg.Server == "" || cfg.Port <= 0 || cfg.Port > 65535 {
		return cfg, fmt.Errorf("vless REALITY 服务器地址无效")
	}
	if cfg.UUID == "" {
		return cfg, fmt.Errorf("vless 缺少 uuid")
	}
	if cfg.PublicKey == "" {
		return cfg, fmt.Errorf("REALITY 缺少 public-key")
	}
	if cfg.SNI == "" {
		cfg.SNI = cfg.Server
	}
	if network := strings.ToLower(stringField(m, "network")); network != "" && network != "tcp" {
		return cfg, fmt.Errorf("Xray REALITY 目前只支持 tcp，收到 %s", network)
	}
	return cfg, nil
}

func buildXrayJSON(cfg xrayConfig) []byte {
	config := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"outbounds": []any{
			map[string]any{
				"protocol": "vless",
				"tag":      "proxy",
				"settings": map[string]any{
					"vnext": []any{
						map[string]any{
							"address": cfg.Server,
							"port":    cfg.Port,
							"users": []any{
								map[string]any{
									"id":         cfg.UUID,
									"encryption": "none",
									"flow":       cfg.Flow,
								},
							},
						},
					},
				},
				"streamSettings": map[string]any{
					"network": "tcp",
					"security": "reality",
					"realitySettings": map[string]any{
						"serverName": cfg.SNI,
						"fingerprint": "chrome",
						"publicKey":  cfg.PublicKey,
						"shortId":    cfg.ShortID,
						"spiderX":    "",
					},
				},
			},
		},
	}
	out, _ := json.Marshal(config)
	return out
}
