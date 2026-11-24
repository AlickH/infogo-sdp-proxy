// Package ztbridge embeds the MPL-2.0 ZeroTier Go node engine
// (github.com/metacubex/zerotier-go) behind the small API that the SDP
// Network Extension consumes: start/stop, status, and IP packets in/out.
//
// It uses zerotier-go's iplink package, which converts between the ZeroTier
// virtual Ethernet network and layer-3 IP packets (ARP/NDP included). The
// Swift side only has to move raw IP packets between NEPacketTunnelFlow and
// this bridge, exactly like the Tailscale bridge.
package tsbridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	zerotier "github.com/metacubex/zerotier-go"
	"github.com/metacubex/zerotier-go/iplink"
	zttransport "github.com/metacubex/zerotier-go/transport"
)

const (
	ztConfigTimeout      = 15 * time.Second
	ztPacketQueueSize    = 256
	ztStatusPollInterval = 100 * time.Millisecond
)

type ztConfig struct {
	Network          string          `json:"network"`
	StateDir         string          `json:"stateDir"`
	IdentitySecret   string          `json:"identitySecret,omitempty"`
	PlanetPath       string          `json:"planetPath,omitempty"`
	PrimaryPort      int             `json:"primaryPort,omitempty"`
	TCPFallback      bool            `json:"tcpFallback,omitempty"`
	TCPFallbackRelay string          `json:"tcpFallbackRelay,omitempty"`
	Orbit            []ztOrbitOption `json:"orbit,omitempty"`
}

// ztOrbitOption 对齐 mihomo ZeroTierOrbitOption（proxy:"world"/proxy:"seed"）：
// world 是 16 位十六进制 moon/自定义 controller ID，seed 是 10 位十进制
// node ID，用来向该 world 请求根身份。
type ztOrbitOption struct {
	World string `json:"world"`
	Seed  string `json:"seed"`
}

// ztOrbit 是校验后的 orbit 参数。
type ztOrbit struct {
	world uint64
	seed  zerotier.Address
}

type ztRunner struct {
	config    ztConfig
	networkID uint64
	store     *zerotier.FileStore
	wire      *zttransport.Transport
	node      *zerotier.Node
	link      *iplink.Link

	ctx    context.Context
	cancel context.CancelFunc

	packets   chan []byte
	closed    chan struct{}
	closeOnce sync.Once

	orbits []ztOrbit

	linkMu     sync.RWMutex
	stateMu    sync.RWMutex
	lastConfig zerotier.NetworkConfigData
	lastError  string
	lastEvent  string
	dropped    uint64
}

var (
	ztMu      sync.Mutex
	ztCurrent *ztRunner
)

// Start creates the node, joins the configured network and waits (bounded) for
// the controller to assign addresses. configJSON fields: network, stateDir,
// identitySecret, planetPath, primaryPort, tcpFallback, tcpFallbackRelay.
func ZerotierStart(configJSON string) error {
	var cfg ztConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return fmt.Errorf("invalid ZeroTier config: %w", err)
	}
	ztMu.Lock()
	defer ztMu.Unlock()
	if ztCurrent != nil {
		return errors.New("ZeroTier is already running")
	}
	r, err := newZTRunner(cfg)
	if err != nil {
		return err
	}
	if err = r.start(); err != nil {
		r.close()
		return err
	}
	ztCurrent = r
	return nil
}

// Stop tears the node down. ReadOutboundPacket unblocks and returns nil.
func ZerotierStop() error {
	ztMu.Lock()
	r := ztCurrent
	ztCurrent = nil
	ztMu.Unlock()
	if r != nil {
		r.close()
	}
	return nil
}

// Status returns a JSON snapshot; running=false when stopped.
func ZerotierStatus() string {
	ztMu.Lock()
	r := ztCurrent
	ztMu.Unlock()
	if r == nil {
		return `{"running":false}`
	}
	return r.statusJSON()
}

// DeliverInboundPacket hands one raw IP packet to the ZeroTier IP link
// (the direction NE packet flow -> ZeroTier).
func ZerotierDeliverInboundPacket(packet []byte) error {
	ztMu.Lock()
	r := ztCurrent
	ztMu.Unlock()
	if r == nil {
		return errors.New("ZeroTier is not running")
	}
	return r.deliver(packet)
}

// ReadOutboundPacket blocks until one raw IP packet arrives from ZeroTier
// (the direction ZeroTier -> NE packet flow). It returns nil after Stop.
func ZerotierReadOutboundPacket() []byte {
	ztMu.Lock()
	r := ztCurrent
	ztMu.Unlock()
	if r == nil {
		return nil
	}
	return r.read()
}

func newZTRunner(cfg ztConfig) (*ztRunner, error) {
	networkID, err := zerotier.ParseNetworkID(cfg.Network)
	if err != nil {
		return nil, fmt.Errorf("invalid ZeroTier network ID: %w", err)
	}
	if cfg.StateDir == "" {
		return nil, errors.New("ZeroTier stateDir is required")
	}
	if err = os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return nil, fmt.Errorf("create ZeroTier state dir: %w", err)
	}
	if cfg.IdentitySecret != "" {
		secretPath := filepath.Join(cfg.StateDir, "identity.secret")
		if err = os.WriteFile(secretPath, []byte(cfg.IdentitySecret), 0600); err != nil {
			return nil, fmt.Errorf("write ZeroTier identity: %w", err)
		}
		_ = os.Remove(filepath.Join(cfg.StateDir, "identity.public"))
	}
	// orbit：与 mihomo NewZeroTier 一样在建立任何网络连接之前完成解析和
	// 去重校验，非法 world/seed 直接拒绝，绝不静默忽略配置。
	orbits := make([]ztOrbit, 0, len(cfg.Orbit))
	seenWorlds := make(map[uint64]struct{}, len(cfg.Orbit))
	for _, option := range cfg.Orbit {
		world, seed, err := zerotier.ParseOrbit(option.World, option.Seed)
		if err != nil {
			return nil, fmt.Errorf("invalid ZeroTier orbit %q/%q: %w", option.World, option.Seed, err)
		}
		if _, exists := seenWorlds[world]; exists {
			return nil, fmt.Errorf("duplicate ZeroTier orbit world %016x", world)
		}
		seenWorlds[world] = struct{}{}
		orbits = append(orbits, ztOrbit{world: world, seed: seed})
	}

	store, err := zerotier.NewFileStore(ztDirectoryFS{directory: cfg.StateDir})
	if err != nil {
		return nil, err
	}

	var planet *zerotier.World
	if cfg.PlanetPath != "" {
		data, readErr := os.ReadFile(cfg.PlanetPath)
		if readErr != nil {
			return nil, fmt.Errorf("read ZeroTier planet: %w", readErr)
		}
		world, parseErr := zerotier.ParsePlanet(data)
		if parseErr != nil {
			return nil, fmt.Errorf("parse ZeroTier planet: %w", parseErr)
		}
		planet = &world
	}

	fallback := zttransport.TCPFallbackDisabled
	if cfg.TCPFallback {
		fallback = zttransport.TCPFallbackAuto
	}
	wire, err := zttransport.New(zttransport.Config{
		Dialer:           zttransport.NetDialer{},
		SharedUDP:        true,
		RequireSharedUDP: true,
		PrimaryPort:      cfg.PrimaryPort,
		SecondaryPort:    -1,
		TCPFallbackMode:  fallback,
		TCPFallbackRelay: cfg.TCPFallbackRelay,
		Log:              func(zttransport.LogLevel, string, ...interface{}) {},
	})
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	r := &ztRunner{
		config:    cfg,
		networkID: networkID,
		orbits:    orbits,
		store:     store,
		wire:      wire,
		ctx:       ctx,
		cancel:    cancel,
		packets:   make(chan []byte, ztPacketQueueSize),
		closed:    make(chan struct{}),
	}
	node, err := zerotier.NewNode(zerotier.NodeConfig{
		Store:       store,
		Sender:      wire,
		Planet:      planet,
		DirectPaths: wire.DirectPaths,
		OnFrame:     r.onFrame,
		OnEvent:     r.onEvent,
		OnNetworkConfig: func(networkConfig zerotier.NetworkConfigData) {
			r.onNetworkConfig(networkConfig)
		},
	})
	if err != nil {
		cancel()
		_ = wire.Close()
		return nil, err
	}
	r.node = node
	link, err := iplink.New(networkID, node)
	if err != nil {
		r.close()
		return nil, err
	}
	r.link = link
	return r, nil
}

func (r *ztRunner) start() error {
	if err := r.wire.Start(r.ctx, r.node); err != nil {
		return fmt.Errorf("start ZeroTier transport: %w", err)
	}
	go r.node.RunBackgroundTasks(r.ctx)
	go r.link.RunBackgroundTasks(r.ctx)
	// 顺序对齐 mihomo ZeroTier.startLocked：transport.Start → 逐个
	// node.Orbit → node.Join。orbit 先登记，网络配置请求才会带上
	// moon 根身份。
	for _, orbit := range r.orbits {
		if err := r.node.Orbit(orbit.world, orbit.seed); err != nil {
			return fmt.Errorf("orbit ZeroTier world %016x: %w", orbit.world, err)
		}
	}
	if err := r.node.Join(r.networkID); err != nil {
		return fmt.Errorf("join ZeroTier network: %w", err)
	}

	// Wait bounded for the controller config so Start() has a useful result.
	deadline := time.Now().Add(ztConfigTimeout)
	for time.Now().Before(deadline) {
		if network, ok := r.node.Network(r.networkID); ok {
			switch network.Status {
			case zerotier.NetworkStatusOK:
				if len(network.Config.Assigned) > 0 {
					return nil
				}
			case zerotier.NetworkStatusAuthenticationRequired:
				return fmt.Errorf("ZeroTier network requires authentication")
			case zerotier.NetworkStatusAccessDenied:
				return fmt.Errorf("ZeroTier network access denied")
			case zerotier.NetworkStatusNotFound:
				return fmt.Errorf("ZeroTier network not found")
			}
		}
		select {
		case <-r.ctx.Done():
			return r.ctx.Err()
		case <-time.After(ztStatusPollInterval):
		}
	}
	// Network may still come up; the status snapshot reports progress.
	return nil
}

func (r *ztRunner) close() {
	r.closeOnce.Do(func() {
		r.cancel()
		_ = r.wire.Close()
		if r.node != nil {
			_ = r.node.Close()
		}
		close(r.closed)
	})
}

func (r *ztRunner) onFrame(frame zerotier.Frame) {
	r.linkMu.RLock()
	link := r.link
	r.linkMu.RUnlock()
	if link == nil {
		return
	}
	packet, err := link.HandleFrame(frame)
	if err != nil {
		r.setLastError(fmt.Sprintf("ZeroTier frame: %v", err))
		return
	}
	if len(packet) == 0 {
		return
	}
	select {
	case r.packets <- append([]byte(nil), packet...):
	default:
		r.stateMu.Lock()
		r.dropped++
		r.stateMu.Unlock()
	}
}

func (r *ztRunner) onNetworkConfig(networkConfig zerotier.NetworkConfigData) {
	r.linkMu.Lock()
	link := r.link
	var err error
	if link != nil {
		err = link.ApplyNetworkConfig(networkConfig)
	}
	r.linkMu.Unlock()
	if err != nil {
		r.setLastError(fmt.Sprintf("ZeroTier network config: %v", err))
		return
	}
	r.stateMu.Lock()
	r.lastConfig = networkConfig
	r.stateMu.Unlock()
}

func (r *ztRunner) onEvent(event zerotier.Event) {
	r.stateMu.Lock()
	r.lastEvent = fmt.Sprint(event)
	r.stateMu.Unlock()
}

func (r *ztRunner) setLastError(message string) {
	r.stateMu.Lock()
	r.lastError = message
	r.stateMu.Unlock()
}

func (r *ztRunner) deliver(packet []byte) error {
	r.linkMu.RLock()
	link := r.link
	r.linkMu.RUnlock()
	if link == nil {
		return errors.New("ZeroTier IP link is not ready")
	}
	return link.WritePacket(packet)
}

func (r *ztRunner) read() []byte {
	select {
	case packet := <-r.packets:
		return packet
	case <-r.closed:
		return nil
	}
}

func (r *ztRunner) statusJSON() string {
	r.stateMu.RLock()
	networkConfig := r.lastConfig
	lastError := r.lastError
	lastEvent := r.lastEvent
	dropped := r.dropped
	r.stateMu.RUnlock()

	assigned := make([]string, 0, len(networkConfig.Assigned))
	for _, prefix := range networkConfig.Assigned {
		assigned = append(assigned, prefix.String())
	}
	routes := make([]string, 0, len(networkConfig.Routes))
	for _, route := range networkConfig.Routes {
		text := route.Target.String()
		if route.Via.IsValid() {
			text += " via " + route.Via.String()
		}
		routes = append(routes, text)
	}
	mtu := int(networkConfig.MTU)
	if mtu == 0 {
		mtu = int(zerotier.DefaultNetworkMTU)
	}
	dns := make([]string, 0, len(networkConfig.DNSServers))
	for _, server := range networkConfig.DNSServers {
		if server.Port() != 0 {
			dns = append(dns, server.String())
		} else if server.Addr().IsValid() {
			dns = append(dns, server.Addr().String())
		}
	}
	networkText := fmt.Sprintf("%016x", r.networkID)
	nodeText := r.node.Address().String()
	online := r.node.Online()
	peers := len(r.node.Peers())

	orbits := make([]map[string]string, 0, len(r.orbits))
	for _, orbit := range r.orbits {
		orbits = append(orbits, map[string]string{
			"world": fmt.Sprintf("%016x", orbit.world),
			"seed":  orbit.seed.String(),
		})
	}
	payload := map[string]interface{}{
		"running":   true,
		"network":   networkText,
		"orbits":    orbits,
		"node":      nodeText,
		"online":    online,
		"assigned":  assigned,
		"routes":    routes,
		"mtu":       mtu,
		"dns":       dns,
		"dnsDomain": networkConfig.DNSDomain,
		"peers":     peers,
		"dropped":   dropped,
		"lastEvent": lastEvent,
		"lastError": lastError,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return `{"running":true}`
	}
	return string(data)
}

// ztDirectoryFS adapts a directory to zerotier-go's StateFS.
type ztDirectoryFS struct {
	directory string
}

func (f ztDirectoryFS) Open(name string) (fs.File, error) {
	return os.Open(filepath.Join(f.directory, filepath.FromSlash(name)))
}

func (f ztDirectoryFS) WriteFile(name string, data []byte, perm fs.FileMode) error {
	path := filepath.Join(f.directory, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}

func (f ztDirectoryFS) Remove(name string) error {
	err := os.Remove(filepath.Join(f.directory, filepath.FromSlash(name)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
