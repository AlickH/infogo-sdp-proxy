// Package ztbridge embeds the MPL-2.0 ZeroTier Go node engine
// (github.com/metacubex/zerotier-go) behind the small API that the SDP
// Network Extension consumes: start/stop, status, and IP packets in/out.
//
// It uses zerotier-go's iplink package, which converts between the ZeroTier
// virtual Ethernet network and layer-3 IP packets (ARP/NDP included). The
// Swift side only has to move raw IP packets between NEPacketTunnelFlow and
// this bridge, exactly like the Tailscale bridge.
package zerotier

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
	configTimeout      = 15 * time.Second
	packetQueueSize    = 256
	statusPollInterval = 100 * time.Millisecond
)

type config struct {
	Network          string `json:"network"`
	StateDir         string `json:"stateDir"`
	IdentitySecret   string `json:"identitySecret,omitempty"`
	PlanetPath       string `json:"planetPath,omitempty"`
	PrimaryPort      int    `json:"primaryPort,omitempty"`
	TCPFallback      bool   `json:"tcpFallback,omitempty"`
	TCPFallbackRelay string `json:"tcpFallbackRelay,omitempty"`
}

type runner struct {
	config    config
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

	linkMu     sync.RWMutex
	stateMu    sync.RWMutex
	lastConfig zerotier.NetworkConfigData
	lastError  string
	lastEvent  string
	dropped    uint64
}

var (
	mu      sync.Mutex
	current *runner
)

// Start creates the node, joins the configured network and waits (bounded) for
// the controller to assign addresses. configJSON fields: network, stateDir,
// identitySecret, planetPath, primaryPort, tcpFallback, tcpFallbackRelay.
func Start(configJSON string) error {
	var cfg config
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return fmt.Errorf("invalid ZeroTier config: %w", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if current != nil {
		return errors.New("ZeroTier is already running")
	}
	r, err := newRunner(cfg)
	if err != nil {
		return err
	}
	if err = r.start(); err != nil {
		r.close()
		return err
	}
	current = r
	return nil
}

// Stop tears the node down. ReadOutboundPacket unblocks and returns nil.
func Stop() error {
	mu.Lock()
	r := current
	current = nil
	mu.Unlock()
	if r != nil {
		r.close()
	}
	return nil
}

// Status returns a JSON snapshot; running=false when stopped.
func Status() string {
	mu.Lock()
	r := current
	mu.Unlock()
	if r == nil {
		return `{"running":false}`
	}
	return r.statusJSON()
}

// DeliverInboundPacket hands one raw IP packet to the ZeroTier IP link
// (the direction NE packet flow -> ZeroTier).
func DeliverInboundPacket(packet []byte) error {
	mu.Lock()
	r := current
	mu.Unlock()
	if r == nil {
		return errors.New("ZeroTier is not running")
	}
	return r.deliver(packet)
}

// ReadOutboundPacket blocks until one raw IP packet arrives from ZeroTier
// (the direction ZeroTier -> NE packet flow). It returns nil after Stop.
func ReadOutboundPacket() []byte {
	mu.Lock()
	r := current
	mu.Unlock()
	if r == nil {
		return nil
	}
	return r.read()
}

func newRunner(cfg config) (*runner, error) {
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
	store, err := zerotier.NewFileStore(directoryFS{directory: cfg.StateDir})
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
	r := &runner{
		config:    cfg,
		networkID: networkID,
		store:     store,
		wire:      wire,
		ctx:       ctx,
		cancel:    cancel,
		packets:   make(chan []byte, packetQueueSize),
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

func (r *runner) start() error {
	if err := r.wire.Start(r.ctx, r.node); err != nil {
		return fmt.Errorf("start ZeroTier transport: %w", err)
	}
	go r.node.RunBackgroundTasks(r.ctx)
	go r.link.RunBackgroundTasks(r.ctx)
	if err := r.node.Join(r.networkID); err != nil {
		return fmt.Errorf("join ZeroTier network: %w", err)
	}

	// Wait bounded for the controller config so Start() has a useful result.
	deadline := time.Now().Add(configTimeout)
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
		case <-time.After(statusPollInterval):
		}
	}
	// Network may still come up; the status snapshot reports progress.
	return nil
}

func (r *runner) close() {
	r.closeOnce.Do(func() {
		r.cancel()
		_ = r.wire.Close()
		if r.node != nil {
			_ = r.node.Close()
		}
		close(r.closed)
	})
}

func (r *runner) onFrame(frame zerotier.Frame) {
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

func (r *runner) onNetworkConfig(networkConfig zerotier.NetworkConfigData) {
	if err := r.link.ApplyNetworkConfig(networkConfig); err != nil {
		r.setLastError(fmt.Sprintf("ZeroTier network config: %v", err))
		return
	}
	r.stateMu.Lock()
	r.lastConfig = networkConfig
	r.stateMu.Unlock()
}

func (r *runner) onEvent(event zerotier.Event) {
	r.stateMu.Lock()
	r.lastEvent = fmt.Sprint(event)
	r.stateMu.Unlock()
}

func (r *runner) setLastError(message string) {
	r.stateMu.Lock()
	r.lastError = message
	r.stateMu.Unlock()
}

func (r *runner) deliver(packet []byte) error {
	r.linkMu.RLock()
	link := r.link
	r.linkMu.RUnlock()
	if link == nil {
		return errors.New("ZeroTier IP link is not ready")
	}
	return link.WritePacket(packet)
}

func (r *runner) read() []byte {
	select {
	case packet := <-r.packets:
		return packet
	case <-r.closed:
		return nil
	}
}

func (r *runner) statusJSON() string {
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
	networkText := fmt.Sprintf("%016x", r.networkID)
	nodeText := r.node.Address().String()
	online := r.node.Online()
	peers := len(r.node.Peers())

	payload := map[string]interface{}{
		"running":  true,
		"network":  networkText,
		"node":     nodeText,
		"online":   online,
		"assigned": assigned,
		"routes":   routes,
		"mtu":      mtu,
		"peers":    peers,
		"dropped":  dropped,
		"lastEvent": lastEvent,
		"lastError": lastError,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return `{"running":true}`
	}
	return string(data)
}

// directoryFS adapts a directory to zerotier-go's StateFS.
type directoryFS struct {
	directory string
}

func (f directoryFS) Open(name string) (fs.File, error) {
	return os.Open(filepath.Join(f.directory, filepath.FromSlash(name)))
}

func (f directoryFS) WriteFile(name string, data []byte, perm fs.FileMode) error {
	path := filepath.Join(f.directory, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}

func (f directoryFS) Remove(name string) error {
	err := os.Remove(filepath.Join(f.directory, filepath.FromSlash(name)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

