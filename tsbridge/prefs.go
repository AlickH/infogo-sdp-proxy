package tsbridge

// Tailscale 客户端选项（exit-node / exit-node-allow-lan-access /
// accept-routes / accept-dns）的落地实现。
//
// 语义依据 mihomo v1.19.34 adapter/outbound/tailscale.go：
//
//   - accept-routes            → ipn.Prefs.RouteAll（不含默认路由；
//     0.0.0.0/0 与 ::/0 由 exit node 控制，见 ipn/prefs.go 的字段注释）
//   - accept-dns               → ipn.Prefs.CorpDNS
//   - exit-node                → ipn.MaskedPrefs.SetExitNodeIP（IP/MagicDNS
//     短名）或 AutoExitNode（"auto:" 表达式）
//   - exit-node-allow-lan-access → ipn.Prefs.ExitNodeAllowLANAccess
//
// 与 mihomo 的差异只在「何时应用」：mihomo 在 tsnet.Server.Start() 之后
// 立刻 EditPrefs 一次，然后只在 exit node 需要 netmap 时才 watch IPN bus。
// 本桥要保证绑定的状态真的生效、并且在 netmap 变化（peer 开始/停止广告
// exit node）后能刷新，所以统一用 WatchIPNBus 驱动：
//
//  1. 第一次进入 Running 后应用一次完整 prefs；
//  2. 之后每次 PeersChanged/SelfChange/State 变化都重新核对一遍，
//     目标 exit node 换了 ID、prefs 被外部改掉都能纠正；
//  3. 应用结果写进 prefsState，DeviceStatus 的 prefs 字段把它暴露给 Swift，
//     ConfigurePrefs 的等待路径把失败明确返回给启动调用方（不再静默）。
//
// 不用轮询 Status 当唯一触发源：状态轮询只拿快照，看不到「peer 从
// 非 exit node 变成 exit node」的瞬间；IPN bus 才有这个事件。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

const (
	// prefWaitDefault 是 ConfigurePrefs 在 waitMS<=0 时不等待；
	// 具体超时由 Swift 侧传入（TSEngine 用 20s）。
	prefsApplyTimeout  = 10 * time.Second
	prefsRetryInterval = 10 * time.Second
	prefsPollInterval  = 200 * time.Millisecond
	unresolvedExitID   = tailcfg.StableNodeID("auto:any") // 见 ipn/ipnlocal/local.go:9192
)

// prefsOptions 是 Swift 侧 DeviceConfigurePrefs 的入参（JSON）。
// 指针字段区分「没配」和「配成 false」，与 mihomo 的 *bool 语义一致。
//
// 只收**客户端连接**相关的选项。`MaskedPrefs` 里还有一大片（ShieldsUp /
// AdvertiseRoutes / RunSSH / AdvertiseTags…）是「本机对外提供什么」，属于
// 服务端行为，配置文件不表达它们，这里也不暴露。
//
// 这些字段都能在引擎运行期通过 `local.Client.EditPrefs` 改，不需要重启或
// 重新登录——这也是官方客户端改设备名不用重登的原因。
type prefsOptions struct {
	ExitNode               *string `json:"exitNode,omitempty"`
	ExitNodeAllowLANAccess *bool   `json:"exitNodeAllowLANAccess,omitempty"`
	AcceptRoutes           *bool   `json:"acceptRoutes,omitempty"`
	AcceptDNS              *bool   `json:"acceptDNS,omitempty"`
	// Hostname 是向控制面注册的设备名。改动会即时生效。
	Hostname string `json:"hostname,omitempty"`
	// AdvertiseExitNode 让本机成为出口节点：向控制面广告 0.0.0.0/0 与 ::/0。
	// 广告之后还要在管理后台批准，其它设备才选得到本机。
	AdvertiseExitNode *bool `json:"advertiseExitNode,omitempty"`
}

func (o prefsOptions) empty() bool {
	return o.ExitNode == nil && o.ExitNodeAllowLANAccess == nil &&
		o.AcceptRoutes == nil && o.AcceptDNS == nil && o.Hostname == "" &&
		o.AdvertiseExitNode == nil
}

// validate 只做不需要 netmap 的检查；exit node 是否存在/是否广告要等
// Running 后拿 Status 再判断。
func (o prefsOptions) validate() error {
	// 设备名进的是控制面的节点列表，不允许空白与路径分隔符：写错了要在这里
	// 直接报，而不是等 tailscaled 回一个看不懂的错误。
	if h := strings.TrimSpace(o.Hostname); h != "" {
		if strings.ContainsAny(h, " \t\r\n/\\") || h == "." || h == ".." {
			return fmt.Errorf("tsbridge: invalid hostname %q", h)
		}
	}
	if o.ExitNode == nil {
		return nil
	}
	target := strings.TrimSpace(*o.ExitNode)
	if target == "" {
		return nil
	}
	if strings.HasPrefix(target, "auto:") {
		if _, ok := ipn.ParseAutoExitNodeString(target); ok {
			return nil
		}
		return fmt.Errorf("tsbridge: invalid exit node %q: auto: 表达式不能为空", target)
	}
	if _, err := netip.ParseAddr(target); err == nil {
		return nil
	}
	// MagicDNS 短名/FQDN：不允许空白和路径分隔符，避免把明显写错的值
	// 拖到启动超时之后才报错。
	if strings.ContainsAny(target, " \t\r\n/") || target == "." {
		return fmt.Errorf("tsbridge: invalid exit node %q: must be an IP, MagicDNS name, or auto:<expr>", target)
	}
	return nil
}

// prefsSnapshot 是 EditPrefs 之后从 LocalAPI 读回的真实 prefs。
type prefsSnapshot struct {
	Hostname               string `json:"hostname,omitempty"`
	RouteAll               bool   `json:"routeAll"`
	CorpDNS                bool   `json:"corpDNS"`
	ExitNodeAllowLANAccess bool   `json:"exitNodeAllowLANAccess"`
	ExitNodeID             string `json:"exitNodeID,omitempty"`
	ExitNodeIP             string `json:"exitNodeIP,omitempty"`
	AutoExitNode           string `json:"autoExitNode,omitempty"`
}

// exitNodeSnapshot 是当前实际生效的出口节点（ipnstate.Status.ExitNodeStatus）。
type exitNodeSnapshot struct {
	ID     string   `json:"id"`
	Online bool     `json:"online"`
	IPs    []string `json:"ips"`
}

// prefsReport 是 DeviceStatus JSON 里的 "prefs" 字段，供 Swift 诊断/断言。
type prefsReport struct {
	Configured             bool              `json:"configured"`
	Applied                bool              `json:"applied"`
	Error                  string            `json:"error,omitempty"`
	Pending                string            `json:"pending,omitempty"`
	ExitNodeTarget         string            `json:"exitNodeTarget,omitempty"`
	ExitNodeID             string            `json:"exitNodeID,omitempty"`
	ExitNodeIP             string            `json:"exitNodeIP,omitempty"`
	AutoExitNode           string            `json:"autoExitNode,omitempty"`
	RouteAll               bool              `json:"routeAll"`
	CorpDNS                bool              `json:"corpDNS"`
	ExitNodeAllowLANAccess bool              `json:"exitNodeAllowLANAccess"`
	ExitNodeActive         bool              `json:"exitNodeActive"`
	AppliedAt              string            `json:"appliedAt,omitempty"`
	Snapshot               *prefsSnapshot    `json:"snapshot,omitempty"`
	Exit                   *exitNodeSnapshot `json:"exit,omitempty"`
}

// prefsState 是单个 tsnet 节点的选项状态。一把锁保护全部字段；
// 只在读写小结构时持有，绝不跨 LocalAPI 调用持有。
type prefsState struct {
	mu         sync.Mutex
	opts       prefsOptions
	configured bool
	applied    bool
	lastErr    string
	pending    string
	appliedAt  time.Time
	snapshot   prefsSnapshot
	exit       *exitNodeSnapshot
	peerRoutes []string
}

// tsNode 是一个 tsnet 实例及其客户端选项状态。
type tsNode struct {
	srv   *tsnet.Server
	prefs prefsState

	// ctx/cancel 控制 prefs watcher 的生命周期；DeviceStop 时 cancel。
	ctx    context.Context
	cancel context.CancelFunc

	wake      chan struct{}
	watchOnce sync.Once
}

func newTSNode(srv *tsnet.Server) *tsNode {
	ctx, cancel := context.WithCancel(context.Background())
	return &tsNode{srv: srv, ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1)}
}

func (n *tsNode) wakeup() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

// configure 存入目标选项并唤醒 watcher。waitMS<=0 时只登记不等待。
func (n *tsNode) configure(o prefsOptions) error {
	if err := o.validate(); err != nil {
		return err
	}
	n.prefs.mu.Lock()
	n.prefs.opts = o
	n.prefs.configured = !o.empty()
	n.prefs.applied = o.empty()
	n.prefs.lastErr = ""
	n.prefs.pending = ""
	n.prefs.mu.Unlock()
	if !o.empty() {
		n.ensureWatcher()
		n.wakeup()
	}
	return nil
}

func (n *tsNode) ensureWatcher() {
	n.watchOnce.Do(func() { go n.watchPrefs() })
}

// waitApplied 轮询 prefsState，直到选项生效、出现明确错误或超时。
//
// 错误一律视为「明确失败」直接返回：普通启动调用方要的是「配错了就别
// 静默把隧道拉起来」。短暂状态（backend 还没 Running）不算错误，继续等。
func (n *tsNode) waitApplied(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		n.prefs.mu.Lock()
		applied := n.prefs.applied
		lastErr := n.prefs.lastErr
		pending := n.prefs.pending
		n.prefs.mu.Unlock()

		if applied {
			return nil
		}
		if lastErr != "" {
			return fmt.Errorf("%s", lastErr)
		}
		if time.Now().After(deadline) {
			if pending == "" {
				pending = "prefs 未在超时前生效"
			}
			return fmt.Errorf("tsbridge: %s（等待 %s）", pending, timeout)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// watchPrefs 是唯一的 prefs 写入者：IPN bus 事件、配置唤醒、定时重试都在
// 这个 goroutine 里串行处理，所以 tryApply 不需要额外加锁去防并发应用。
func (n *tsNode) watchPrefs() {
	lc, err := n.srv.LocalClient()
	if err != nil {
		n.setApplyError(fmt.Sprintf("tsbridge: LocalClient: %v", err))
		return
	}
	ctx := n.ctx
	wt, err := lc.WatchIPNBus(ctx,
		ipn.NotifyInitialState|ipn.NotifyInitialPrefs|ipn.NotifyInitialStatus|ipn.NotifyPeerChanges)
	if err != nil {
		n.setApplyError(fmt.Sprintf("tsbridge: watch IPN bus: %v", err))
		return
	}
	defer wt.Close()

	events := make(chan ipn.Notify, 8)
	go func() {
		for {
			ntf, err := wt.Next()
			if err != nil {
				close(events)
				return
			}
			select {
			case events <- ntf:
			case <-ctx.Done():
				return
			}
		}
	}()

	ticker := time.NewTicker(prefsRetryInterval)
	defer ticker.Stop()

	n.tryApply()
	for {
		select {
		case <-ctx.Done():
			return
		case ntf, ok := <-events:
			if !ok {
				return
			}
			if ntf.ErrMessage != nil {
				n.setApplyError(fmt.Sprintf("tsbridge: backend: %s", *ntf.ErrMessage))
				continue
			}
			// State/PeersChanged/SelfChange 都可能改变 exit node 的可解析性。
			n.tryApply()
		case <-n.wake:
			n.tryApply()
		case <-ticker.C:
			n.tryApply()
		}
	}
}

func (n *tsNode) configured() bool {
	n.prefs.mu.Lock()
	defer n.prefs.mu.Unlock()
	return n.prefs.configured
}

func (n *tsNode) options() prefsOptions {
	n.prefs.mu.Lock()
	defer n.prefs.mu.Unlock()
	return n.prefs.opts
}

func (n *tsNode) setApplyError(msg string) {
	n.prefs.mu.Lock()
	n.prefs.applied = false
	n.prefs.lastErr = msg
	n.prefs.pending = ""
	n.prefs.mu.Unlock()
}

// tryApply 尝试把目标选项落到 tsnet prefs。只在 watcher goroutine 调用。
func (n *tsNode) tryApply() {
	if !n.configured() {
		return
	}
	o := n.options()
	ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
	defer cancel()

	lc, err := n.srv.LocalClient()
	if err != nil {
		n.setPending(fmt.Sprintf("LocalClient: %v", err))
		return
	}
	st, err := lc.Status(ctx)
	if err != nil {
		n.setPending(fmt.Sprintf("读取状态失败: %v", err))
		return
	}
	n.observe(st)
	if st.BackendState != "Running" {
		n.setPending("backend 未运行（" + st.BackendState + "）")
		return
	}

	cur, err := lc.GetPrefs(ctx)
	if err != nil {
		n.setPending(fmt.Sprintf("读取 prefs 失败: %v", err))
		return
	}

	// 先解析 exit node 目标：不存在/未广告 exit node 属于明确错误，
	// 不进入 EditPrefs（否则 tailscaled 会装黑洞路由，症状更难懂）。
	var wantIP netip.Addr
	var wantID tailcfg.StableNodeID
	var wantAuto ipn.ExitNodeExpression
	isAuto := false
	clearExitNode := false
	exitNodeTarget := ""
	if o.ExitNode != nil {
		exitNodeTarget = strings.TrimSpace(*o.ExitNode)
		if exitNodeTarget == "" {
			clearExitNode = true
		} else if expr, ok := ipn.ParseAutoExitNodeString(exitNodeTarget); ok {
			isAuto = true
			wantAuto = expr
			if string(cur.AutoExitNode) != string(expr) {
				if err := n.edit(ctx, lc, &ipn.MaskedPrefs{
					AutoExitNodeSet: true,
					Prefs:           ipn.Prefs{AutoExitNode: expr},
				}); err != nil {
					n.setApplyError(err.Error())
					return
				}
			}
		} else {
			ip, id, err := resolveExitNode(exitNodeTarget, st)
			if err != nil {
				n.setApplyError(err.Error())
				return
			}
			wantIP, wantID = ip, id
		}
	}

	mp := &ipn.MaskedPrefs{}
	changed := false
	// 设备名：只有与当前值不同才写，避免每次轮询都发一次 EditPrefs。
	if h := strings.TrimSpace(o.Hostname); h != "" && cur.Hostname != h {
		mp.Hostname = h
		mp.HostnameSet = true
		changed = true
	}
	// 本机作为出口节点：比对现有 AdvertiseRoutes 里有没有那两条 /0，
	// 与期望不符才写，避免每次轮询都发 EditPrefs。
	if o.AdvertiseExitNode != nil {
		want := *o.AdvertiseExitNode
		prev := append([]netip.Prefix(nil), cur.AdvertiseRoutes...)
		cur.SetAdvertiseExitNode(want)
		if !sameRoutes(prev, cur.AdvertiseRoutes) {
			mp.AdvertiseRoutes = append([]netip.Prefix(nil), cur.AdvertiseRoutes...)
			mp.AdvertiseRoutesSet = true
			changed = true
		}
	}
	if o.AcceptRoutes != nil && cur.RouteAll != *o.AcceptRoutes {
		mp.RouteAll = *o.AcceptRoutes
		mp.RouteAllSet = true
		changed = true
	}
	if o.AcceptDNS != nil && cur.CorpDNS != *o.AcceptDNS {
		mp.CorpDNS = *o.AcceptDNS
		mp.CorpDNSSet = true
		changed = true
	}
	if o.ExitNodeAllowLANAccess != nil && cur.ExitNodeAllowLANAccess != *o.ExitNodeAllowLANAccess {
		mp.ExitNodeAllowLANAccess = *o.ExitNodeAllowLANAccess
		mp.ExitNodeAllowLANAccessSet = true
		changed = true
	}
	if clearExitNode {
		if cur.ExitNodeID != "" || cur.ExitNodeIP.IsValid() || cur.AutoExitNode != "" {
			mp.ExitNodeID = ""
			mp.ExitNodeIDSet = true
			mp.ExitNodeIP = netip.Addr{}
			mp.ExitNodeIPSet = true
			mp.AutoExitNode = ""
			mp.AutoExitNodeSet = true
			changed = true
		}
	} else if wantID != "" {
		// 与 mihomo 一致：用 SetExitNodeIP 表达目标；tailscaled 自己解析成 ID。
		already := cur.ExitNodeID != "" && cur.ExitNodeID != unresolvedExitID && string(cur.ExitNodeID) == string(wantID)
		if !already {
			mp.ExitNodeIPSet = true
			if err := mp.SetExitNodeIP(exitNodeTarget, st); err != nil {
				n.setApplyError(fmt.Sprintf("设置 exit node %q 失败: %v", exitNodeTarget, err))
				return
			}
			changed = true
		}
	}
	if changed {
		if err := n.edit(ctx, lc, mp); err != nil {
			n.setApplyError(err.Error())
			return
		}
	}

	// 回读校验：EditPrefs 成功不等于字段真的落地。
	got, err := lc.GetPrefs(ctx)
	if err != nil {
		n.setPending(fmt.Sprintf("回读 prefs 失败: %v", err))
		return
	}
	if err := verifyPrefs(got, o, wantID, wantAuto); err != nil {
		n.setApplyError(err.Error())
		return
	}

	// 显式 exit node 还要等它真的被选中：ExitNodeStatus 由 backend 在
	// netmap 里解析出节点并装好路由后才有。等不到就是明确失败。
	if exitNodeTarget != "" && !isAuto {
		active, err := n.waitExitNodeActive(ctx, lc, wantID, wantIP)
		if err != nil {
			n.setApplyError(err.Error())
			return
		}
		if !active {
			n.setApplyError(fmt.Sprintf("tsbridge: exit node %q 已写入 prefs 但未生效（ExitNodeStatus 为空）", exitNodeTarget))
			return
		}
	}

	n.prefs.mu.Lock()
	n.prefs.applied = true
	n.prefs.lastErr = ""
	n.prefs.pending = ""
	n.prefs.appliedAt = time.Now()
	n.prefs.snapshot = snapshotOf(got)
	n.prefs.mu.Unlock()
}

// sameRoutes 比较两组前缀是否完全相同（顺序无关）。
func sameRoutes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[netip.Prefix]struct{}, len(a))
	for _, r := range a {
		set[r] = struct{}{}
	}
	for _, r := range b {
		if _, ok := set[r]; !ok {
			return false
		}
	}
	return true
}

func (n *tsNode) edit(ctx context.Context, lc *local.Client, mp *ipn.MaskedPrefs) error {
	if _, err := lc.EditPrefs(ctx, mp); err != nil {
		return fmt.Errorf("tsbridge: EditPrefs 失败: %v", err)
	}
	return nil
}

func (n *tsNode) setPending(msg string) {
	n.prefs.mu.Lock()
	n.prefs.pending = msg
	n.prefs.mu.Unlock()
}

// waitExitNodeActive 轮询 Status，直到 ExitNodeStatus 指向目标节点。
func (n *tsNode) waitExitNodeActive(ctx context.Context, lc *local.Client, wantID tailcfg.StableNodeID, wantIP netip.Addr) (bool, error) {
	deadline := time.Now().Add(prefsApplyTimeout)
	for {
		st, err := lc.Status(ctx)
		if err != nil {
			return false, fmt.Errorf("tsbridge: 读取 exit node 状态失败: %v", err)
		}
		if es := st.ExitNodeStatus; es != nil {
			if wantID == "" || es.ID == wantID || containsAddr(es.TailscaleIPs, wantIP) {
				n.prefs.mu.Lock()
				n.prefs.exit = exitSnapshotOf(es)
				n.prefs.mu.Unlock()
				return true, nil
			}
		}
		if time.Now().After(deadline) {
			return false, nil
		}
		time.Sleep(prefsPollInterval)
	}
}

// observe 把 status 里与选项/R 路由相关的观测值存下来，供 DeviceStatus 暴露。
func (n *tsNode) observe(st *ipnstate.Status) {
	routes := peerPrimaryRoutes(st)
	exit := exitSnapshotOf(st.ExitNodeStatus)
	n.prefs.mu.Lock()
	n.prefs.peerRoutes = routes
	n.prefs.exit = exit
	n.prefs.mu.Unlock()
}

// prefsReport 生成 DeviceStatus JSON 里的 prefs 字段。未配置时返回 nil。
func (n *tsNode) prefsReport() *prefsReport {
	n.prefs.mu.Lock()
	defer n.prefs.mu.Unlock()
	if !n.prefs.configured {
		return nil
	}
	var exitTarget string
	if n.prefs.opts.ExitNode != nil {
		exitTarget = *n.prefs.opts.ExitNode
	}
	r := &prefsReport{
		Configured:             true,
		Applied:                n.prefs.applied,
		Error:                  n.prefs.lastErr,
		Pending:                n.prefs.pending,
		ExitNodeTarget:         exitTarget,
		RouteAll:               n.prefs.snapshot.RouteAll,
		CorpDNS:                n.prefs.snapshot.CorpDNS,
		ExitNodeAllowLANAccess: n.prefs.snapshot.ExitNodeAllowLANAccess,
		ExitNodeID:             n.prefs.snapshot.ExitNodeID,
		ExitNodeIP:             n.prefs.snapshot.ExitNodeIP,
		AutoExitNode:           n.prefs.snapshot.AutoExitNode,
	}
	if !n.prefs.appliedAt.IsZero() {
		r.AppliedAt = n.prefs.appliedAt.UTC().Format(time.RFC3339)
		r.Snapshot = &n.prefs.snapshot
	}
	if n.prefs.exit != nil {
		r.ExitNodeActive = true
		r.Exit = n.prefs.exit
	}
	return r
}

// ---- 纯函数（可单测） ----

// resolveExitNode 把 exit-node 的字符串目标解析成 (IP, StableNodeID)。
// 语义对齐 ipn.Prefs.SetExitNodeIP / exitNodeIPOfArg（IP 或 MagicDNS 名，
// 只接受对端节点、必须广告 exit node）。
func resolveExitNode(target string, st *ipnstate.Status) (netip.Addr, tailcfg.StableNodeID, error) {
	if st == nil {
		return netip.Addr{}, "", fmt.Errorf("tsbridge: 读取 status 失败，无法解析 exit node %q", target)
	}
	if ip, err := netip.ParseAddr(target); err == nil {
		for _, self := range st.TailscaleIPs {
			if self == ip {
				return netip.Addr{}, "", fmt.Errorf("tsbridge: 不能把本节点 %v 设为 exit node", ip)
			}
		}
		for _, ps := range st.Peer {
			if ps == nil {
				continue
			}
			for _, a := range ps.TailscaleIPs {
				if a != ip {
					continue
				}
				if !ps.ExitNodeOption {
					return netip.Addr{}, "", fmt.Errorf("tsbridge: 节点 %v 没有在广告 exit node（未批准或未开启）", ip)
				}
				return ip, ps.ID, nil
			}
		}
		return netip.Addr{}, "", fmt.Errorf("tsbridge: tailnet 里没有 IP 为 %v 的 exit node", ip)
	}

	// MagicDNS 短名 / FQDN
	matches := matchingPeers(strings.TrimSuffix(target, "."), st)
	switch len(matches) {
	case 0:
		return netip.Addr{}, "", fmt.Errorf("tsbridge: 没有名为 %q 的节点（exit node 必须是 IP 或 MagicDNS 名）", target)
	case 1:
		ps := matches[0]
		if !ps.ExitNodeOption {
			return netip.Addr{}, "", fmt.Errorf("tsbridge: 节点 %q 没有在广告 exit node（未批准或未开启）", target)
		}
		if len(ps.TailscaleIPs) == 0 {
			return netip.Addr{}, "", fmt.Errorf("tsbridge: 节点 %q 没有 Tailscale IP", target)
		}
		return ps.TailscaleIPs[0], ps.ID, nil
	default:
		return netip.Addr{}, "", fmt.Errorf("tsbridge: exit node 名 %q 有歧义（匹配到 %d 个节点）", target, len(matches))
	}
}

func matchingPeers(target string, st *ipnstate.Status) []*ipnstate.PeerStatus {
	if st == nil {
		return nil
	}
	var out []*ipnstate.PeerStatus
	suffix := strings.TrimSuffix(st.MagicDNSSuffix, ".")
	for _, ps := range st.Peer {
		if ps == nil {
			continue
		}
		fqdn := strings.TrimSuffix(ps.DNSName, ".")
		base := fqdn
		if suffix != "" {
			base = strings.TrimSuffix(fqdn, "."+suffix)
		}
		if strings.EqualFold(target, base) || strings.EqualFold(target, fqdn) {
			out = append(out, ps)
		}
	}
	return out
}

// verifyPrefs 检查 EditPrefs 回读的 prefs 与目标一致。
func verifyPrefs(p *ipn.Prefs, o prefsOptions, wantID tailcfg.StableNodeID, wantAuto ipn.ExitNodeExpression) error {
	if p == nil {
		return fmt.Errorf("tsbridge: EditPrefs 后没有返回 prefs")
	}
	if h := strings.TrimSpace(o.Hostname); h != "" && p.Hostname != h {
		return fmt.Errorf("tsbridge: hostname 未生效（%q，期望 %q）", p.Hostname, h)
	}
	if o.AcceptRoutes != nil && p.RouteAll != *o.AcceptRoutes {
		return fmt.Errorf("tsbridge: accept-routes 未生效（RouteAll=%v，期望 %v）", p.RouteAll, *o.AcceptRoutes)
	}
	if o.AcceptDNS != nil && p.CorpDNS != *o.AcceptDNS {
		return fmt.Errorf("tsbridge: accept-dns 未生效（CorpDNS=%v，期望 %v）", p.CorpDNS, *o.AcceptDNS)
	}
	if o.ExitNodeAllowLANAccess != nil && p.ExitNodeAllowLANAccess != *o.ExitNodeAllowLANAccess {
		return fmt.Errorf("tsbridge: exit-node-allow-lan-access 未生效（%v，期望 %v）",
			p.ExitNodeAllowLANAccess, *o.ExitNodeAllowLANAccess)
	}
	if o.AdvertiseExitNode != nil {
		hasExitRoutes := p.AdvertisesExitNode()
		if hasExitRoutes != *o.AdvertiseExitNode {
			return fmt.Errorf("tsbridge: advertise-exit-node 未生效（%v，期望 %v）",
				hasExitRoutes, *o.AdvertiseExitNode)
		}
	}
	if o.ExitNode != nil && strings.TrimSpace(*o.ExitNode) == "" {
		if p.ExitNodeID != "" || p.ExitNodeIP.IsValid() || p.AutoExitNode != "" {
			return fmt.Errorf("tsbridge: exit node 未清除（ID=%q IP=%v auto=%q）",
				p.ExitNodeID, p.ExitNodeIP, p.AutoExitNode)
		}
	}
	if wantAuto != "" && p.AutoExitNode != wantAuto {
		return fmt.Errorf("tsbridge: auto exit node 未生效（%q，期望 %q）", p.AutoExitNode, wantAuto)
	}
	if wantID != "" {
		if p.ExitNodeID == "" && !p.ExitNodeIP.IsValid() {
			return fmt.Errorf("tsbridge: exit node 未写入 prefs")
		}
		if p.ExitNodeID == unresolvedExitID {
			return fmt.Errorf("tsbridge: exit node 仍未解析（prefs 停在 %q）", p.ExitNodeID)
		}
		// 已解析成 ID 时必须指向目标节点；还停在 ExitNodeIP（等待 netmap
		// 解析）时交给 waitExitNodeActive 判断。
		if p.ExitNodeID != "" && p.ExitNodeID != wantID && !p.ExitNodeIP.IsValid() {
			return fmt.Errorf("tsbridge: exit node 指向 %q，期望 %q", p.ExitNodeID, wantID)
		}
	}
	return nil
}

func snapshotOf(p *ipn.Prefs) prefsSnapshot {
	s := prefsSnapshot{
		Hostname:               p.Hostname,
		RouteAll:               p.RouteAll,
		CorpDNS:                p.CorpDNS,
		ExitNodeAllowLANAccess: p.ExitNodeAllowLANAccess,
		ExitNodeID:             string(p.ExitNodeID),
		AutoExitNode:           string(p.AutoExitNode),
	}
	if p.ExitNodeIP.IsValid() {
		s.ExitNodeIP = p.ExitNodeIP.String()
	}
	return s
}

func exitSnapshotOf(es *ipnstate.ExitNodeStatus) *exitNodeSnapshot {
	if es == nil {
		return nil
	}
	out := &exitNodeSnapshot{ID: string(es.ID), Online: es.Online}
	for _, p := range es.TailscaleIPs {
		out.IPs = append(out.IPs, p.Addr().String())
	}
	sort.Strings(out.IPs)
	return out
}

// peerPrimaryRoutes 汇总对端被控制面指定为主路由的网段。这是
// accept-routes 真正能装进系统路由的集合（控制面批准 + 本端 RouteAll）。
func peerPrimaryRoutes(st *ipnstate.Status) []string {
	if st == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, ps := range st.Peer {
		if ps == nil || ps.PrimaryRoutes == nil || ps.PrimaryRoutes.IsNil() {
			continue
		}
		for _, r := range ps.PrimaryRoutes.All() {
			s := r.String()
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func containsAddr(list []netip.Prefix, want netip.Addr) bool {
	if !want.IsValid() {
		return false
	}
	for _, p := range list {
		if p.Addr() == want || p.Contains(want) {
			return true
		}
	}
	return false
}

// ---- 导出的 gomobile API ----

// DeviceConfigurePrefs 登记并（waitMS>0 时）等待 Tailscale 客户端选项生效。
// optionsJSON 字段：exitNode / exitNodeAllowLANAccess / acceptRoutes / acceptDNS。
// 返回 error 表示配置非法或无法生效——调用方应据此让启动失败，不能静默。
func DeviceConfigurePrefs(handle int32, optionsJSON string, waitMS int32) error {
	var o prefsOptions
	if strings.TrimSpace(optionsJSON) != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &o); err != nil {
			return fmt.Errorf("tsbridge: invalid prefs config: %v", err)
		}
	}
	n := nodeFor(handle)
	if n == nil {
		return fmt.Errorf("tsbridge: not started")
	}
	if err := n.configure(o); err != nil {
		return err
	}
	if o.empty() || waitMS <= 0 {
		return nil
	}
	return n.waitApplied(time.Duration(waitMS) * time.Millisecond)
}

// DevicePrefsStatus 返回选项应用结果 JSON（未配置时 configured=false）。
func DevicePrefsStatus(handle int32) string {
	n := nodeFor(handle)
	if n == nil {
		return `{"configured":false}`
	}
	r := n.prefsReport()
	if r == nil {
		return `{"configured":false}`
	}
	b, err := json.Marshal(r)
	if err != nil {
		return `{"configured":true,"error":"encode failed"}`
	}
	return string(b)
}

// DevicePeerRoutes 返回对端被批准/当前作为主路由的网段 JSON 数组，
// 供 Swift 在 accept-routes=true 时并入 NE includedRoutes。
func DevicePeerRoutes(handle int32) string {
	n := nodeFor(handle)
	if n == nil {
		return "[]"
	}
	n.prefs.mu.Lock()
	routes := append([]string(nil), n.prefs.peerRoutes...)
	n.prefs.mu.Unlock()
	b, err := json.Marshal(routes)
	if err != nil {
		return "[]"
	}
	return string(b)
}
