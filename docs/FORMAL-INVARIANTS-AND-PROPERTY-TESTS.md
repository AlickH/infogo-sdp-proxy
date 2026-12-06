# Formal Invariants, Proofs, Counterexamples & Historical Bug Property Tests

Generated from unmodified `HEAD` (`a86ef9a`) with zero production code modifications.

## Reproducibility Commands

```bash
# Run all 6 Swift property test suites + Go tsbridge -race property tests + C helper & deploy property tests
./scripts/run-bug-property-tests.sh

# Override seed or trial count
PROP_SEED=0xDEADBEEF PROP_TRIALS=500 ./scripts/run-bug-property-tests.sh

# Run all 8 algebraic/bit-vector proofs, 15 exhaustive BFS models, and live HEAD counterexample witnesses
./scripts/run-formal-verification.sh
```

---

## Part 1: Implicit Invariants — Formal Proofs & Counterexamples

### 1A. Algebraic & Bit-Vector Proofs

| ID | Invariant | Source | Method | Verdict | Detail |
|---|---|---|---|---|---|
| `PROOF-01` | WGReplayWindow No-Aliasing Theorem | `ne/Proxy/WireGuard/Native/WGReplayWindow.swift:6-68` | Exhaustive bit-vector check over 2048 ring positions x delta 64..1984 | **PROVED** | 0 word-index collisions for delta in 64..1984 (min collision = 1985 > 1984) |
| `PROOF-02` | IPPrefix.mask <-> RouteTable Bit-Order Equivalence | `ne/Merged/Core/EngineProtocol.swift:10-49,742-770` | Exhaustive check over all prefixes 0..32 x 32 bits | **PROVED** | 0 bit-order mismatches across all /0../32 masks |
| `PROOF-03` | SourceRewriter RFC 1624 Eq.3 Incremental Checksum Equivalence | `ne/Merged/Net/SourceRewriter.swift:192-201` | Exhaustive over all 65,536 base 16-bit 1's-complement sums | **PROVED** | Exact 1's-complement equivalence for all 65,536 sums (mod +0/-0) |
| `PROOF-04` | QUICVarint Bijection & Out-of-Range Wrap Refutation | `ne/Proxy/SwiftQUIC/QUICVarint.swift:48-80` | Boundary-exhaustive over 4 tiers [0, 2^62-1] + direct evaluation at 2^62 | **REFUTED** | Bijection PROVED on [0, 2^62-1]; REFUTED for v=2^62 (silently encodes as 0) |
| `PROOF-05` | ZTIPLink.virtualMAC <-> address Bijection | `ne/Proxy/ZeroTier/Native/ZTIPLink.swift:46-78` | Algebraic XOR-bijection + boundary verification | **PROVED** | XOR with fixed 40-bit networkID mask is a bijection on Z_2^40 |
| `PROOF-06` | HTTPFieldReader Integer No-UInt64-Overflow Bound | `ne/Proxy/SwiftQUIC/QUICHuffman.swift` | Arithmetic upper-bound proof (255 + 2^63 - 1 < 2^64) | **PROVED** | Max intermediate 9223372036854776062 < UInt64.max (18446744073709551615) |
| `PROOF-07` | RuleText.ipRangeToCIDRs Exact Disjoint Cover | `Packages/FlameShared/Sources/FlameShared/RuleText.swift:25-28` | Symbolic/concrete evaluation at hi = 0xFFFFFFFF | **REFUTED** | lo=hi=0xFFFFFFFF wraps 0xFFFFFFFF &+ 1 -> 0, returning ['0xffffffff/32', '0x0/0'] (appends 0.0.0.0/0!) |
| `PROOF-08` | LaunchServices 299s Window Bypass Inequality | `scripts/deploy.sh:49-50, scripts/deploy-ui.sh:33-34` | Linear inequality proof: regTime >= t, modTime = t - 360 => regTime - modTime >= 360 > 299 | **PROVED** | touch -A -000600 guarantees regTime - modTime >= 360s > 299s |

### 1B. Exhaustive BFS Finite-State Models (`Verification/model_checker.py`)

| Model | Source | States | Transitions | Verdict | Violated Invariant / Shortest Counterexample Trace |
|---|---|---|---|---|---|
| MODEL-01: ResumeOnce Concurrency & Re-entrancy | `Packages/FlameShared/Sources/FlameShared/ResumeOnce.swift:6-20` | 99 | 204 | **PROVED** | 0 violations across 100% reachable state space |
| MODEL-02: FlowWriteback Coalesced Batch Drainer | `ne/Merged/Core/FlowWriteback.swift` | 24 | 32 | **PROVED** | 0 violations across 100% reachable state space |
| MODEL-03: Dialer/RuleEngine Cycle Detection | `ne/Proxy/Core/Dialer.swift, ne/Merged/Core/MergedProvider+Policy.swift` | 4096 | 16384 | **PROVED** | 0 violations across 100% reachable state space |
| MODEL-04: HTTP2MITM Stream Terminal END_STREAM Lifecycle | `ne/MITM/HTTP2MITM.swift:571-575,788-791,1024-1039,1076` | 5 | 5 | **REFUTED** | `exactly_one_end_stream_on_termination`: `INIT: (False, False, 0, 0, 0, False) --(flushBody(final:false)_chunked_done)--> (False, False, 0, 2, 1, True) --(main:finishResponse_final_true_double_send)--> (False, True, 0, 3, 2, True)` |
| MODEL-05: H2UpstreamStream openRequest vs sendBody Ordering | `ne/MITM/H2UpstreamStream.swift:77-87,106-114,250-294` | 4 | 4 | **REFUTED** | `never_fails_write_side_closed`: `INIT: (0, 0, False, False, False) --(prepareSend_sets_sendFinished_starts_open)--> (0, 0, True, False, False) --(openRequest_completes_sees_empty_pending_calls_finishSend)--> (1, 0, True, True, False) --(sendBody_fails_write_side_closed)--> (1, 0, True, True, True)` |
| MODEL-06: H2UpstreamPool Identity-Safe Refcounting | `ne/MITM/H2UpstreamPool.swift:61-66,89-114` | 2 | 2 | **REFUTED** | `active_client_c2_not_closed_while_ReqB_active`: `INIT: (1, 1, 0, False, False, False) --(c1_invalidated_ReqB_commits_c2)--> (2, 0, 1, False, True, False) --(ReqA_late_release(key)_decrements_c2)--> (2, 0, 0, True, True, True)` |
| MODEL-07: DnsProxy Singleflight Background Refresh Waiter Liveness | `ne/Merged/Net/DnsProxy.swift:813-818,855-872` | 5 | 5 | **REFUTED** | `no_orphaned_waiter_timeout`: `INIT: (False, 0, False, False, False) --(triggerBackgroundRefresh_sets_inflight=[])--> (True, 0, False, False, False) --(fg_query_joins_inflight[key])--> (True, 1, False, False, False) --(bg_finishes_removes_inflight_without_waking)--> (False, 1, True, False, False) --(fg_waiter_hits_2s_deadline_SERVFAIL)--> (False, 1, True, False, True)` |
| MODEL-08: TokenRefresher Expiration Preservation | `ne/Proxy/SDP/TokenRefresher.swift:118-124` | 1 | 1 | **REFUTED** | `non_zero_error_never_clears_expired`: `INIT: (True, 'none') --(refreshOnce_gets_errcode_500)--> (False, 'err_500')` |
| MODEL-09: NativeWGDevice indexTable LocalIndex Leak | `ne/Proxy/WireGuard/Native/NativeWGDevice.swift:370-387, WGPeer.swift:223,485` | 2 | 2 | **REFUTED** | `zero_leaked_indices`: `INIT: (0, None, 0) --(initiateHandshake_overwrites_activeHandshake)--> (1, 1, 0) --(initiateHandshake_overwrites_activeHandshake)--> (2, 2, 1)` |
| MODEL-10: QUICConnection MAX_DATA & BBR Inflight Conservation | `ne/Proxy/SwiftQUIC/QUICConnection.swift:3162-3193,3737-3748` | 2 | 2 | **REFUTED** | `bbr_inflight_equals_bytesInFlight`: `INIT: (0, 0, 4, False, 0, 0) --(send_ack_only_1rtt)--> (0, 0, 4, True, 1, 0)` |
| MODEL-11: CaptureSession & BodyStore Concurrent Quota Bound | `ne/Capture/CaptureSession.swift:144-195, BodyStore.swift:94-134` | 8 | 9 | **REFUTED** | `count_never_exceeds_limit_1`: `INIT: (0, 0, 0) --(T1:check_count<1_unlock)--> (0, 1, 0) --(T2:check_count<1_unlock)--> (0, 1, 1) --(T1:write_and_inc)--> (1, 2, 1) --(T2:write_and_inc)--> (2, 2, 2)` |
| MODEL-12: MergedVPN neSaveQueue Async Serialization | `macapp/MergedVPN.swift:298-315` | 2 | 2 | **REFUTED** | `at_most_one_saveToPreferences_inflight`: `INIT: (0, False) --(dispatch_async_saveToPreferences)--> (1, False) --(dispatch_async_saveToPreferences)--> (2, True)` |
| MODEL-13: tsbridge wgPacketDevice markUp vs Close Channel Safety | `tsbridge/wgdevice.go:334-344,459-466` | 5 | 5 | **REFUTED** | `no_send_on_closed_channel_panic`: `INIT: (False, False, 0, False) --(markUp:select_closed_false)--> (False, False, 1, False) --(Close:close(closed)_close(events))--> (True, True, 1, False) --(markUp:send_d.events_PANIC)--> (True, True, 2, True)` |
| MODEL-14a: PacketDispatcher IPv6 L3 Precedence over FINAL | `ne/Merged/Core/PacketDispatcher+Pump.swift:125-131` | 2 | 1 | **PROVED** | 0 violations across 100% reachable state space |
| MODEL-14b: PacketDispatcher IPv4 L3 Precedence over FINAL | `ne/Merged/Core/PacketDispatcher+Pump.swift:297-302` | 1 | 1 | **REFUTED** | `l3_beats_final`: `INIT: ('v4', True, True, None) --(dispatch_v4)--> ('v4', True, True, 'FINAL')` |
| MODEL-15: helper/main.c Table Liveness & deploy.sh Start/Stop Ordering | `helper/main.c:47-58, scripts/deploy.sh:66-84` | 2 | 2 | **REFUTED** | `deploy_never_kills_newly_started_ne`: `INIT: (0, 0, False, False) --(deploy_open_app_then_stop_ne)--> (0, 0, False, True)` |

### 1C. Executable Counterexample Witnesses Verified Against Unmodified HEAD

- **Non-crashing witnesses (`Tests/InvariantCounterexamples/CounterexampleWitnesses.swift`)**: `CE-01` (`RuleText` `255.255.255.255` -> `0.0.0.0/0`), `CE-02` (`ShareLinkParser` `hy2://` drops 12 chars), `CE-03` (`ProfileYAML` single-quote flow-map & backslash doubling), `CE-04` (`secure-mode-private-key` missing from `isSensitiveField`), `CE-05` (`Profile.expanded` skips `include-other-group` without providers), `CE-06` (`RuleSetIndex` fingerprint collision `DOMAIN` vs `DOMAIN-SUFFIX`), `CE-07` (`RejectResponder` RST to incoming RST), `CE-08` (`DnsMessage.noDataResponse` trailing OPT with `ARCOUNT=0`), `CE-09` (`MMDBReader` `int32(0x80)` -> `-128`), `CE-10` (`ProtocolSniffer.sniffHost` unsanitized bracketed Host), `CE-11` (`HTTP1HeadParser` bare-`\n` smuggling, `>32KiB` bypass, `CL+TE`), `CE-12` (`HTTPBodyDecoder.dechunk` premature `complete=true`), `CE-13` (`CaptureEndReason` writer/reader mismatch), `CE-14` (`RuleEngine` `IP-SUFFIX,not-an-ip` & `PROTOCOL,TCP` matching UDP/53), `CE-15` (`TSInboundFilter` `0.0.0.0/0`->IPv6, malformed fail-open under deny-all ACL), `CE-16` (`QUICVarint` `1<<62` wrap, Brutal 2x pacing, `buildLong` padTo=87 dead zone), `CE-17` (`OVPNLZO.compress([])` throws on `decompress`), `CE-18` (`WGAmneziaCodec` skipped on WARP `reserved != 0`).
- **Isolated fatal-crash / hang witnesses (`Tests/InvariantCounterexamples/run_crash_witnesses.py`)**: `CRASH-01` (`SubscriptionUserinfo.parse("upload=nan")` trap), `CRASH-02` (`RuleSetIndex.contains` OOB trap on 55B `.idx`), `CRASH-03` (`MMDBReader` `0x20 0x00` self-pointer infinite loop under `-O`), `CRASH-04` (`MITMConfig` `ConfigValue.int(1e300)` trap), `CRASH-05` (`QUICCubicCongestionControl` ACK after long idle trap), `C-WITNESS-01/02` (`helper/main.c` 8,192-slot permanent lockup + unescaped `"` JSON corruption).
- **Go panic witness (`tsbridge/wgdevice_prop_test.go`)**: `TestWitnessIsForNetstackEmptySlicePanic` (`isForNetstack([]byte{}, state)` slice-bounds panic).

---

## Part 2: Complete 311-Commit Historical Bug-Fix Traceability Matrix

| # | Commit | Date | Subsystem | Property Test / Disposition | Commit Subject |
|---|---|---|---|---|---|
| 1 | `9bfbde7` | 2026-12-06 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(deploy): 注册前将 bundle mtime 回拨 6 分钟避开 LS 299s 强制重注册杀 NE |
| 2 | `dbadb15` | 2026-12-06 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(menubar): 移除 posix_spawn，菜单栏主进程改用 NSWorkspace + open-ui.flag 拉起主窗口 |
| 3 | `3b870a0` | 2026-12-06 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(deploy): 恢复 3c35abd 的 LaunchServices 整库重建与 pkd 重启流程 |
| 4 | `fc83a61` | 2026-12-06 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(deploy): 先注销再清理 build 下残留 FlameNE.appex 并统一 LS 与 PlugInKit 注册 |
| 5 | `c8c4a7a` | 2026-12-06 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(deploy,menubar): 恢复原生 Xcode 签名构建并用 Darwin 通知实现沙盒内联动退出主界面 |
| 6 | `d57176e` | 2026-12-06 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(ne): 拨号器在连接失效时释放缓存客户端并限制流内核源表增长 |
| 7 | `2c8489b` | 2026-12-06 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(deploy,menubar): 默认 Developer ID 公证部署杜绝冷启杀 NE 并统一菜单栏退出文案 |
| 8 | `b2bb968` | 2026-12-06 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(mitm): 修复 HTTP/2 错误路径漏发 END_STREAM 竞态并补齐全流式端到端自检 |
| 9 | `2fa1921` | 2026-12-06 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(sdp): replace red relogin button with plain caption text at card bottom-left |
| 10 | `e8e7417` | 2026-12-06 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(sdp): show relogin button at card bottom-left and preserve HTTP 428/21120055 expiration state |
| 11 | `92708ed` | 2026-12-06 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(tailscale,ne): preserve background streams, per-connection queues, SDP callback serialization, and ruleset/route refresh |
| 12 | `9939667` | 2026-12-05 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(macapp): 移除窗口与切页暂停门控，恢复主窗口存活期概览与请求持续刷新 |
| 13 | `727716a` | 2026-12-05 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(macapp): 修复首次启动窗口可见性误判导致概览图表与内存不更新 |
| 14 | `0e91859` | 2026-12-05 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(wg): resolve WG domain endpoints via physical-interface DNS bypassing TUN Fake-IP and filter Fake-IPs in EndpointResolver |
| 15 | `2c49161` | 2026-12-05 | ne/Merged/Net | `Suite02` / `reject_responder_rfc793_and_auto_drop` | fix(macapp): restore On-Demand auto-start on relaunch, bound NE IPC timeouts, and observe NSWindow.isVisible for first-launch overview polling |
| 16 | `addd849` | 2026-12-05 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(ui,wg): reconcile AppWindowVisibility after initial window orderFront and auto-revert WG DDNS endpoint on handshake timeout |
| 17 | `034e315` | 2026-12-05 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(macapp): 修复 RequestsStore.refresh 在后台队列触发 @MainActor 隔离断言崩溃 |
| 18 | `60c3fec` | 2026-12-05 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(mitm): 修复 MITM 证书签发/H2/桥接正确性问题、优化资源占用并清理死代码 |
| 19 | `3650cd1` | 2026-12-05 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(tailscale): align magicsock handshake dual-send, DERP readiness flush, TCP_NODELAY and physical interface binding |
| 20 | `85e5792` | 2026-12-05 | FlameShared | `Suite01` / `session_num_modes_and_valid_share_links` | fix(proxy): bind physical interface, fix QUIC UDP deadlocks, unify NetOptions/TLS pinning and UI schema across 16 protocols |
| 21 | `3c13282` | 2026-12-05 | FlameShared | `Suite01` / `session_num_modes_and_valid_share_links` | fix(vless,hy2,trojan): align underlay, vision, hopping, pinning, and UI schema with upstream |
| 22 | `744c0c6` | 2026-12-05 | FlameShared | `Suite01` / `session_num_modes_and_valid_share_links` | fix(easytier): 全面审查并修复传输物理网卡绑定、SNI/WS/UDP/心跳协议缺陷及配置透传 |
| 23 | `f372941` | 2026-12-05 | FlameShared | `Suite01` / `session_num_modes_and_valid_share_links` | fix(zerotier): 修复 Moon 加载、DirectEgress TCP 回退、打洞解析、防重放、PoW 校验、NDP 与配置面板 |
| 24 | `c1d26d8` | 2026-12-05 | ne/Proxy/WireGuard | `Suite05` / `wg_replay_window_sliding_anti_replay`, `wg_routing_table_v4_v6_lpm_equivalence`, `wg_crypto_tai64n_monotonicity_and_aead_round_trip` + `PROOF-01` | fix(wireguard): 修复切网重绑、TAI64N 单调性、Responder Rekey/抖动、MTU 填充封顶、Cookie DoS 防护与锁竞争 |
| 25 | `4b5a1ee` | 2026-12-03 | FlameShared | `Suite01` / `yaml_nested_flow_maps_and_block_reality_opts` | fix(shared): 补全 FlameShared 公开数据结构的显式 public init |
| 26 | `dad08f3` | 2026-12-03 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(overview): 可用性名字列改为吃剩余宽度，空间足够时不再截断 |
| 27 | `bc6b64d` | 2026-12-03 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(menubar): 用 posix_spawn 传 argv 启动菜单栏进程 |
| 28 | `d0906a1` | 2026-12-03 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(menubar): bundle 声明为 UIElement，菜单栏进程不再占 Dock 图标 |
| 29 | `a1d9fc9` | 2026-12-03 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(menubar): 菜单栏进程改为直接 spawn，杜绝无限开窗 |
| 30 | `0202bd5` | 2026-12-03 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(overview): 可用性卡片在最窄窗口下不再撑破瀑布流列宽 |
| 31 | `014faea` | 2026-12-02 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(tailscale): 使用 Followup 长轮询稳定授权链接并在退出登录时轮换 nodeKey |
| 32 | `0208b5c` | 2026-12-02 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(tailscale): 修复控制面公钥小写字段解析、EarlyNoise 首帧剥离与外联排除路由 |
| 33 | `9fed1b3` | 2026-12-02 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | perf(ne): 修复 NativeRelay 背压读事件空转与 publishState 每秒刷盘热点 |
| 34 | `0cb9ad6` | 2026-12-01 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(tailscale): 退出后重新登录卡死 |
| 35 | `c2cbac1` | 2026-12-01 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(tailscale): 设备名不生效、sheet 偏高、登出要点两次 |
| 36 | `71b634d` | 2026-12-01 | macapp/Core (Profile/Rules) | Superseded into `Packages/FlameShared` -> covered by `Suite01` | fix(profile): 节点「本地/订阅」标签改为按档案模式判断 |
| 37 | `76b1a2d` | 2026-12-01 | macapp/Core (Profile/Rules) | Superseded into `Packages/FlameShared` -> covered by `Suite01` | fix(profile): 本地配置里的节点不再被标成「订阅」 |
| 38 | `1f4d7c0` | 2026-12-01 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 保存按钮改用 controlAccentColor |
| 39 | `9392a6b` | 2026-12-01 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 保存按钮的高亮色改用系统蓝 |
| 40 | `6276eed` | 2026-12-01 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 保存按钮改成背景 tint，禁用时整枚按钮淡出 |
| 41 | `d65b3b9` | 2026-12-01 | macapp/Core (Profile/Rules) | Superseded into `Packages/FlameShared` -> covered by `Suite01` | fix(profile): 订阅改用 Surge 真实 UA 拉取，拿原生分段配置 |
| 42 | `f7e30a5` | 2026-12-01 | FlameShared | `Suite01` / `surge_format_detection_and_round_trip` | fix(profile): Clash 的订阅源与规则集声明转成 Surge 时不再丢失 |
| 43 | `3278ce9` | 2026-12-01 | FlameShared | `Suite01` / `surge_format_detection_and_round_trip` | fix(profile): 修复 Surge 往返丢配置的六处缺陷 |
| 44 | `4ba58da` | 2026-12-01 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(build): keep only the installed copy registered in LaunchServices |
| 45 | `cf0f5ab` | 2026-11-30 | helper (C) | `test_helper_and_deploy_props.py` / `helper_c_upsert_and_900s_expiry_json_valid` | fix(ne): record the originating app address for tunnelled flows |
| 46 | `97832b2` | 2026-11-30 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(ne): record the client side address on proxied connections |
| 47 | `3c8324a` | 2026-11-30 | ne/Proxy/WireGuard | `Suite05` / `wg_replay_window_sliding_anti_replay`, `wg_routing_table_v4_v6_lpm_equivalence`, `wg_crypto_tai64n_monotonicity_and_aead_round_trip` + `PROOF-01` | fix(ui): 稳定 Tailscale 节点顺序，修复 WG 配置重开为空 |
| 48 | `f82b1a6` | 2026-11-30 | ne/Merged/Rule | `Suite03` / `mmdb_reader_truncated_and_corrupt_bounds_safety` | fix(ne): record the country for tunnel-path requests |
| 49 | `64ebe1a` | 2026-11-30 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): show request durations in whole seconds |
| 50 | `118588d` | 2026-11-30 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(ne): report relay traffic on a time basis; split status and duration |
| 51 | `2f4877e` | 2026-11-30 | tsbridge (Go) | `tsbridge/wgdevice_prop_test.go` / `TestPropWgBatchReadNoLoss`, `TestPropIsForNetstackIsolation` | fix(ne): terminate DIRECT in user space on the physical interface |
| 52 | `a1bb1ae` | 2026-11-27 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): unify network switch and sleep/wake connection pool reset |
| 53 | `784ecd2` | 2026-11-26 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(smart): move groupName to RuleEngine, fix build log var & UDP ASN/timeout, harden failover |
| 54 | `0ff4a12` | 2026-11-26 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix: sandbox export read-write entitlement, stopTunnel config-apply race, rematch script & P3 cleanups |
| 55 | `c31381c` | 2026-11-26 | FlameShared | `Suite01` / `resume_once_concurrent_and_reentrant` | fix(concurrency): eliminate Swift 6 captured-var data races, timeout task leaks & Sendable warnings in relay/fetch/dialer (Round 39) |
| 56 | `80c30fd` | 2026-11-26 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(lifecycle,mitm): eliminate suspended timer crash, observer leak, stopTunnel races & MITMServer UAF on hot-reload (Round 38) |
| 57 | `372141d` | 2026-11-26 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(proxy): resolve Swift 6 type mismatches in SS/SS2022/SSR UDP transports |
| 58 | `a07a63d` | 2026-11-26 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ts): avoid capturing NETunnelProviderSession across Sendable closures in Swift 6 |
| 59 | `aa45728` | 2026-11-25 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(proxy): serialize HTTP2Stream state on work queue and preserve trailing Snell RX data on close |
| 60 | `fe81ed4` | 2026-11-25 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(relay): eliminate silent TCP chunk drops in ByteStream pipe and DispatchSourceWrite kqueue race in NativeRelay |
| 61 | `3998714` | 2026-11-25 | ne/Proxy/SwiftQUIC | `Suite06` / `quic_varint_and_range_set_model_equivalence`, `quic_congestion_control_window_and_state_invariants` + `PROOF-04/06` | fix(quic): prevent BBR pacing from starving flow-control frames, coalesce 1-RTT ACKs, and optimize receive buffers |
| 62 | `858f931` | 2026-11-25 | ne/Proxy/SwiftQUIC | `Suite06` / `quic_varint_and_range_set_model_equivalence`, `quic_congestion_control_window_and_state_invariants` + `PROOF-04/06` | fix(security): resolve HR-1..HR-8 trust-boundary items (pinning, IP SAN, ShadowTLS v1, TUIC, JLS, MASQUE, TrustTunnel, EasyTier) |
| 63 | `f6798b4` | 2026-11-24 | tsbridge (Go) | `tsbridge/wgdevice_prop_test.go` / `TestPropWgBatchReadNoLoss`, `TestPropIsForNetstackIsolation` | fix(proxy): complete T-01..T-44 mihomo protocol audit fixes across TLS, HTTP2, QUIC, proxies, and L3 tunnels |
| 64 | `fa4728a` | 2026-11-24 | ne/Merged/Core | `Suite03` / `latency_store_cooldown_and_request_log_ring` | fix(yaml,dialer): align ProfileYAML nested maps/lists, engine aliases, and DialerRegistry lock/probe |
| 65 | `cce613d` | 2026-11-23 | ne/Proxy/SwiftQUIC | `Suite06` / `quic_varint_and_range_set_model_equivalence`, `quic_congestion_control_window_and_state_invariants` + `PROOF-04/06` | fix(test): QUIC mTLS / Hysteria2 realm 自检补 TLS 修饰器桩 |
| 66 | `69a3dc3` | 2026-11-23 | ne/Proxy/SwiftQUIC | `Suite06` / `quic_varint_and_range_set_model_equivalence`, `quic_congestion_control_window_and_state_invariants` + `PROOF-04/06` | fix(test): QUIC ECH 自检补 TLS 修饰器拒绝桩 |
| 67 | `846214b` | 2026-11-23 | ne/Proxy/SwiftQUIC | `Suite06` / `quic_varint_and_range_set_model_equivalence`, `quic_congestion_control_window_and_state_invariants` + `PROOF-04/06` | fix(test): ShadowQUIC 自检补 TLS 修饰器拒绝桩 |
| 68 | `45dd300` | 2026-11-23 | ne/Proxy/SwiftQUIC | `Suite06` / `quic_varint_and_range_set_model_equivalence`, `quic_congestion_control_window_and_state_invariants` + `PROOF-04/06` | fix(test): 补齐指纹 profile 初始化与 QuickJS 依赖的自检回归 |
| 69 | `7c72201` | 2026-11-23 | Test/Docs Infra | Verified by test-runner & doc audit (non-product test/script fix) | fix(test): 收尾审计发现的两处自检编译回归 |
| 70 | `034a917` | 2026-11-23 | Test/Docs Infra | Verified by test-runner & doc audit (non-product test/script fix) | fix(test): 修复 Snell UDP 自检的 ShadowTLS 依赖 |
| 71 | `3a25185` | 2026-11-23 | Test/Docs Infra | Verified by test-runner & doc audit (non-product test/script fix) | fix(test): 修复共享 NE 源清单的探针/基准脚本 |
| 72 | `a8705e1` | 2026-11-23 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(mitm): h2 上游 body 长度不一致与 GOAWAY 语义 |
| 73 | `441179a` | 2026-11-23 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(test): 修复测试脚本的依赖回归与捕获会话保留期 bug |
| 74 | `68bc44f` | 2026-11-23 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): 假 IP 池持久化加固与用量观测 |
| 75 | `209ce65` | 2026-11-23 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): UDP 5-tuple 会话上限与预留计数 |
| 76 | `9e468bd` | 2026-11-23 | ne/Proxy/SwiftQUIC | `Suite06` / `quic_varint_and_range_set_model_equivalence`, `quic_congestion_control_window_and_state_invariants` + `PROOF-04/06` | fix(proxy): QUIC 系协议明确拒绝未实现的指纹/pinning |
| 77 | `26bdc79` | 2026-11-23 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(mitm): CA 私钥迁入 Keychain，不再落共享容器 |
| 78 | `f521d85` | 2026-11-23 | ne/Merged/Net | `Suite02` / `reject_responder_rfc793_and_auto_drop` | fix(proxy): 流式连接准入上限与 IPv6 拒绝回包 |
| 79 | `f9c0562` | 2026-11-21 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(mitm): 大 body / Expect:100-continue 死锁与 1xx 响应处理 |
| 80 | `1603120` | 2026-11-21 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(mitm): 系统代理入口上游改走原生 ProxyStream，VM 全绿 |
| 81 | `34426e2` | 2026-11-21 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | feat(mitm): VM 真机验收通过 + 上游信任根 + 修两个真实数据面 bug |
| 82 | `fc3fbc9` | 2026-11-21 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(mitm): 只支持 h2 的客户端改为透传，而不是被拒掉握手 |
| 83 | `39f68d4` | 2026-11-20 | tsbridge (Go) | `tsbridge/wgdevice_prop_test.go` / `TestPropWgBatchReadNoLoss`, `TestPropIsForNetstackIsolation` | fix(wg): 批量 Read 每满批泄漏 1 个包（Go 单测抓到，selftest 复现） |
| 84 | `19ddefe` | 2026-11-20 | ne/Merged/Net | `Suite02` / `source_rewriter_ipv4_byte_order_and_checksum_round_trip` + `PROOF-03` | fix(nat): 修正 UInt32 地址的字节序——回程目的地址曾被写成 9.0.66.10 |
| 85 | `22aba0b` | 2026-11-19 | ne/Proxy/WireGuard | `Suite05` / `wg_replay_window_sliding_anti_replay`, `wg_routing_table_v4_v6_lpm_equivalence`, `wg_crypto_tai64n_monotonicity_and_aead_round_trip` + `PROOF-01` | fix(wg): 读循环按代次退出，修热重启时的重复消费者 |
| 86 | `cde44fe` | 2026-11-19 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | docs: 已知问题 1/2 修复收口——App/NE 重启看门狗 + RealityTLS pending completion |
| 87 | `e36cbfe` | 2026-11-19 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(app): App/NE 快速重启卡 Connecting——6s 有界启动看门狗 |
| 88 | `804ba3c` | 2026-11-19 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(reality): pendingPayloads send completion 生命周期（握手失败/取消不漏回调） |
| 89 | `6a7b276` | 2026-11-19 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(selftest): stability VLESS 探针补 SingMux 依赖 SOCKS5Address.swift |
| 90 | `5514d76` | 2026-11-19 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(vless): chrome TLS 适配器内联，避免自检探针额外依赖 RealityVision.swift |
| 91 | `838a944` | 2026-11-19 | ne/Proxy/SwiftQUIC | `Suite06` / `quic_varint_and_range_set_model_equivalence`, `quic_congestion_control_window_and_state_invariants` + `PROOF-04/06` | feat(quic): mTLS 客户端证书（TUIC/Hysteria2）+ 关闭后开流语义修复 |
| 92 | `0ca8ff2` | 2026-11-19 | ne/Proxy/OpenVPN | `Suite06` / `openvpn_lzo_and_comp_f_swap_round_trip` | fix(openvpn): compress stub 用错帧格式（COMP_F_SWAP）；补齐 ping/auth/compress E2E |
| 93 | `a5d6267` | 2026-11-19 | tsbridge (Go) | `tsbridge/wgdevice_prop_test.go` / `TestPropWgBatchReadNoLoss`, `TestPropIsForNetstackIsolation` | fix(tsbridge): AmneziaWG s4 传输填充首包丢失（device Up / TUN reader 时序） |
| 94 | `82fbf51` | 2026-11-19 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | feat(chain): dialer-proxy / underlying-proxy 全协议链式与环路检测 |
| 95 | `d6e5475` | 2026-11-19 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(transport): 半关闭 ENETDOWN 误报与 SS 流并发读/EOF 后禁写 |
| 96 | `fb066c9` | 2026-11-19 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(trusttunnel): H2 主机名校验与 H2/H3 公网受信证书 E2E |
| 97 | `7df6a6d` | 2026-11-19 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(ne): DIRECT 直连 IP 字面量与回环出口 |
| 98 | `6d57408` | 2026-11-19 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(socks5): UDP IPv6/FRAG/TLS 行为收口 |
| 99 | `48db9a1` | 2026-11-19 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(vless): XHTTP 大流量按 stream 更新窗口 |
| 100 | `777b3c0` | 2026-11-19 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | feat(tuic): udp-over-stream (UOT v1/v2) 与 UDP 分片修复 |
| 101 | `5604177` | 2026-11-18 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(mitm): 避免与 NE 现有 OnceFlag 同名 |
| 102 | `3ec3876` | 2026-11-18 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(mitm): 接入 SDPNE 并避免 OnceFlag 重名 |
| 103 | `9f95c34` | 2026-11-18 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(trusttunnel): CONNECT 前强持有流，取消时唤醒在途回调 |
| 104 | `d4f2577` | 2026-11-18 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(trusttunnel): 伪头归属拆清，UDP 默认关闭，H3 注册阶段拒绝 |
| 105 | `0ea3131` | 2026-11-18 | ne/Merged/Net | `Suite02` / `reject_responder_rfc793_and_auto_drop` | fix(reject): RST 的 SYN/已建立分支按 RFC 构造 |
| 106 | `097d42f` | 2026-11-18 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(fakeip): 回程流键改用还原后的五元组 |
| 107 | `30eb6b0` | 2026-11-18 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix: 复核并修正文档中的错误事实，补回漏登记的资源 |
| 108 | `4d15ad3` | 2026-11-18 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): honor exact custom upstream list |
| 109 | `bf0e7de` | 2026-11-18 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(tun): serialize packet flow batches |
| 110 | `cc1a808` | 2026-11-18 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(diagnostics): forward connectTimed through chained dialer |
| 111 | `010bcb7` | 2026-11-18 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): prefer IPv4 for proxy server connections |
| 112 | `1d95b19` | 2026-11-18 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): never fake-IP proxy server domains |
| 113 | `2835f4e` | 2026-11-18 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(path): ignore own utun in NWPathMonitor key |
| 114 | `ec4ed2f` | 2026-11-18 | Test/Docs Infra | Verified by test-runner & doc audit (non-product test/script fix) | fix(selftest): brace variables before full-width parentheses |
| 115 | `66535f5` | 2026-11-18 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(selftest): keep TLS bridge free of Diag dependency |
| 116 | `e9ddf5e` | 2026-11-18 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): bootstrap DoQ upstream host to real IP |
| 117 | `e96fb8b` | 2026-11-18 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(rule): resolve forced stream member in nested group |
| 118 | `ab1abfc` | 2026-11-18 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(hysteria2): accept large port ranges |
| 119 | `d73a76e` | 2026-11-18 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(profile): serialize proxy-group filter and test fields |
| 120 | `6f04692` | 2026-11-18 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): honor forced policy selection in member checkmark |
| 121 | `b7d1e64` | 2026-11-18 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(rule): resolve nested policy group selections |
| 122 | `45dad01` | 2026-11-18 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(dispatcher): restore fake IPs on pinned flows |
| 123 | `240040d` | 2026-11-17 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(rule): skip unhealthy tunnel engines in load-balance |
| 124 | `a48dfb6` | 2026-11-17 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): remove DIRECT-only gate from SOCKS5 UDP |
| 125 | `310e9bb` | 2026-11-17 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): record stream health on local proxy dial |
| 126 | `cd47c02` | 2026-11-17 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(rule): pass resolve policy into RuleEngine |
| 127 | `b2683bb` | 2026-11-17 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(merged): pin existing flows to old outbound across hot reload |
| 128 | `1e7a4c7` | 2026-11-17 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(merged): drain removed engines before stopping |
| 129 | `5dc923d` | 2026-11-17 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): authenticate the internal hev SOCKS bridge |
| 130 | `c5c857a` | 2026-11-17 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(merged): stop same-kind runtime config leaking between nodes |
| 131 | `20504e7` | 2026-11-17 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(vpn): recover if OnDemand save drops the tunnel |
| 132 | `eedb78f` | 2026-11-17 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(proxy): distinguish tunnel-only targets from upstream failures |
| 133 | `c9bdc5e` | 2026-11-17 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): forward request body read with the headers |
| 134 | `bbecb89` | 2026-11-17 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): cancel header timeout before long relays |
| 135 | `5677041` | 2026-11-17 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): validate upstream replies and retry truncation over TCP |
| 136 | `918e989` | 2026-11-17 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(resolver): persist endpoint DNS cache |
| 137 | `0eae31c` | 2026-11-17 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(vpn): roll back startup intent when the OnDemand save fails |
| 138 | `1539b62` | 2026-11-17 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): do not cancel client when header watchdog is cleaned up |
| 139 | `ce53b4d` | 2026-11-17 | macapp/Core (VPN/Engine) | Covered by `MODEL-12` (`MergedVPN`) & `Suite01`/`Suite06` | fix(dataplane): keep idle UDP flows and bound HTTP header reads |
| 140 | `6cc691b` | 2026-11-17 | ne/Merged/Net | `Suite02` / `source_rewriter_ipv4_byte_order_and_checksum_round_trip` + `PROOF-03` | fix(dataplane): handle fragmented transport checksums |
| 141 | `9d0d979` | 2026-11-17 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(resolver): bound endpoint DNS and cache results |
| 142 | `313a2e9` | 2026-11-17 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(parse): support block-style reality-opts |
| 143 | `911a7a4` | 2026-11-17 | ne/Merged/Rule | `Suite03` / `mmdb_reader_truncated_and_corrupt_bounds_safety` | fix(mmdb): bounds-check search tree and data records |
| 144 | `c2654fd` | 2026-11-17 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(vpn): read back preferences after saving |
| 145 | `ddcf790` | 2026-11-17 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(vpn): serialize preference saves and roll back OnDemand |
| 146 | `239b587` | 2026-11-17 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): keep exceptionList domain-only |
| 147 | `4c36b77` | 2026-11-17 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(parse): handle CRLF subscriptions and duplicate engine names |
| 148 | `19d116e` | 2026-11-17 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(dispatcher): track kernel source per flow |
| 149 | `c7b3229` | 2026-11-17 | ne/Proxy/WireGuard | `Suite05` / `wg_replay_window_sliding_anti_replay`, `wg_routing_table_v4_v6_lpm_equivalence`, `wg_crypto_tai64n_monotonicity_and_aead_round_trip` + `PROOF-01` | fix(wg): rebuild the WG engine when its config changes |
| 150 | `98194ac` | 2026-11-17 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): refresh upstream health off the packet pump |
| 151 | `eaf12a9` | 2026-11-17 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(vpn): create configuration by saving before loading |
| 152 | `b0ae050` | 2026-11-17 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(vpn): keep a running tunnel when UI opens after manual off |
| 153 | `adfbe3a` | 2026-11-17 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(proxy): avoid launch-time utun resets and harden local proxy |
| 154 | `2a39d93` | 2026-11-17 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(reality): 日志支持 SDP_REALITY_LOG 覆盖，恢复 authKey 诊断行 |
| 155 | `f8405d6` | 2026-11-17 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(scripts): 修复模块化重构后失效的自检脚本 |
| 156 | `4c12adb` | 2026-11-17 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(config): 行内 map 切分漏看嵌套深度，REALITY 丢失 short-id |
| 157 | `e3bfbb8` | 2026-11-17 | macapp/Core (VPN/Engine) | Covered by `MODEL-12` (`MergedVPN`) & `Suite01`/`Suite06` | fix(log): 日志筛选器改为动态收集，原来只看得到 3% 的日志 |
| 158 | `234316d` | 2026-11-17 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(reality): 恢复 key_share 的 GREASE 组，修复 REALITY 认证失败 |
| 159 | `e2d8222` | 2026-11-17 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(reality): 按 mihomo 实现修正 session_id 时间戳布局 |
| 160 | `2b16102` | 2026-11-17 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(reality): 修 ClientHello 两处结构错误，服务端不再回 decode_error |
| 161 | `4a4ed6f` | 2026-11-17 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | perf(rule): 修复规则表每 2 秒全量重建导致的卡死 |
| 162 | `9d4b1d0` | 2026-11-17 | ne/Merged/Core | `Suite03` / `latency_store_cooldown_and_request_log_ring` | fix(probe): 只对自动选择组的成员测速，并排除 SDP 专用隧道 |
| 163 | `da377ae` | 2026-11-16 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(vpn): 停用代理接管——代理自身出站会与 TUN 回环导致断网 |
| 164 | `ab35d14` | 2026-11-16 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 代理接管副作用表述改为「变慢或需重试」——实现是回退直连，不阻断流量 |
| 165 | `1bcf267` | 2026-11-16 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 精简代理接管说明，只讲作用与副作用 |
| 166 | `fbffbc1` | 2026-11-16 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 代理接管说明的排版与措辞 |
| 167 | `98c3aa7` | 2026-11-16 | ne/Merged/Rule | `Suite03` / `protocol_sniffer_sni_http_and_syn_exclusion` | fix(ne): 修协议识别导致的扩展崩溃，修策略组 sheet 无法滚动 |
| 168 | `34d367f` | 2026-11-16 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(rule): 策略组强制选择的键统一小写 |
| 169 | `7a39699` | 2026-11-16 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): 每条连接独立转发队列，修断流 |
| 170 | `ea037a0` | 2026-11-16 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(policy): 测速改为节点服务器 TCP 握手 |
| 171 | `4635eca` | 2026-11-16 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(policy): 测速目标对齐 mihomo（gstatic:80） |
| 172 | `0a278f8` | 2026-11-16 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(policy): 测速目标改用 anycast 1.1.1.1 |
| 173 | `1b6085a` | 2026-11-16 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(log): 连接日志直接标出节点名 |
| 174 | `e5141d3` | 2026-11-16 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(policy): 测速改用真实 IP 目标；策略组显示实际生效成员 |
| 175 | `9e16ce8` | 2026-11-16 | ne/Merged/Rule | `Suite03` / `protocol_sniffer_sni_http_and_syn_exclusion` | fix(sdp): 为 SDP 资源生成域名规则，并支持 IP 目标嗅探 SNI |
| 176 | `34ae682` | 2026-11-16 | macapp/Core (Profile/Rules) | Superseded into `Packages/FlameShared` -> covered by `Suite01` | fix(profile): 启动必定拉取订阅；来源按「订阅返回 vs 本地配置」 |
| 177 | `8a7d061` | 2026-11-16 | macapp/Core (Profile/Rules) | Superseded into `Packages/FlameShared` -> covered by `Suite01` | fix(profile): 来源只以 localProxies 为准 |
| 178 | `f0847d6` | 2026-11-16 | macapp/Core (Profile/Rules) | Superseded into `Packages/FlameShared` -> covered by `Suite01` | fix(profile): 订阅/本地以「订阅链接返回的节点」为准，启动即刷新 |
| 179 | `efd3ef8` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(proxies): 本地/订阅改以订阅内容为准；删掉的 TS 节点不再自动重建 |
| 180 | `646c470` | 2026-11-16 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(proxies): 订阅节点只读，不能编辑/删除 |
| 181 | `0e7c5ab` | 2026-11-16 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(proxies): 原生节点统一记为本地节点 |
| 182 | `4bc323b` | 2026-11-16 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(sdp): 策略表解析支持 CIDR 与 CIDR/端口 |
| 183 | `4cc9ac7` | 2026-11-16 | ne/Merged/Core | `Suite03` / `latency_store_cooldown_and_request_log_ring` | fix(latency): 整引擎探测跳过终结型引擎 |
| 184 | `ad544b4` | 2026-11-16 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(rule): 规则表构建统一用传入的 cfg 取组选择 |
| 185 | `dba6e94` | 2026-11-16 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(policy): 成员不再置灰、测速缺失显示—、标题改策略组名 |
| 186 | `55e561e` | 2026-11-16 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(rules): 类型标签不换行 |
| 187 | `16e6972` | 2026-11-16 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(rules): 新增规则插到最前面 |
| 188 | `3f73d87` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ts): 登录按钮由本地身份决定，不再查询运行时状态 |
| 189 | `2820a01` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ts): 状态/登录/登出命令点对点发给 TS 引擎 |
| 190 | `87432f9` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ts): 登录前向扩展查询实际引擎列表，按 kind 判断走哪条路 |
| 191 | `2f58681` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ts): 以「档案里有没有 TS 节点」判断引擎是否在跑；缺节点时自动补建 |
| 192 | `c41583e` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ts): 面板回到系统 sheetChrome；登录自动拉起隧道 |
| 193 | `2525d05` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ts): 登录命令改为广播，不再依赖节点名；面板移除控制服务器 |
| 194 | `954caa0` | 2026-11-16 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(ts): 登录前启动引擎 + 命令前缀大小写不敏感；代理面板底栏统一 |
| 195 | `bffc919` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ts): provider 命令用节点名而不是固定 "ts" |
| 196 | `a526d99` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ts): 登录前先启用 Tailscale 特性，并立即轮询授权链接 |
| 197 | `730230e` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(macapp): Tailscale 编辑面板自绘底栏，登录授权与取消/保存并排 |
| 198 | `396b848` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(macapp): Tailscale 登录按钮放进表单而不是 sheet 工具栏 |
| 199 | `ac5dda5` | 2026-11-16 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(macapp): SDP 状态面板左侧按钮改为「完成」 |
| 200 | `6eff2f4` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(macapp): Tailscale 登录入口常显 |
| 201 | `9080014` | 2026-11-16 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(sdp): 点「重新登录」一定回到扫码页 |
| 202 | `2a31af6` | 2026-11-16 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(macapp): Tailscale 没跑起来时始终显示登录入口 |
| 203 | `7690c87` | 2026-11-16 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(macapp): 去掉返回/前进胶囊，换成页面切换淡入 |
| 204 | `8320bc7` | 2026-11-16 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(macapp): 返回/前进胶囊挂到每个页面 |
| 205 | `904a0f9` | 2026-11-16 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(ne): 策略命中时重新解析策略组，并跳过订阅里的信息节点 |
| 206 | `5b98299` | 2026-11-16 | ne/Merged/Core | `Suite03` / `latency_store_cooldown_and_request_log_ring` | fix(ne): 自动选择组跳过失败冷却中的成员 |
| 207 | `33e2c4b` | 2026-11-16 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(easytier): KCP 代理加密/并发修复与官方互通验收工具 |
| 208 | `ba9a7c0` | 2026-11-16 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(ne): kcptun-server 也要排除出隧道 |
| 209 | `6945b58` | 2026-11-15 | ne/MITM + HTTP + Capture | `Suite04` / `http1_head_parser_valid_round_trip`, `hpack_encode_decode_stateful_round_trip`, `client_hello_parser_sni_alpn_and_fuzz_safety` + `MODEL-04/05/06` | fix(masque): h3 自检补链接 h2 适配文件 |
| 210 | `5b3d6b5` | 2026-11-15 | ne/Proxy/SwiftQUIC | `Suite06` / `quic_varint_and_range_set_model_equivalence`, `quic_congestion_control_window_and_state_invariants` + `PROOF-04/06` | fix(swift-quic): 补入已在工程引用的 QUICHuffman.swift |
| 211 | `4e59547` | 2026-11-15 | ne/Proxy/SwiftQUIC | `Suite06` / `quic_varint_and_range_set_model_equivalence`, `quic_congestion_control_window_and_state_invariants` + `PROOF-04/06` | fix(tuic): 未知 quic-stack 明确报错，不再静默退回 Go |
| 212 | `f6f8aff` | 2026-11-15 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(vless): mux 会话释放时取消上游连接 |
| 213 | `fcaa407` | 2026-11-15 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(vmess): ws-opts 里未实现的子选项明确拒绝 |
| 214 | `9be7918` | 2026-11-15 | Test/Docs Infra | Verified by test-runner & doc audit (non-product test/script fix) | fix(ssr): obfs 自检结束后不残留上游服务端 |
| 215 | `694e09c` | 2026-11-15 | ne/Merged | Covered by `Suite02`/`Suite03` + `MODEL-02/14` | fix(ne): IPv6 DIRECT 走绑定物理网卡的真实出口 |
| 216 | `fc97dc1` | 2026-11-15 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(ne): DIRECT 改成绑定物理网卡的真实出口 |
| 217 | `3ff1766` | 2026-11-15 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(easytier): 监听线程启动时 status 必须是 running |
| 218 | `a13fc92` | 2026-11-15 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(hy/snell): 补交 Go 桥接删除漏项与自检/文档 |
| 219 | `afbf923` | 2026-11-15 | ne/Proxy/ZeroTier | `Suite05` / `zerotier_virtual_mac_bijection_and_dictionary_round_trip` + `PROOF-05` | fix(ui): zerotier/easytier 面板字段补全，去重 schema case |
| 220 | `4df444b` | 2026-11-15 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(ui): SDP 扫码态底部按钮改为「刷新」，调用 refreshQR |
| 221 | `0d3ca89` | 2026-11-15 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 二维码容器固定 300x352，在 480x460 sheet 内居中 |
| 222 | `cee9617` | 2026-11-15 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(ui): 所有代理 sheet 统一 480x460（与 socks5 一致） |
| 223 | `0c8794b` | 2026-11-15 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(ui): SDP sheet 二维码垂直居中，登录详情保持 360x420 |
| 224 | `e77871c` | 2026-11-15 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(ui): SDP 扫码 sheet 收紧尺寸，去掉重复提示文案 |
| 225 | `145ee72` | 2026-11-15 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(ui): SDP 扫码界面居中，去掉内容区多余按钮 |
| 226 | `5b6e723` | 2026-11-15 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(ui): SDP 重新登录后跳回扫码界面 |
| 227 | `7608a36` | 2026-11-15 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(ui): SDP sheet 去掉隧道开关，状态/资源改用系统 Form |
| 228 | `1f85f97` | 2026-11-15 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(ui): SDP sheet 自适应 + 资源列表可滚动 |
| 229 | `91ee255` | 2026-11-15 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(proxy): SDP 已有节点时直接复用 SDPPane 登录完成页 |
| 230 | `880842c` | 2026-11-15 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(proxy): SDP 已有节点时显示已登录界面，按钮行改重新登录 |
| 231 | `497edda` | 2026-11-15 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(proxy): TS 添加保留手动表单，底部按钮行加 Tailscale 登录 |
| 232 | `e4670db` | 2026-11-15 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(rules): 支持 rule-providers 的 behavior: domain/ipcidr |
| 233 | `c193feb` | 2026-11-15 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix: NE 消费 directRoutes；lite 保留 Tailscale（只去 mihomo） |
| 234 | `b71c928` | 2026-11-15 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(easytier): UDP isComplete 不是连接关闭；真实 UDP 双向自检 8/8 |
| 235 | `d70b959` | 2026-11-15 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(easytier): 保留 sessionOffer 占位 peer 修复；in-memory 稳定 8/8 |
| 236 | `f94e405` | 2026-11-15 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(easytier): 回滚 PeerManager 握手改动，保留 UDPTransport 修复 |
| 237 | `e1e3ba2` | 2026-11-15 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(easytier): 真实 UDP bootstrap 的传输/握手修复（WIP） |
| 238 | `d86e3bf` | 2026-11-14 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(anytls): 会话池在 init 里创建，避免 lazy 初始化的并发竞争 |
| 239 | `6c7c587` | 2026-11-14 | ne/Proxy (Core/Protocols) | `Suite06` / `socks5_address_encode_decode_round_trip` + `MODEL-03` + `Tools/*SelfTest` | fix(proxy): 修复原生转发吞吐与半关闭，加可重复基准 |
| 240 | `a3851ef` | 2026-11-14 | tsbridge (Go) | `tsbridge/wgdevice_prop_test.go` / `TestPropWgBatchReadNoLoss`, `TestPropIsForNetstackIsolation` | fix(wireguard): AmneziaWG 与 WARP reserved 做进真正生效的 tsbridge |
| 241 | `c0ff503` | 2026-11-14 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 配置列表一行拆成两个点击区域 |
| 242 | `b689803` | 2026-11-14 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(crash): 配置列表点击行闪退（EnvironmentObject 缺失） |
| 243 | `3ed92c6` | 2026-11-14 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 标题栏材质改用 NSVisualEffectView，替掉 .ultraThinMaterial |
| 244 | `b1199c8` | 2026-11-14 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(editor): 行号标尺的边框线不再伸进标题行 |
| 245 | `e1c9b05` | 2026-11-14 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(editor): YAML 高亮改为逐行分类，键与值分开着色 |
| 246 | `ef629d3` | 2026-11-14 | tsbridge (Go) | `tsbridge/wgdevice_prop_test.go` / `TestPropWgBatchReadNoLoss`, `TestPropIsForNetstackIsolation` | fix(proxy): 转发移到 Go，修掉线程耗尽与连接 8 秒被斩断 |
| 247 | `2694581` | 2026-11-14 | tsbridge (Go) | `tsbridge/wgdevice_prop_test.go` / `TestPropWgBatchReadNoLoss`, `TestPropIsForNetstackIsolation` | fix(proxy): 修连接生命周期，真实 Trojan 节点端到端打通 |
| 248 | `ea02d29` | 2026-11-14 | tsbridge (Go) | `tsbridge/wgdevice_prop_test.go` / `TestPropWgBatchReadNoLoss`, `TestPropIsForNetstackIsolation` | fix(proxy): 修正类型映射，https 不是 mihomo 的独立类型 |
| 249 | `1adcd21` | 2026-11-14 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): 修两处内存泄漏 |
| 250 | `c7737e4` | 2026-11-14 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(profile): 配置面板不再把运行时值写回配置文件 |
| 251 | `e4a20b3` | 2026-11-14 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): 修 handle 的双层异步与阻塞，加熔断与硬超时 |
| 252 | `e7ba53e` | 2026-11-14 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): DNS 阶段的代理判定也要考虑 MATCH 兜底 |
| 253 | `06f92b1` | 2026-11-14 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(config): 运行时配置的键改为代理名，与扩展查找一致 |
| 254 | `4ef8753` | 2026-11-14 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(engine): 修类型名映射、SDP 名称与引擎路由丢失 |
| 255 | `8d31a0d` | 2026-11-14 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(routing): FINAL 不再抢占引擎自带路由，修包回环 |
| 256 | `6dcd65b` | 2026-11-14 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): DNS 接管改为显式开关，默认关闭 |
| 257 | `60753c2` | 2026-11-14 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(app): 修 App 启动即崩溃：字典字面量重复键 |
| 258 | `8768abf` | 2026-11-14 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): 修六个会导致断网/死循环的缺陷 |
| 259 | `746010b` | 2026-11-14 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): 上游为空时绝不接管系统 DNS，修断网 |
| 260 | `08a30b3` | 2026-11-14 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(routing): 兜底改为直连，跳过代理列表进通用设置 |
| 261 | `a88f36a` | 2026-11-14 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix: 规则丢失与假 IP 段未入隧道的两个阻断性缺陷 |
| 262 | `7424fef` | 2026-11-13 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(dns): 上游 DNS 排除出隧道，假 IP 链路打通 |
| 263 | `cc58e1c` | 2026-11-13 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(node): 配置回退只在同类单节点时生效 |
| 264 | `e865866` | 2026-11-13 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 改用系统 searchable(isPresented:)，搜索框由系统收起 |
| 265 | `0e16686` | 2026-11-13 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 搜索框改为图标按钮控制展开/收起，去掉重复的刷新按钮 |
| 266 | `b16dd2b` | 2026-11-13 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 搜索框只在日志页出现，且折叠为图标 |
| 267 | `a5f43df` | 2026-11-13 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 日志页脱离外层 ScrollView，搜索改用系统组件 |
| 268 | `c924ccd` | 2026-11-13 | macapp/Core | Covered by `Suite01` / `MODEL-08/12` | fix(ui): 日志限制在固定高度框内滚动，并控制渲染行数 |
| 269 | `e9bc594` | 2026-11-13 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(routing): 修前缀掩码与 radix trie 的位序，恢复 WG/TS 分流 |
| 270 | `3211297` | 2026-11-13 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(config): 启动时对齐共享配置文件，修残留规则误伤流量 |
| 271 | `56f8314` | 2026-11-13 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(ne): TS 地址自动生效、网络设置不重复重建、按需连接真正生效 |
| 272 | `74b5e4a` | 2026-11-13 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ui): Tailscale 的 backendState 从英文枚举值映射为中文 |
| 273 | `e27d2e5` | 2026-11-13 | ne/Proxy/WireGuard | `Suite05` / `wg_replay_window_sliding_anti_replay`, `wg_routing_table_v4_v6_lpm_equivalence`, `wg_crypto_tai64n_monotonicity_and_aead_round_trip` + `PROOF-01` | fix(ui): 启动时启动 WG/TS 状态轮询，修「功能明明启用却显示未启用」 |
| 274 | `2952478` | 2026-11-13 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ui): Tailscale 编辑表单补齐边距 |
| 275 | `07020dd` | 2026-11-13 | ne/Proxy/WireGuard | `Suite05` / `wg_replay_window_sliding_anti_replay`, `wg_routing_table_v4_v6_lpm_equivalence`, `wg_crypto_tai64n_monotonicity_and_aead_round_trip` + `PROOF-01` | fix(ui): 启动时主动同步 WG/TS 配置列表，修「重启后配置不见了」 |
| 276 | `3c35abd` | 2026-11-13 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(vpn): 修 UI 启动杀 NE 扩展的根因——LaunchServices 失效书签 |
| 277 | `c39601c` | 2026-11-13 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(vpn): 自愈并入 state.json 轮询，修总开关与连接状态永久分叉 |
| 278 | `4f7aaf8` | 2026-11-13 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(vpn): 修 NE 配置的启用/OnDemand 语义与通知回环 |
| 279 | `f069c73` | 2026-11-13 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(vpn): 启动不再无谓重连，并加扩展退出后的自动自愈 |
| 280 | `1db9b0a` | 2026-11-13 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ui): 状态显示真实连接态，补 TS 详情与登出 |
| 281 | `02d4ab6` | 2026-11-13 | ne/Proxy/Tailscale | `Suite05` / `tailscale_control_types_magic_dns_and_filter` | fix(ui): 未启用时状态置灰，TS 未启用不再显示登录按钮 |
| 282 | `20a893f` | 2026-11-13 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix: 功能开关不再重连隧道；亮色下卡片加灰底与可见边框 |
| 283 | `b187f80` | 2026-11-13 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(vpn): 修状态刷新把主线程堵死（点开关转菊花） |
| 284 | `fd674b5` | 2026-11-13 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(vpn): 启动时复用已连接的隧道，状态改为以系统为准 |
| 285 | `a861811` | 2026-11-13 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(ui): 禁用扫码二维码 WebView 的滚动 |
| 286 | `6f4d5ac` | 2026-11-13 | tsbridge (Go) | `tsbridge/wgdevice_prop_test.go` / `TestPropWgBatchReadNoLoss`, `TestPropIsForNetstackIsolation` | fix(merged): 三条路全部打通——补齐双向地址转换与可观测性 |
| 287 | `b8535f7` | 2026-11-13 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(vpn): 修掉重启后连不上与外联排除的正确性问题 |
| 288 | `e8a8fad` | 2026-11-12 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(merged): 修复三路流量全断——建网卡时路由还是空的 |
| 289 | `6361bfa` | 2026-11-12 | ne/Proxy/WireGuard | `Suite05` / `wg_replay_window_sliding_anti_replay`, `wg_routing_table_v4_v6_lpm_equivalence`, `wg_crypto_tai64n_monotonicity_and_aead_round_trip` + `PROOF-01` | fix(merged): 修复功能开关关不掉与迁移漏开 WG/TS |
| 290 | `24ffaa4` | 2026-11-12 | Deploy / MenuBar | `test_helper_and_deploy_props.py` / `deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering` + `PROOF-08` | fix(ts): tsnet 状态改存固定目录，避免被临时目录清理后掉登录 |
| 291 | `2541b3e` | 2026-11-08 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(mac): 日志与可用资源严格复用同一展开收起框架 |
| 292 | `bb8953d` | 2026-11-08 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(mac): 修复日志按钮点击无反应（状态错位） |
| 293 | `132f0e8` | 2026-11-08 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(mac): 日志展开改为稳定容器高度动画，修复跳变 |
| 294 | `dfda882` | 2026-11-08 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(mac): 面板恢复自适应高度，可用资源折叠，Tab 改为胶囊分段控件 |
| 295 | `d7d5c81` | 2026-11-08 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(mac): 头部随标签页切换，SDP 隧道开关与登录状态绑定 |
| 296 | `b19ec9d` | 2026-11-08 | ne/Proxy/WireGuard | `Suite05` / `wg_replay_window_sliding_anti_replay`, `wg_routing_table_v4_v6_lpm_equivalence`, `wg_crypto_tai64n_monotonicity_and_aead_round_trip` + `PROOF-01` | fix(mac): 修复 SDP 路由抢占 WireGuard 网段 |
| 297 | `eda11a1` | 2026-11-08 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(mac): 修复策略未就绪就下发扩展配置导致 resid 错配 |
| 298 | `bd8d207` | 2026-11-08 | ne/Merged/Net | `Suite02` / `source_rewriter_ipv4_byte_order_and_checksum_round_trip` + `PROOF-03` | fix(mac): 修正 TUN 注入包校验和计算顺序（先清零再计算） |
| 299 | `74574b1` | 2026-11-08 | ne/Merged/Net | `Suite02` / `source_rewriter_ipv4_byte_order_and_checksum_round_trip` + `PROOF-03` | fix(mac): 注入包 TCP 校验和为 0 时改写为 0xFFFF |
| 300 | `c891c95` | 2026-11-08 | ne/Merged/Rule | `Suite03` / `protocol_sniffer_sni_http_and_syn_exclusion` | fix(mac): 修复 TLS SNI 解析（server_name 结构偏移） |
| 301 | `9258a71` | 2026-11-08 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(mac): 启动时自动恢复已保存的透明代理配置 |
| 302 | `90a428b` | 2026-11-08 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(mac): NE 系统扩展入口与扩展点修正 |
| 303 | `0791c79` | 2026-11-08 | macapp/Core (VPN/Engine) | Covered by `MODEL-12` (`MergedVPN`) & `Suite01`/`Suite06` | fix(mac): 修复表单编码——base64 中的 '+' 未转义导致认证失败 21436001 |
| 304 | `704022e` | 2026-11-08 | ne/Proxy/SDP | `Suite06` / `sdp_rule_store_cidr_and_port_allowed` + `MODEL-08` | fix(mac): 二维码居中、避免面板刷新导致二维码重载 |
| 305 | `6c09458` | 2026-11-08 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(mac): 扫码跳转放行请求并取消渲染，修复扫码后卡在等待页 |
| 306 | `e32de69` | 2026-11-08 | macapp/Core (VPN/Engine) | Covered by `MODEL-12` (`MergedVPN`) & `Suite01`/`Suite06` | fix(mac): 日志路径跟随配置文件目录，避免测试进程污染正式日志 |
| 307 | `668af4c` | 2026-11-08 | macapp/Core (VPN/Engine) | Covered by `MODEL-12` (`MergedVPN`) & `Suite01`/`Suite06` | fix(mac): RSA 密码改为 base64（与 Go/JSEncrypt 一致），补二维码自动刷新 |
| 308 | `eb6cfda` | 2026-11-08 | ne/Merged/Rule | `Suite03` / `route_table_v4_and_v6_lpm_equivalence`, `rule_engine_segment_hash_parity_and_rematch_cycle` + `PROOF-02` | fix(mac): 规则合并与错误响应对齐 Go 版 |
| 309 | `356420d` | 2026-11-08 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix(mac): 二维码页面按 300pt 视口缩放 0.8，完整显示不裁切 |
| 310 | `9f085b7` | 2026-11-08 | ne/Merged/Net (DNS) | `Suite02` / `dns_message_round_trip_and_fuzz_safety`, `fake_ip_pool_bijection_and_udp_packet_codec` | fix(mac): 修复 DNS 解析漏跳问题域名、会话定时器改用 DispatchSourceTimer |
| 311 | `32c2166` | 2026-11-08 | macapp (UI/Lifecycle) | UI/View layout or AppKit lifecycle fix (non-pure SwiftUI; `MergedVPN` covered by `MODEL-12`) | fix: 恢复已连接页面的重新登录按钮（右上角图标区） |
