# WG 数据面 NE 级 A/B（macOS VM 内网）

在 macOS VM 里安装**真实 NE 扩展**，用 WireGuard 回显隧道压固定包量，量
「NE 处理每个包的 CPU 时间」。这是 `docs/WG-PERF-CHECKLIST.md` 里 3.x/4.x
（写回合并、Swift 热路径）唯一能拿到端到端数字的测试方式：那些改动只在
`NEPacketTunnelFlow` 的路径上生效，本地探针（`WGWireguardSelfTest`）覆盖不到。

## 前置

- 一台 macOS VM，`ssh test@192.168.64.4 -i ~/.ssh/sdp-vm` 可登录（Parallels
  共享网络），VM 里已装过 dev 签名的 App/NE 并获批。
- 宿主机有 `build/profiles/{app,ne}.provisionprofile`（VM UDID 在
  ProvisionedDevices 里）与 Apple Development 证书。
- `build/wireguard-options-selftest/wg-selftest-server`（跑一次
  `scripts/run-wireguard-options-selftest.sh` 即生成，或
  `cd Tools/wg-selftest-server && go build -o ../../build/... .`）。

## 构建被测 App（Release，dev 签名）

```bash
xcodebuild build -project Flame.xcodeproj -scheme Flame -configuration Release \
  -derivedDataPath build/vm-e2e/DerivedData-perf \
  CONFIGURATION_BUILD_DIR="$PWD/build/vm-e2e/Products-perf" \
  CODE_SIGN_IDENTITY=5F098431E65867A391347BB599D1EA7F5983CB8C OTHER_CODE_SIGN_FLAGS=
```

基线版本：`git worktree add /tmp/wgperf-base <commit>`，把 **当前 Vendor**
（`cp -cR Vendor /tmp/wgperf-base/`）和 `build/profiles` 拷进去，
`xcodegen generate` 后用同一条 xcodebuild 命令构建。

## 跑一次

```bash
scripts/wg-vm-ab/run_ab.sh build/vm-e2e/Products-perf/Flame.app after
scripts/wg-vm-ab/run_ab.sh /tmp/wgperf-base/Products/Flame.app base
```

`run_ab.sh` 会：把 App 打成 zip + 测试资产推到 VM → VM 内安装、注入 WG 档案、
启动 wg-selftest-server → `open --vpn-on` 等隧道 Connected → 以 10k pps /
1200B 跑 6 秒 UDP 回显 → 用 `ps -o time` 前后差算 NE CPU 秒，与服务端
`decrypted/echoed` 计数一起输出 `RESULT_JSON`。

指标口径：`ne_us_per_packet = NE CPU 秒 / 发包数`（双向都算在 NE 里）；
`rtt_p50_ms / rtt_p99_ms` 来自回包时间戳（吞吐持平时延迟先坏，清单 3.x 要求
P99 必须并列报告）。
绝对值受 VM 影响，只用于同机 A/B；`recv` 必须接近 `sent`，否则说明回程不通
（`docs/WG-PERF-CHECKLIST.md` 记录过一次字节序回归就是这样被抓到的）。

## 已记录的数字（2026-11-20，VM macOS 27.2.1 arm64）

大包：10k pps × 1200B × 6s（60000 包）；小包：20k pps × 120B × 5s（100000 包）。
每版本各 6 次 / 3 次，NE CPU 时间差 ÷ 发包数：

**最新（当前 HEAD，`39f68d4` 修复批量 Read 之后，宿主 load 16，交替 3 轮中位）**

| 负载 | 基线 `cde44fe` µs/包 | 当前 HEAD µs/包 | 变化 |
|---|---|---|---|
| 1200B @10k pps | 108.2 / 113.0 / 114.7（中位 113.0） | 95.0 / 100.2 / 101.8（中位 100.2） | **-11.3%** |
| 120B @20k pps | 88.8 / 89.8 / 90.3（中位 89.8） | 78.4 / 80.5 / 80.8（中位 80.5） | **-10.4%** |

小包回显率 95.9–97.5k/100k（基线）→ 99.7–99.8k/100k（当前）；1200B p99
22.0 vs 21.8 ms 持平。

历史数字（早期 `19ddefe`，宿主高负载窗口，仅存档）：1200B 101.1→90.3、
120B 83.9→77.1。⚠️ 更早一次「-16%」是在**批量 Read 漏包**的构建上测的，
已作废，不作为结论。

回包率两版本都在 99.6–99.8%，pps 无变化。绝对值受 VM 影响，只做同机 A/B。

## 等宿主空闲再跑全套

宿主有重负载时（视频会议、iOS 模拟器等），VM 时间片被抢，同一份构建的
µs/包 会漂 20%+，selftest 还会出现「udp-stream 缺 1–2 包」的假失败。用：

```bash
MAX_WAIT_MIN=60 scripts/wg-vm-ab/run_full_validation.sh \
    build/vm-e2e/Products-final/Flame.app /tmp/wgperf-base/Products/Flame.app
```

它会等宿主 1 分钟 load < 40（`MAX_LOAD` 可覆盖），然后跑全量 selftest ×3
与「基线/当前交替 3 轮」A/B，输出中位数与降幅；负载一直不降就打印
`ABORT` 并说明原因，不会编造数字。

## 回归脚本

```bash
# 10 分钟稳定压测（RSS/线程数/CPU 漂移）
scripts/wg-vm-ab/run_soak.sh build/vm-e2e/Products-final/Flame.app 2000 10

# NE stop/start、App 重启、对端断连恢复
scripts/wg-vm-ab/run_reconnect.sh build/vm-e2e/Products-final/Flame.app

# 两个 WG 引擎同时在线（不同 allowedIPs）
scripts/wg-vm-ab/run_multinode.sh build/vm-e2e/Products-final/Flame.app
```

已记录结果（2026-11-20，宿主高负载窗口，CPU 绝对值只作参考）：

| 场景 | 结果 |
|---|---|
| soak 2k pps ×10min | 发出 1.2M、回显 99.88%；RSS 预热到 111MB 后 8 分钟只 +4.5MB；线程 19–23 稳定 |
| stop/start + App 重启 | Connected 1s/0s；回显 5959/6000、5970/6000 |
| 对端断连恢复 | 断开时 0/2000；重启服务端后第 4 次尝试恢复 990/1000 |
| 多节点 | A 8964/9000、B 8924/9000；NE 183µs/包（两引擎合计） |

未覆盖：真实物理网卡切换/断网（会切断测试机 SSH，且 VM 免密 sudo 不可用）。

## 注意

- `profile-e2e.yaml` / `server.json` 里的密钥是**测试专用**，只能用于本机回显。
- 运行时配置（`ne-config.json` / `sdp.merged.configs`）优先级高于 profile 字段，
  所以 `setup_vm.sh` 会把 WG 配置同时写进这两处；否则 NE 会拿旧的 WG 节点
  覆盖 endpoint/allowedIPs。
- 这台 VM 只做隧道测试，不碰宿主机网络；宿主机上的 Surge 不受影响。
