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
xcodebuild build -project SDP.xcodeproj -scheme SDP -configuration Release \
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

指标口径：`ne_us_per_packet = NE CPU 秒 / 发包数`（双向都算在 NE 里）。
绝对值受 VM 影响，只用于同机 A/B；`recv` 必须接近 `sent`，否则说明回程不通
（`docs/WG-PERF-CHECKLIST.md` 记录过一次字节序回归就是这样被抓到的）。

## 已记录的数字（2026-11-20，VM macOS 27.2.1 arm64）

大包：10k pps × 1200B × 6s（60000 包）；小包：20k pps × 120B × 5s（100000 包）。
每版本各 6 次 / 3 次，NE CPU 时间差 ÷ 发包数：

| 负载 | 基线 `cde44fe` µs/包 | 优化后 `19ddefe` µs/包 | 变化 |
|---|---|---|---|
| 1200B @10k pps | 99.3 / 99.8 / 100.3 / 101.8 / 102.2 / 103.0（中位 101.1） | 88.3 / 88.7 / 90.3 / 90.3 / 91.8 / 95.8（中位 90.3） | **-10.6%** |
| 120B @20k pps | 83.3 / 83.9 / 84.5（中位 83.9） | 73.7 / 77.1 / 79.2（中位 77.1） | **-8.1%** |

回包率两版本都在 99.6–99.8%，pps 无变化。绝对值受 VM 影响，只做同机 A/B。

## 注意

- `profile-e2e.yaml` / `server.json` 里的密钥是**测试专用**，只能用于本机回显。
- 运行时配置（`ne-config.json` / `sdp.merged.configs`）优先级高于 profile 字段，
  所以 `setup_vm.sh` 会把 WG 配置同时写进这两处；否则 NE 会拿旧的 WG 节点
  覆盖 endpoint/allowedIPs。
- 这台 VM 只做隧道测试，不碰宿主机网络；宿主机上的 Surge 不受影响。
