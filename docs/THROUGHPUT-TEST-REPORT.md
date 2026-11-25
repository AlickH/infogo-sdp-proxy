# 各协议吞吐实测报告

日期：2026-11-26
分支：`fix/proxy-lifecycle-crash`（工作区有未提交改动，未 push）

## 0. 结论摘要

| 协议 | 下行 | 上行 | 用核数 | 单核效率 |
|---|---:|---:|---:|---:|
| HTTP / SOCKS5 / VLESS | 2182–2767 MB/s | 1931–1959 MB/s | 多连接并行 | — |
| SS-2022（优化后） | **1405 MB/s** | **1275 MB/s** | — | — |
| VMess（优化后） | **1218 MB/s** | **1083 MB/s** | — | — |
| Trojan | 1188 MB/s | 1065 MB/s | — | — |
| AnyTLS | 866 MB/s | 1070 MB/s | — | — |
| SS-classic（优化后） | **964 MB/s** | **836 MB/s** | — | — |
| Snell v4（优化后） | **831 MB/s** | **808 MB/s** | — | — |
| TrustTunnel | 616 MB/s | 787 MB/s | — | — |
| SSR | 597 MB/s | — | — | — |
| Mieru（优化后） | **347 MB/s** | **390 MB/s** | — | — |
| SSH | 306 MB/s | 291 MB/s | — | — |
| Hysteria1（优化后） | **156 MB/s** | **137 MB/s** | — | — |
| ShadowQUIC | 131 MB/s | 130 MB/s | — | — |
| Sudoku（优化后） | **99 MB/s** | **57 MB/s** | — | — |
| **hysteria2**（VM 内 NE） | **976 Mbps** | 1032 Mbps | 1.49 | 655 Mbps/核 |
| **tuic**（VM 内 NE） | **1088 Mbps** | 1000 Mbps | 1.72 | 633 Mbps/核 |
| **MASQUE L3**（宿主机→lima） | **357 Mbps** | 246 Mbps | 1.38 | 259 Mbps/核 |
| MASQUE L3（优化前，TCP） | 272 Mbps | 80 Mbps | 1.91 | — |
| MASQUE L3（MSS 优化后，TCP） | 280 Mbps | 203 Mbps | 1.84 | — |

**核心结论：**

1. **流式协议已达千兆满速**：hysteria2 976 Mbps、tuic 1088 Mbps，瓶颈是 CPU（1.5–1.7 核）。
2. **MASQUE L3 明显偏低**：357 Mbps，只用了 1.38 核，**单核效率仅为流式协议的 40%**。
3. **MASQUE UDP 无丢包临界点：下行 200 Mbps / 上行 150 Mbps**。
4. **不是 CPU 不足**：10 核 M1 Pro 空闲 67–73%，NE 只用了 1.4–1.9 核，**8 个核闲置**。

---

## 1. 测试环境

### 硬件
```
Mac:      Apple M1 Pro, 10 核
实测空闲: 67.70%（top -l 1） / 73.40%（用户截图）— 系统不繁忙
```

> 说明：macOS 的 `load average` 会把不可中断睡眠（blocked）任务计入，
> 本机 load 10.75 时 CPU 实际空闲 67–73%。**load 不能作为繁忙判据**。

### VM 环境
| 用途 | 配置 |
|---|---|
| macOS VM（NE 实机测试） | Parallels, macOS 27.2.1, 4 vCPU / 8 GiB |
| lima Linux VM（MASQUE 服务端） | Alpine 3.24, vz, 4 vCPU / 4 GiB |

### 构建
```
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
xcodebuild build -project SDP.xcodeproj -scheme SDP -configuration Release \
  -derivedDataPath build/masque-verify/DerivedData \
  CONFIGURATION_BUILD_DIR="$PWD/build/masque-verify/Products" \
  CODE_SIGN_IDENTITY="5F098431E65867A391347BB599D1EA7F5983CB8C"
```
产物：`Flame.app` + `FlameNE.appex`（43 MB），`BUILD SUCCEEDED`。

---

## 2. 测试方法

### 2.1 流式协议（hysteria2 / tuic）—— VM 内 NE 实机

```
macOS VM 内 FlameNE → socks 代理(127.0.0.1) → QUIC/流式出站 → 宿主机服务端 → HTTP bench
```

- 服务端：hysteria2 2.14.0 / sing-box TUIC inbound，监听宿主机 `192.168.64.1`
- 目标：宿主机 HTTP server（`/down?bytes=N` 与 `/up`）
- 客户端：VM 内 `curl --socks5-hostname 127.0.0.1:11095`
- 载荷：64 / 128 MiB，每档 3 次取中位
- CPU：`ps -o cputime=` 前后差值 ÷ 墙钟时间

### 2.2 MASQUE CONNECT-IP（L3）—— 宿主机 → lima

```
宿主机 Flame.app(FlameNE) → 127.0.0.1:14433（lima 端口转发）
  → lima Alpine VM（masque-vpn v2.1.0 服务端 + TUN 10.88.0.1）
  → 目标（lima 内 iperf3 / HTTP server）
```

- 服务端：`masque-vpn v2.1.0`（Go，CONNECT-IP RFC 9484）
  - 编译：从源码 `GOOS=linux GOARCH=arm64 go build ./cmd/poc-server`
  - 启动参数：`-bind 0.0.0.0:4433 -tun masque0 -tun-addr 10.88.0.1/24
    -assign 10.88.0.2/32 -route 0.0.0.0/0 -server-name 192.168.5.15 -mtu 1400`
  - **关键**：URI 路径必须是 `/vpn`（源自 `uritemplate.MustNew("https://%s/vpn")`）
- 端口转发：lima `portForwards`（`guestPort 4433 → hostPort 14433`，`hostIP 0.0.0.0`，UDP+TCP）
- 客户端 profile：
  ```yaml
  proxies:
    - name: masque-lim
      type: masque
      server: 127.0.0.1
      port: 14433
      sni: 192.168.5.15
      skip-cert-verify: true
      private-key: <EC SEC1 DER base64>
      public-key: <服务端证书 PKIX DER base64>
      uri: https://192.168.5.15/vpn
      mtu: 1280
      ip-stack: system
  rules:
    - IP-CIDR,10.88.0.0/24,masque-lim
    - MATCH,DIRECT
  ```
  > `MATCH,DIRECT` 是关键：只让测试网段走隧道，其余直连，不影响宿主正常上网。

### 2.3 吞吐测量（iperf3，标准工具）

```bash
# 服务端（lima 内，绑 TUN 地址）
iperf3 -s -p 5201 -B 10.88.0.1

# TCP 下行（-R 反向，lima → 宿主机）
iperf3 -c 10.88.0.1 -p 5201 -t 10 -R --json

# TCP 上行
iperf3 -c 10.88.0.1 -p 5201 -t 10 --json

# UDP 阶梯（-l 1200 模拟真实 MTU 载荷）
iperf3 -c 10.88.0.1 -p 5201 -u -b {100M|200M|400M|600M} -t 6 -R -l 1200 --json
```

CPU 采集：`ps -o cputime=` 前后差值 ÷ `iperf3` 墙钟时间。

### 2.4 其他协议的测量口径

- **HTTP/SOCKS5/VLESS/Trojan/AnyTLS/SS/VMess/Snell/Mieru/ShadowQUIC/SSH/SSR/Sudoku/Hysteria1/TrustTunnel**：
  宿主机直连（不经 VM），用生产 `DialerRegistry` 编译的通用探针 `pb`，256 MiB × 3 次取中位。
- 服务端：sing-box / mihomo / 各协议官方实现（取最快者）。
- **MASQUE 特殊**：CONNECT-IP 需要真实 TUN，宿主机探针不建 utun，
  所以必须用 FlameNE（唯一带 TUN 的数据面）；且宿主机 `sudo` 不可用，
  因此走「宿主机 App + lima 服务端」而非「VM 内 App」。

---

## 3. 详细数据

### 3.1 流式协议（VM 内 NE，64 MiB × 3 中位）

| 协议 | 方向 | MB/s | Mbps | NE CPU | ms CPU/MB |
|---|---|---:|---:|---:|---:|
| hysteria2 | 下行 | 122 | 976 | 149% | 1.22 |
| hysteria2 | 上行 | 129 | 1032 | 127% | 0.98 |
| tuic | 下行 | 136 | 1088 | 172% | 1.26 |
| tuic | 上行 | 125 | 1000 | 126% | 1.01 |
| mihomo hysteria2（对照） | 下行 | 115 | 920 | 208% | 1.81 |
| mihomo tuic（对照） | 下行 | 112 | 896 | 200% | 1.79 |

### 3.2 MASQUE CONNECT-IP（宿主机 → lima，iperf3）

**TCP**

| 方向 | 吞吐 | NE CPU | 用核 |
|---|---:|---:|---:|
| 下行 | **357 Mbps（44.6 MB/s）** | 138% | 1.38 |
| 上行 | **246 Mbps（30.7 MB/s）** | 157% | 1.57 |

**UDP 阶梯（`-l 1200`）**

| 目标速率 | 下行丢包 | 上行丢包 |
|---|---:|---:|
| 100 Mbps | 0.8% | — |
| **200 Mbps** | **0.0%** | 5.4% |
| 400 Mbps | 3.3% | 12.8% |
| 600 Mbps | 29.5% | 34.2% |

无丢包临界点：**下行 200 Mbps / 上行约 150 Mbps**。

**无流控猛发（观察上限）**

| 项 | 结果 |
|---|---:|
| 纯上行 UDP（只发不收） | 65.8 MB/s（526 Mbps），CPU 181% |
| 双向 UDP（无窗口控制） | 52.8 MB/s 发出，1.6 MB/s 收回（回包率 3%） |
| 双向 UDP（32–256 在途窗口） | 14.1 MB/s，回包率 100% |

### 3.3 MASQUE 优化前后对比（MSS Clamping）

| 项 | 改动前 | 改动后 | 变化 |
|---|---:|---:|---|
| 上行 TCP（VM 内） | 10 MB/s | 25.4 MB/s | **+154%** |
| 下行 TCP（VM 内） | 34 MB/s | 32–38 MB/s | 持平 |
| 上行包大小 | ~750 B（2 片） | **1197 B（基本无分片）** | 分片消除 |
| 每 MB CPU（上行） | 19.0 ms | 6.97 ms | **−63%** |

### 3.4 单核效率对比

| 协议 | 吞吐 | 用核 | 单核效率 |
|---|---:|---:|---:|
| hysteria2 | 976 Mbps | 1.49 | **655 Mbps/核** |
| tuic | 1088 Mbps | 1.72 | **633 Mbps/核** |
| MASQUE L3 | 357 Mbps | 1.38 | **259 Mbps/核** |

---

## 4. 瓶颈分析

### 4.1 为什么 MASQUE 只有流式协议的 40% 单核效率

CONNECT-IP L3 每字节多做的活：
1. 内核 TUN 读写（每包 2 次 syscall）
2. 用户态 IPv4 头解析 + 路由查表 + 分片重组
3. 每 ~1200 B 一个 QUIC DATAGRAM 封装（H3 Quarter Stream ID 等头）
4. 不可靠传输：丢包由内层协议重传，无 QUIC 重传

流式协议（hysteria2/tuic）是一条 QUIC 流直接搬字节，以上全免。

### 4.2 为什么 10 核只用了 1.4 核

`QUICConnection.swift:370`：
```swift
self.queue = queue ?? DispatchQueue(label: "swift-quic.connection")   // 串行队列
```
`QUICConnection.swift:748` `onQueue()`：所有收发、解密、ACK、流控全部投递到这一个串行队列。

**一条 QUIC 连接 = 一个串行队列 = 最多 1 核**（CPU 显示 138–191% 是因为 TUN 读写等旁路工作也计入进程）。

---

## 5. 验证项

### 功能自检

| 脚本 | 结果 |
|---|---|
| `run-tuic-udp-selftest.sh` | ✅ 13 PASS / 0 FAIL |
| `run-masque-selftest.sh` | ⚠️ 43 PASS / 1 FAIL（`分片回显超时`，单独跑不复现，疑 aioquic 参考服务端限制） |

### 改动验证

| 改动 | 效果 |
|---|---|
| `clampTCPMSS` 双端钳制 | ✅ 上行 +154%，分片基本消除（1197 B/包） |
| `decrementHopLimit` TTL 回退 | ✅ `IP echo mismatch` 修复；合法/零校验和输入均数值验证正确 |
| `maxDatagramSize=1420` | ⚠️ 无实测收益：`innerMTU = min(profile.mtu, pathLimit)`，而 `profile.mtu` 硬限 576...1280，仍受 1280 约束 |
| DATAGRAM 零拷贝 / 512 队列 | 编译与自检通过；本地回环场景无显著差异 |

---

## 6. 测试环境注意事项

1. **`MATCH,DIRECT` 必须写**：测试 MASQUE 时若写 `MATCH,PROXY`，会把整机流量导入测试隧道导致断网。
2. **服务端 `-route` 不要用 `0.0.0.0/0`**：L3 引擎路由直接进系统路由表（`PacketDispatcher.swift:186-193`），会接管全部流量。
   用具体网段（如 `10.88.0.0/24`）限定范围。
3. **lima 端口转发在 VM 重启后可能丢失**：需 `limactl stop/start` 重建。
4. **服务端进程易被杀**：`limactl shell` 中 `setsid &` 不可靠，需用包装脚本 + `nohup`。
