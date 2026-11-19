# 测试环境：远端 Linux 测试机

本机（macOS）跑不了或跑不全的验证，在这一台上做。

## 连接

```bash
ssh -p 22384 root@10.0.0.2 -i ~/.ssh/id_rsa
```

建议在 `~/.ssh/config` 里加一条，省得每次记参数：

```
Host sdp-test
    HostName 10.0.0.2
    Port 22384
    User root
    IdentityFile ~/.ssh/id_rsa
```

之后 `ssh sdp-test` 即可。

## 其它可用 VPS

除 `10.0.0.2` 外，还有两台真实公网 VPS 可以用来起「需要公网入口 / 受信证书」的测试服务端：

| 资源 | 登录方式 | 用途 / 说明 |
|---|---|---|
| Ali VPS `101.132.140.150` | `ssh -i ~/.ssh/ali_rsa root@101.132.140.150` | 公网入站；已装官方 TrustTunnel endpoint（`/root/sdp-test/tt-official/`）；Caddy 持有 Let's Encrypt 真证书（`/etc/caddy/data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/<host>/`），可做「公网入口 + 受信证书」类 E2E |
| AWS VPS `54.172.152.193` | `ssh -i ~/.ssh/Free.pem admin@54.172.152.193`（`sudo` 免密） | 公网入站、干净的 Debian 13；适合起一次性服务端 / echo，验证真实公网路径与 NAT 行为 |

规矩与 `10.0.0.2` 相同：独立目录、挑高位空闲端口、不碰别人的服务与证书、测完清理进程和端口。
证书私钥只用拷到独立目录的副本；用真实证书验证证书链时要同时跑错误 SNI 的负向用例，
证明确实走了系统信任链而不是 `skip-cert-verify`。

## 这台机器是什么

| 项 | 值 |
|---|---|
| 系统 | Debian GNU/Linux 12 (bookworm)，x86_64 |
| 内核 | 6.18.18 |
| CPU / 内存 | 12 核 / 27 GB |
| 磁盘 | `/` 59 GB（可用约 34 GB） |
| 公网出口 | `199.21.175.97` |
| 内网地址 | `192.168.31.193`（`wlp3s0`）、`192.168.31.153`（`bond1-ovs`），从本机实测均可达 |
| Tailscale | `100.70.169.90` |
| WireGuard | `10.0.0.2`（`wg0`），本机经 `utun` 用 `10.0.0.3` 对端可达 |

> `10.0.0.2` 是对端在 WireGuard 隧道里的地址，不是公网地址。三个地址
> （`10.0.0.2` / `192.168.31.193` / `199.21.175.97`）从本机实测都连得上，
> 服务端绑 `0.0.0.0` 时任选其一当 `--server` 即可。

已安装、可直接用：

| 工具 | 版本 / 路径 |
|---|---|
| `mihomo` | alpha-smart-4cfdb09，`/usr/local/bin/mihomo` |
| `easytier-core` | 2.5.0-88a45d11，`/usr/local/bin/easytier-core` |
| `python3` / `socat` / `nc` / `docker` | 系统包 |

## 什么时候用它

### 1. 需要「外部服务端」的协议自检

本机的自检大多自带服务端（xray / sing-box / mihomo / hysteria 都在
`build/servers/` 下），但有些场景需要一台**真正远端**的机器：

- 验证客户端在真实 RTT 下的行为（重传、拥塞、超时阈值）
- 验证 `端口跳跃`、`NAT 类型`、`打洞` 这类依赖真实网络的特性
- 某个服务端二进制只有 Linux 版

做法：在远端起服务端，本机把 `--server` 指向 `199.21.175.97`（或
`192.168.31.193`；服务端绑 `0.0.0.0` 时这几个地址本机都连得上，实测）。

### 2. 需要「两个可达的非回环地址」的测试

`scripts/run-easytier-client-suite.sh` 的 NAT 分类用例要在本机找两个
非回环 IPv4 跑 NAT 模拟器（`Tools/easytier_pick_nat_ips.py`）。本机当前
只挑得出一个地址（实测 `192.168.77.253`），所以这几个用例必然报
「缺少两个可达的非回环地址」——这台有多个可用地址，可以补上。

注意：`easytier_pick_nat_ips.py` 用的是 macOS 的 `ifconfig`，搬到 Linux
上要先换成 `ip -4 -o addr`。

### 3. 长时间 / 大流量测试

本机限额或需要长时间挂着的测试（> 百 MB 的持续吞吐、几小时的连接存活），
放到这台上跑，不占本机资源。

### 4. 交叉验证「是不是本机环境的问题」

同一个协议本机失败、远端成功（或反过来），能快速区分「实现有 bug」和
「本机网络/证书/端口被占用」。REALITY 那次 short-id 问题就是这么分开的：
参考实现 xray 在本机是通的，所以故障一定在解析层而不是网络。

## 注意

- **这是共享测试机**：上面已经跑着 nginx、dnsmasq、docker、Tailscale
  等服务。已占用的端口（实测）：`21 53 80 111 139 443 445 1053 2049 3080
  3333 3389 5005 5006 5050 5122 5201 5432 5433 5666 5667 5672 5678 5901
  6908 7890 7892 7893 8005 8080 8099 8200 8888 9117 9321 9801 9970 9999
  10500 10501 13389 16601 18080 18888 19798 22384 23773 34005 34278
  …`。起服务前先 `ss -tlnp` 确认，挑高位段没被占用的。
- **不要动别人的东西**：`/root` 下有其他项目目录。本项目的东西放
  `/root/sdp-test/` 之类自己的目录里。
- **`systemctl is-system-running` 是 `degraded`**：有单元处于失败状态，
  但它不影响新起进程。需要常驻时优先用 `nohup` / `tmux`，不要依赖
  systemd 去改系统状态。
- **测完清理**：`kill` 掉起的服务端，别留后台进程和监听端口。

## 典型用法

这台机器上**没有**本项目的代码，也没有现成的服务端配置。要测什么就得先把
对应文件传上去（`scp -P 22384 <本地文件> root@10.0.0.2:/root/sdp-test/`）。

远端起一个 Echo，本机测客户端：

```bash
# 远端：自包含的 TCP echo（不依赖任何现成文件）
ssh -p 22384 root@10.0.0.2 -i ~/.ssh/id_rsa \
    'mkdir -p /root/sdp-test && cd /root/sdp-test && python3 -c "
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"0.0.0.0\", 9001)); s.listen(64)
print(\"READY 9001\", flush=True)
def h(c):
    try:
        while True:
            d = c.recv(65536)
            if not d: break
            c.sendall(d)
    finally: c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
"'

# 本机：把 --server 指向公网出口
./scripts/run-proxy-probe.sh --type vless --server 199.21.175.97 --port 9001 ...
```

需要 xray / sing-box / hysteria 服务端时，把本机 `build/servers/` 下对应的
Linux 二进制和配置传上去再起——本机那份是 macOS 构建，不能直接用：

```bash
# 远端：先确认端口没被占用
ssh -p 22384 root@10.0.0.2 -i ~/.ssh/id_rsa 'ss -tlnp | grep -E ":(8443|9443)" || echo "8443/9443 空闲"'

# 传二进制与配置（Linux 版），再起
scp -P 22384 ./build/xray-linux-amd64 root@10.0.0.2:/root/sdp-test/xray
ssh -p 22384 root@10.0.0.2 -i ~/.ssh/id_rsa \
    'cd /root/sdp-test && nohup ./xray run -c server.json > xray.log 2>&1 &'
```

## 相关

- 自检脚本的编译参数集中在 `scripts/selftest-env.sh`
- 各协议自检清单见 `docs/NATIVE-PROXY-CHECKLIST.md`
- 构建与真机验证见 `docs/SHIPPING.md`

## 受信证书 / 公网 endpoint 验收

需要「真 LE 证书 + 公网路径」才能证明的验收项（TrustTunnel H2/H3、ShadowTLS 证书链、
按协议的公网 endpoint 矩阵）统一记录在 [`ACCEPTANCE-ENDPOINTS.md`](ACCEPTANCE-ENDPOINTS.md)：
里面有用资源、执行规矩、逐协议验收矩阵、步骤模板与已执行台账。新增公网服务端验收时先读它。
