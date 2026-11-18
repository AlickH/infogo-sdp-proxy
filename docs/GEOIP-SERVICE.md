# GeoIP 分发服务的部署与迁移

客户端从 `https://geoip.663407.xyz` 取 GeoLite2 Country + ASN 数据库。
本文说明这套服务怎么部署、怎么换服务器、以及为什么这么设计。

## 组成

```
VPS
├─ /usr/local/bin/geoip-sync.sh        从 MaxMind 官方拉取并落盘（幂等）
├─ /etc/geoip-sync/credentials.env     MaxMind 凭证，600 权限，不入库
├─ /etc/cron.d/geoip-sync              每天 03:17 执行同步
├─ /etc/caddy/data/geoip/
│    ├─ GeoLite2-Country.mmdb  + .gz
│    ├─ GeoLite2-ASN.mmdb      + .gz
│    └─ version.json                   客户端只拉这个判断版本
└─ Caddy: geoip.663407.xyz             静态分发
```

仓库里对应的文件：

| 文件 | 作用 |
|---|---|
| `scripts/geoip-sync.sh` | 服务器侧同步脚本（部署到 VPS 的 `/usr/local/bin`） |
| `scripts/deploy-geoip-service.sh` | **部署脚本，幂等，换服务器时跑它** |
| `scripts/geoip-lite.py` | MMDB 读取/分析工具（诊断用，不参与部署） |

## 首次部署

```bash
GEOIP_HOST=root@1.2.3.4 \
GEOIP_SSH_KEY=~/.ssh/your_key \
GEOIP_ACCOUNT_ID=xxxxxx \
GEOIP_LICENSE_KEY=xxxxxx \
./scripts/deploy-geoip-service.sh
```

跑完会：装同步脚本 → 写凭证 → 装 cron → 注入 Caddy 配置并热重载 →
首次拉取数据。

前置条件：

- 目标机器有 Docker + 名为 `caddy` 的运行中容器
- DNS 里已给 `geoip.<domain>` 加好 A 记录
- MaxMind 免费账号（GeoLite2），30 次/天下载额度

## 换服务器迁移

```bash
# 1. 新机器先按上面「首次部署」跑一遍（会自动拉数据）
# 2. DNS 改指向新机器
# 3. 旧机器上清理（可选）：
ssh old-host 'rm -rf /etc/caddy/data/geoip; rm -f /etc/geoip-sync/credentials.env
               rm -f /etc/cron.d/geoip-sync /usr/local/bin/geoip-sync.sh'
```

**不需要手工搬数据文件**——新机器部署脚本会自动拉一份最新的，比拷贝更可靠
（拷贝可能带来半写状态）。

如果换了域名，记得同步改客户端的默认地址：
`ne/Merged/Net/GeoIPRefresher.swift` 的 `defaultBaseURL`。

## 幂等性

部署脚本可以重复执行，已验证：

| 情况 | 行为 |
|---|---|
| 凭证文件已存在 | 保留，不覆盖（避免用空值清掉） |
| 数据已存在 | 跳过首次同步（不覆盖正在服务的数据） |
| Caddyfile 已有标记块 | 整段替换，第二次执行报「无变化」、不产生新备份 |
| Caddyfile 有同名站点但无标记 | **拒绝执行**并提示手工处理（不擅自覆盖别人的配置） |
| 配置校验失败 | 自动回滚到备份 |

## 两个容易踩的点

### 1. Caddy 的 `encode` 对 MMDB 无效

MMDB 的 `Content-Type` 是 `application/vnd.maxmind.maxmind-db`，不在 Caddy
（以及多数 CDN）的可压缩类型表里。`encode zstd gzip` 开着也不会压缩。

所以同步脚本**预压缩**出 `.mmdb.gz`，客户端优先取 `.gz`：
3.4M+9.1M → 2.2M+5.2M，少下一半。

### 2. 不能用 Last-Modified 判断是否要更新

`HEAD` 拿到的 `Last-Modified` 是**库的生成时间**，而本地文件的 mtime 是
**下载写入时间**，两者永远不等。MaxMind 也没有「只查版本」的接口。

结论：每次同步都必须下整库才能读到 `build_epoch`。每天 2 次、12MB，约 1 秒，
不值得为省它引入脆弱逻辑。真正的省流在客户端——它只拉 `version.json`。

## 为什么自建而不是 App 直连 MaxMind

- 官方 API 要凭证且限 30 次/天；凭证不该硬编码进要分发的 App
  （GeoLite EULA 是个人使用条款，不是分发许可）
- 自建后换源、加缓存、换 CDN 都在自己手里，客户端不用改
- 客户端只需要一个稳定 URL

## 关于数据体积

想靠裁剪 MMDB 把 3.4MB 压到 130KB 是**不可行**的：体积 99% 是搜索树
（node_count 54 万），字段只占几百字节。实测把前缀粒度截断到 /16，与原库
的一致率只有 41%——IP 分配太碎，合并会大面积误判。要小只能牺牲精度。

Surge 的 130KB 库实测只有 23 条、只含 CN，不是全球库，不能作为参照。

## 许可证

GeoLite2 数据版权归 MaxMind，采用 CC BY-SA 4.0 + GeoLite2 EULA。
自用（含自己分发给自己的客户端）没问题；若要公开分发这个 App，
需按 CC BY-SA 署名，商业分发需 MaxMind 的 Commercial Redistribution License。
