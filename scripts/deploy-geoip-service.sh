#!/usr/bin/env bash
# 部署 GeoLite2 分发服务到 VPS（幂等，可重复执行）。
#
# 做四件事：
#   1. 装 geoip-sync.sh 到 /usr/local/bin
#   2. 准备凭证文件（从本地环境变量或已有文件，不写进仓库）
#   3. 装 cron 定时任务
#   4. 往 Caddyfile 注入（或更新）geoip 站点的配置块并热重载
#
# 为什么要有这个脚本：换服务器时不该靠回忆手敲命令。Caddyfile 是**用户
# 已有的大文件**（十几个站点），只能按标记块注入，不能整份覆盖。
#
# 用法：
#   GEOIP_HOST=root@1.2.3.4 GEOIP_SSH_KEY=~/.ssh/key ./scripts/deploy-geoip-service.sh
#
# 环境变量：
#   GEOIP_HOST          必填，ssh 目标（如 root@1.2.3.4）
#   GEOIP_SSH_KEY       可选，私钥路径
#   GEOIP_DOMAIN        可选，站点域名（默认 geoip.663407.xyz）
#   GEOIP_ACCOUNT_ID    首次部署必填，MaxMind Account ID
#   GEOIP_LICENSE_KEY   首次部署必填，MaxMind License Key
#   GEOIP_SKIP_CADDY    设为 1 则跳过 Caddyfile 改动（只装同步任务）
set -euo pipefail
cd "$(dirname "$0")/.."

HOST="${GEOIP_HOST:?需要 GEOIP_HOST，例如 root@1.2.3.4}"
DOMAIN="${GEOIP_DOMAIN:-geoip.663407.xyz}"
SSH_OPTS=(-o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new)
[[ -n "${GEOIP_SSH_KEY:-}" ]] && SSH_OPTS+=(-i "$GEOIP_SSH_KEY")
SSH=(ssh "${SSH_OPTS[@]}" "$HOST")
SCP=(scp "${SSH_OPTS[@]}")

log() { printf '==> %s\n' "$*"; }
die() { printf '错误: %s\n' "$*" >&2; exit 1; }

# 标记块：用于在 Caddyfile 里定位并替换自己的配置，不碰别人的站点。
BLOCK_BEGIN="# >>> geoip-service (由 scripts/deploy-geoip-service.sh 管理，勿手改) >>>"
BLOCK_END="# <<< geoip-service <<<"

log "目标 ${HOST}，域名 ${DOMAIN}"

# ---- 1. 同步脚本 ---------------------------------------------------------
log "安装 geoip-sync.sh"
"${SCP[@]}" scripts/geoip-sync.sh "$HOST:/usr/local/bin/geoip-sync.sh"
"${SSH[@]}" 'chmod 755 /usr/local/bin/geoip-sync.sh'

# ---- 2. 凭证 -------------------------------------------------------------
# 已存在就不覆盖：换服务器时若已经有凭证文件，不该被空值清掉。
if "${SSH[@]}" 'test -r /etc/geoip-sync/credentials.env'; then
    log "凭证文件已存在，保留"
else
    [[ -n "${GEOIP_ACCOUNT_ID:-}" && -n "${GEOIP_LICENSE_KEY:-}" ]] \
        || die "首次部署需要 GEOIP_ACCOUNT_ID 与 GEOIP_LICENSE_KEY"
    log "写入凭证文件"
    # 用 heredoc 经 stdin 传输，避免凭据出现在 ssh 命令行参数里（进程列表可见）。
    "${SSH[@]}" 'umask 077; mkdir -p /etc/geoip-sync; cat > /etc/geoip-sync/credentials.env; chmod 600 /etc/geoip-sync/credentials.env' <<CRED
MAXMIND_ACCOUNT_ID=$GEOIP_ACCOUNT_ID
MAXMIND_LICENSE_KEY=$GEOIP_LICENSE_KEY
CRED
fi

# ---- 3. 目录与 cron ------------------------------------------------------
log "准备数据目录与定时任务"
"${SSH[@]}" 'mkdir -p /etc/caddy/data/geoip && cat > /etc/cron.d/geoip-sync <<'"'"'CRON'"'"'
# GeoLite2 数据库同步：每天 03:17（避开整点，减少与其它任务撞车）
# 每天 2 次 MaxMind 下载，远低于 GeoLite 账号 30 次/天的限额。
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
17 3 * * * root /usr/local/bin/geoip-sync.sh >> /var/log/geoip-sync.log 2>&1
CRON
chmod 644 /etc/cron.d/geoip-sync'

# ---- 4. Caddyfile --------------------------------------------------------
if [[ "${GEOIP_SKIP_CADDY:-0}" != "1" ]]; then
    log "更新 Caddyfile（标记块注入）"
    # 生成配置块，经 stdin 送到远端，由远端 python 做「替换或追加」。
    # 不在本地改再整份上传：Caddyfile 是用户的多站点配置，整份覆盖风险太大。
    "${SSH[@]}" "DOMAIN='$DOMAIN' BLOCK_BEGIN='$BLOCK_BEGIN' BLOCK_END='$BLOCK_END' python3 -" <<'REMOTE'
import os, re, shutil, subprocess, sys, time

path = "/etc/caddy/conf/Caddyfile"
domain = os.environ["DOMAIN"]
begin = os.environ["BLOCK_BEGIN"]
end = os.environ["BLOCK_END"]

block = f"""{begin}
{domain} {{
\troot * /data/geoip
\t# .mmdb 不在 Caddy 默认可压缩类型表里，中间件压缩不生效；
\t# 服务端由 geoip-sync.sh 预压缩出 .gz，客户端优先取它。
\tencode zstd gzip
\t# 版本号必须实时：缓存旧 epoch 会让客户端误判"已是最新"。
\theader /version.json Cache-Control "no-store"
\theader /GeoLite2-*.mmdb Cache-Control "public, max-age=3600"
\tfile_server
}}
{end}
"""

text = open(path).read() if os.path.exists(path) else ""

if begin in text and end in text:
    # 已有标记块 → 整段替换（保持位置不变）
    pattern = re.compile(re.escape(begin) + r".*?" + re.escape(end) + r"\n?", re.S)
    new = pattern.sub(lambda _: block, text, count=1)
    action = "更新"
elif f"{domain} {{" in text:
    # 存在同名站点但没有标记（手工加的）→ 不擅自删，提示后退出
    sys.exit(f"Caddyfile 里已有 {domain} 站点且无标记块，请手工处理：{path}")
else:
    new = text.rstrip("\n") + "\n\n" + block
    action = "追加"

if new == text:
    print(f"Caddyfile 无变化（{action}）")
    sys.exit(0)

backup = f"{path}.bak.{time.strftime('%Y%m%d-%H%M%S')}"
shutil.copy2(path, backup)
open(path, "w").write(new)
print(f"Caddyfile 已{action}，备份 {backup}")

# 校验后再重载：Caddy 配置写坏会直接中断所有站点，必须先 validate。
v = subprocess.run(["docker", "exec", "caddy", "caddy", "validate",
                    "--config", "/etc/caddy/Caddyfile"],
                   capture_output=True, text=True)
if v.returncode != 0:
    shutil.copy2(backup, path)
    sys.exit(f"配置校验失败，已回滚：\n{v.stdout}\n{v.stderr}")
print("配置校验通过")

r = subprocess.run(["docker", "exec", "caddy", "caddy", "reload",
                    "--config", "/etc/caddy/Caddyfile"],
                   capture_output=True, text=True)
if r.returncode != 0:
    shutil.copy2(backup, path)
    sys.exit(f"重载失败，已回滚：\n{r.stdout}\n{r.stderr}")
print("已热重载")
REMOTE
fi

# ---- 5. 首次同步 --------------------------------------------------------
# 只在数据缺失时拉取：已有数据就不动，避免部署动作意外覆盖正在服务的数据。
if "${SSH[@]}" 'test -f /etc/caddy/data/geoip/GeoLite2-Country.mmdb'; then
    log "数据已存在，跳过首次同步"
else
    log "首次同步数据库"
    "${SSH[@]}" 'bash /usr/local/bin/geoip-sync.sh 2>&1 | tail -6'
fi

log "完成。验证：curl -sS https://${DOMAIN}/version.json"
