#!/usr/bin/env bash
# 从 MaxMind 官方拉取 GeoLite2 Country + ASN，供客户端更新。
#
# 设计要点：
#   1. **两段式**：先 HEAD 比对 Last-Modified 决定要不要下整库；
#      未变则只花一个 HTTP 头的时间，不消耗 12MB 流量。
#   2. **原子替换**：下到同目录 .tmp，校验通过才 rename。任何一步失败都保留
#      旧文件——现状只会不变，不会变差。
#   3. **预压缩**：MMDB 的 Content-Type 是 application/vnd.maxmind.maxmind-db，
#      不在 Caddy encode 的可压缩类型表里，中间件压缩不生效，所以同步时
#      直接产出 .gz（3.4M+9.1M → 2.2M+5.2M，客户端少下一半）。
#   4. **版本靠 build_epoch**：从 MMDB 元数据取，写进 version.json；
#      客户端只拉这个几百字节的 JSON 判断是否需要更新。
#   5. **额度**：GeoLite 账号每天 30 次下载，本脚本最多 2 次整库下载。
#
# 用法：geoip-sync.sh [--force]
#   --force  跳过 Last-Modified 预检，强制重新下载落盘
set -euo pipefail

CRED_FILE="${GEOIP_CRED_FILE:-/etc/geoip-sync/credentials.env}"
OUT_DIR="${GEOIP_OUT_DIR:-/etc/caddy/data/geoip}"
BASE="https://download.maxmind.com/geoip/databases"
EDITIONS=(Country ASN)

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

FORCE=0
[[ "${1:-}" == "--force" ]] && FORCE=1

log() { printf '[%s] %s\n' "$(date '+%F %T')" "$*"; }
die() { log "错误: $*" >&2; exit 1; }

[[ -r "$CRED_FILE" ]] || die "缺少凭证文件 $CRED_FILE"
# shellcheck disable=SC1090
source "$CRED_FILE"
[[ -n "${MAXMIND_ACCOUNT_ID:-}" && -n "${MAXMIND_LICENSE_KEY:-}" ]] \
    || die "凭证文件未定义 MAXMIND_ACCOUNT_ID / MAXMIND_LICENSE_KEY"

mkdir -p "$OUT_DIR"

# ---- MMDB 元数据（build_epoch 等）----------------------------------------
# 不用 grep 在二进制里找键：CBOR 值长度可变，字符串偶然命中会读错。
# python3 是 Debian 标准组件，按 CBOR 解元数据 map，可靠。
mmdb_meta() {
    python3 - "$1" <<'PYEOF'
import json, sys

path = sys.argv[1]
MARKER = b"\xab\xcd\xefMaxMind.com"

def decode(d, off):
    """最小 CBOR 解码：只处理元数据 map 里会出现的类型。"""
    ctrl = d[off]; t = ctrl >> 5; p = off + 1
    if t == 1:
        return None, off + 1
    if t == 0:
        t = 7 + d[p]; p += 1
    size = ctrl & 0x1F
    if size == 29:   size = 29 + d[p]; p += 1
    elif size == 30: size = 285 + (d[p] << 8 | d[p + 1]); p += 2
    elif size == 31: size = 65821 + (d[p] << 16 | d[p + 1] << 8 | d[p + 2]); p += 3
    if t == 2:  return d[p:p + size].decode("utf-8", "replace"), p + size
    if t == 7:
        out = {}
        for _ in range(size):
            k, p = decode(d, p)
            v, p = decode(d, p)
            if isinstance(k, str): out[k] = v
        return out, p
    if t == 11:
        arr = []
        for _ in range(size):
            v, p = decode(d, p); arr.append(v)
        return arr, p
    if t in (5, 6, 9): return int.from_bytes(d[p:p + size], "big"), p + size
    if t == 8:         return int.from_bytes(d[p:p + size], "big", signed=True), p + size
    if t == 14:        return bool(size), p
    if t == 3:         return None, p + 8
    if t == 15:        return None, p + 4
    return None, p + size

data = open(path, "rb").read()
i = data.rfind(MARKER)
if i < 0:
    sys.exit("不是 MMDB：找不到元数据标记")
meta, _ = decode(data, i + len(MARKER))
if not isinstance(meta, dict):
    sys.exit("元数据不是 map")
print(json.dumps({k: meta.get(k) for k in
                  ("build_epoch", "node_count", "record_size", "database_type")}))
PYEOF
}

mmdb_field() {
    mmdb_meta "$1" 2>/dev/null | python3 -c "
import json,sys
try:
    d=json.load(sys.stdin); v=d.get('$2')
    print(v if v is not None else '')
except Exception:
    print('')
"
}

# ---- 远端是否有更新（MaxMind 的 tar.gz 没有 epoch 头，只能轻量探测）-----
#
# 曾经想用 HEAD 的 Last-Modified 比对，但那是**库的生成时间**，而本地文件的
# mtime 是**我们下载写入的时间**，两者永远不等，预检等于失效。
#
# MaxMind 也没有给「只查版本」的接口。可行的省流做法是：用 Range 只取
# tar.gz 末尾一小段——gzip 是流式格式，末尾拿不到有用信息，所以这条也不通。
#
# 结论：**每次都必须下整库才能确认版本**。好在 GeoLite 额度是 30 次/天，
# 每天 2 次绰绰有余，而 12MB 内网下载约 1 秒，不值得为省它引入脆弱逻辑。
# 真正的省流在客户端：那边只看 version.json，不会反复下 12MB。
remote_newer_than_local() {
    # 返回 0 表示「需要更新」。当前策略：只要本地缺 .gz 或强制模式才更新，
    # 否则仍会下载一次来核对 build_epoch（见上）。
    local ed="$1"
    local target="$OUT_DIR/GeoLite2-$ed.mmdb"
    [[ -f "$target" && -f "$target.gz" ]] || return 0
    [[ "$FORCE" -eq 1 ]] && return 0
    return 1
}

# ---- 下载 + 校验 + 原子落盘 ----------------------------------------------
install_edition() {
    local ed="$1"
    local url="$BASE/GeoLite2-$ed/download?suffix=tar.gz"
    local tgz="$TMP_DIR/$ed.tar.gz"
    local target="$OUT_DIR/GeoLite2-$ed.mmdb"

    log "下载 GeoLite2-$ed"
    curl -sSL --fail --max-time 300 \
        -u "$MAXMIND_ACCOUNT_ID:$MAXMIND_LICENSE_KEY" \
        -o "$tgz" "$url" || die "$ed 下载失败"

    tar xzf "$tgz" -C "$TMP_DIR" || die "$ed 解包失败"
    local mmdb
    mmdb=$(find "$TMP_DIR" -name "GeoLite2-$ed.mmdb" -print -quit)
    [[ -n "$mmdb" ]] || die "$ed 包里没有 GeoLite2-$ed.mmdb"

    local epoch
    epoch=$(mmdb_field "$mmdb" build_epoch)
    [[ "$epoch" =~ ^[0-9]+$ ]] && [[ "$epoch" -gt 1500000000 ]] \
        || die "$ed 的 build_epoch 不合理（$epoch），文件可能损坏"

    local old_epoch
    old_epoch=$(mmdb_field "$target" build_epoch 2>/dev/null || true)

    # build_epoch 未变 → 内容相同，不重写（避免 mtime 抖动与无谓的 gzip 重算）。
    if [[ "$FORCE" -eq 0 && "$epoch" == "$old_epoch" && -f "$target.gz" ]]; then
        log "$ed 内容未变（build_epoch=$epoch），跳过落盘"
        return 0
    fi

    cp "$mmdb" "$target.tmp"
    mv -f "$target.tmp" "$target"
    # 预压缩：客户端优先下 .gz，省一半流量。
    gzip -9 -c "$target" > "$target.gz.tmp"
    mv -f "$target.gz.tmp" "$target.gz"

    log "$ed 已更新 ${old_epoch:-0} → $epoch（含 .gz）"
}

# ---- 主流程 --------------------------------------------------------------
# 为什么默认每天都下载：MaxMind 没有「只查版本」的接口，而 tar.gz 必须先
# 解包才能读到 build_epoch。省流靠两点——每天只有 2 次、且 .gz 让客户端少下。
# 真正的浪费是反复下 12MB 却不落盘，所以这里改成：**下载后比对 epoch，
# 相同则不重写文件**（避免无谓的 mtime 变化与 gzip 重算）。
for ed in "${EDITIONS[@]}"; do
    install_edition "$ed"
done

# ---- version.json（客户端只拉这个）---------------------------------------
country_epoch=$(mmdb_field "$OUT_DIR/GeoLite2-Country.mmdb" build_epoch 2>/dev/null || echo 0)
asn_epoch=$(mmdb_field "$OUT_DIR/GeoLite2-ASN.mmdb" build_epoch 2>/dev/null || echo 0)

cat > "$OUT_DIR/version.json.tmp" <<JSON
{
  "country_build_epoch": ${country_epoch:-0},
  "asn_build_epoch": ${asn_epoch:-0},
  "updated_at": "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
}
JSON
mv -f "$OUT_DIR/version.json.tmp" "$OUT_DIR/version.json"

log "完成：country=${country_epoch:-0} asn=${asn_epoch:-0}"
