#!/usr/bin/env bash
# TrustTunnel H2/H3「受信证书」端到端自检。
#
# 拓扑（默认）：远端 VPS 上起官方 trusttunnel_endpoint，使用真实公网可信证书
# （Let's Encrypt，DNS SAN 与 endpoint hostname 一致）；本机 macOS 用原生
# TrustTunnelDialer 经公网连接：
#   - 正向：skip-cert-verify=false，正确 SNI → 系统信任链 + 主机名校验通过，拿到 204；
#   - 负向：错误 SNI（服务端 allowed_sni 放行，仍出示原证书）→ 客户端必须
#     CERTIFICATE_VERIFY_FAILED，不能因为服务端拒绝 SNI 而「假」通过；
#   - 对照：错误 SNI + skip-cert-verify=true → 能打通，证明负向失败来自证书校验。
# H2（quic=false）与 H3（quic=true）都跑正/负/对照。
#
# 用法：
#   ./scripts/run-trusttunnel-h3-cert-selftest.sh                # 默认 AWS 公网拓扑
#   TT_TOPOLOGY=lan ./scripts/run-trusttunnel-h3-cert-selftest.sh # 10.0.0.2 内网拓扑
#
# 可用 ENV 覆盖（都有默认值）：
#   拓扑/远端：TT_TOPOLOGY=aws|lan
#     TT_REMOTE_HOST TT_REMOTE_USER TT_SSH_KEY TT_SSH_PORT TT_REMOTE_DIR
#   服务端：TT_PORT TT_HOSTNAME TT_WRONG_SNI TT_USERNAME TT_PASSWORD
#   证书：TT_CERT_CHAIN TT_CERT_KEY（本地已有 PEM，直接使用）
#         TT_CERT_SOURCE_HOST（默认从阿里 VPS 只读拷贝 Caddy 的 LE 证书）
#         TT_CERT_SOURCE_DIR
#   endpoint 二进制：TT_ENDPOINT_BIN_LOCAL（本地已有），否则从
#         TT_ENDPOINT_FETCH_HOST/PORT/KEY/PATH（默认 10.0.0.2 上的官方二进制）拉取
#   其它：TT_TARGET_URL TT_TIMEOUT TT_WORK_DIR TT_KEEP_REMOTE=1
#         TT_PROBE_BIN（复用已构建的 ProxyProbe，调试时跳过几分钟的构建）
#
# 注意：10.0.0.2 的系统 DNS 被 fake-IP 劫持（公网域名解析到 198.18.x.x），
# endpoint 自己按域名出网会 502。LAN 拓扑验证时用 IP 字面量目标绕过 DNS，例如：
#   TT_TOPOLOGY=lan TT_TARGET_URL=http://142.250.72.196/generate_204 \
#       ./scripts/run-trusttunnel-h3-cert-selftest.sh
#
# 退出码：0 = 全部 PASS；非 0 = 有 FAIL 或资源缺失（缺证书/缺 ssh/构建失败等）。
# 每次运行自己起 endpoint、自己清理；TT_KEEP_REMOTE=1 时保留远端进程（仅调试）。
set -euo pipefail
cd "$(dirname "$0")/.."

TOPOLOGY="${TT_TOPOLOGY:-aws}"
case "${TOPOLOGY}" in
    aws)
        REMOTE_HOST="${TT_REMOTE_HOST:-54.172.152.193}"
        REMOTE_USER="${TT_REMOTE_USER:-admin}"
        SSH_KEY="${TT_SSH_KEY:-${HOME}/.ssh/Free.pem}"
        SSH_PORT="${TT_SSH_PORT:-22}"
        REMOTE_DIR="${TT_REMOTE_DIR:-/home/admin/sdp-test/tt-public}"
        ;;
    lan)
        REMOTE_HOST="${TT_REMOTE_HOST:-10.0.0.2}"
        REMOTE_USER="${TT_REMOTE_USER:-root}"
        SSH_KEY="${TT_SSH_KEY:-${HOME}/.ssh/id_rsa}"
        SSH_PORT="${TT_SSH_PORT:-22384}"
        REMOTE_DIR="${TT_REMOTE_DIR:-/root/sdp-test/tt-public}"
        ;;
    *)
        echo "错误：TT_TOPOLOGY 只能是 aws 或 lan（当前：${TOPOLOGY}）" >&2
        exit 1
        ;;
esac

PORT="${TT_PORT:-18445}"
HOSTNAME_="${TT_HOSTNAME:-test.663407.xyz}"
WRONG_SNI="${TT_WRONG_SNI:-wrong.663407.xyz}"
USERNAME_="${TT_USERNAME:-u}"
PASSWORD_="${TT_PASSWORD:-p}"
TARGET_URL="${TT_TARGET_URL:-http://www.gstatic.com/generate_204}"
TIMEOUT="${TT_TIMEOUT:-20}"
WORK_DIR="${TT_WORK_DIR:-${PWD}/build/tt-h3-cert}"
KEEP_REMOTE="${TT_KEEP_REMOTE:-0}"

SSH_BASE=(ssh -i "${SSH_KEY}" -p "${SSH_PORT}" -o BatchMode=yes
          -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)
REMOTE="${REMOTE_USER}@${REMOTE_HOST}"

CERT_CHAIN="${TT_CERT_CHAIN:-}"
CERT_KEY="${TT_CERT_KEY:-}"
CERT_SOURCE_HOST="${TT_CERT_SOURCE_HOST:-101.132.140.150}"
CERT_SOURCE_DIR="${TT_CERT_SOURCE_DIR:-/etc/caddy/data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/test.663407.xyz}"
CERT_SOURCE_KEY="${TT_CERT_SOURCE_SSH_KEY:-}"
CERT_SOURCE_PORT="${TT_CERT_SOURCE_SSH_PORT:-22}"

ENDPOINT_BIN="${TT_ENDPOINT_BIN_LOCAL:-}"
ENDPOINT_FETCH_HOST="${TT_ENDPOINT_FETCH_HOST:-10.0.0.2}"
ENDPOINT_FETCH_PORT="${TT_ENDPOINT_FETCH_PORT:-22384}"
ENDPOINT_FETCH_KEY="${TT_ENDPOINT_FETCH_KEY:-${HOME}/.ssh/id_rsa}"
ENDPOINT_FETCH_PATH="${TT_ENDPOINT_FETCH_PATH:-/root/sdp-test/tt-official/trusttunnel_endpoint}"

PROBE="${TT_PROBE_BIN:-${WORK_DIR}/proxyprobe}"
REMOTE_STARTED=0
PASSED=0
FAILED=0
declare -a SUMMARY=()

die() { echo "错误：$*" >&2; exit 1; }
note() { echo "==> $*"; }

remote() { "${SSH_BASE[@]}" "${REMOTE}" "$@"; }

# 等远端端口可连（SSH 侧 ss 断言 + 本机 TCP 连接实测）。
wait_listen() {
    local deadline=$((SECONDS + 30))
    while [ "${SECONDS}" -lt "${deadline}" ]; do
        if remote "ss -tln | grep -q ':${PORT} '" 2>/dev/null; then
            if (exec 3<>/dev/tcp/"${REMOTE_HOST}"/"${PORT}") 2>/dev/null; then
                exec 3>&- 2>/dev/null || true
                return 0
            fi
        fi
        sleep 1
    done
    return 1
}

cleanup_remote() {
    if [ "${REMOTE_STARTED}" != "1" ]; then
        return 0
    fi
    if [ "${KEEP_REMOTE}" = "1" ]; then
        echo "警告：TT_KEEP_REMOTE=1，保留远端 endpoint（${REMOTE}:${REMOTE_DIR}）" >&2
        return 0
    fi
    note "清理远端 endpoint"
    remote "cd '${REMOTE_DIR}' 2>/dev/null || exit 0
            if [ -f endpoint.pid ]; then kill \$(cat endpoint.pid) 2>/dev/null || true; fi
            pkill -f '[t]rusttunnel_endpoint vpn.toml hosts.toml' 2>/dev/null || true
            sleep 1
            rm -f endpoint.pid
            if ss -tln | grep -q ':${PORT} '; then echo 'port-still-listening' ; fi" \
        || echo "警告：远端清理命令失败，请手工确认 ${REMOTE}:${PORT}" >&2
    REMOTE_STARTED=0
}

on_exit() {
    local rc=$?
    cleanup_remote || true
    exit "${rc}"
}
trap on_exit EXIT INT TERM

# ---------------------------------------------------------------------------
# 0. 前置资源
# ---------------------------------------------------------------------------
note "拓扑：${TOPOLOGY}（远端 ${REMOTE}:${PORT}，hostname=${HOSTNAME_}，错误 SNI=${WRONG_SNI}）"
command -v ssh >/dev/null || die "缺少 ssh"
command -v openssl >/dev/null || die "缺少 openssl"
[ -x scripts/run-proxy-probe.sh ] || die "缺少 scripts/run-proxy-probe.sh"
mkdir -p "${WORK_DIR}"

if ! remote true; then
    die "连不上远端 ${REMOTE}（ssh -p ${SSH_PORT} -i ${SSH_KEY}）"
fi

# 证书：优先用 ENV 指定的本地文件，否则从阿里 VPS 的 Caddy 目录只读拷一份缓存。
if [ -z "${CERT_CHAIN}" ] || [ -z "${CERT_KEY}" ]; then
    CERT_CHAIN="${WORK_DIR}/fullchain.pem"
    CERT_KEY="${WORK_DIR}/privkey.pem"
    if [ ! -s "${CERT_CHAIN}" ] || [ ! -s "${CERT_KEY}" ]; then
        note "从 ${CERT_SOURCE_HOST} 只读拷贝 LE 证书（${CERT_SOURCE_DIR}）"
        CERT_SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10
                  -o StrictHostKeyChecking=accept-new -p "${CERT_SOURCE_PORT}")
        if [ -n "${CERT_SOURCE_KEY}" ]; then
            CERT_SSH+=(-i "${CERT_SOURCE_KEY}")
        fi
        cert_src=("${CERT_SSH[@]}" "root@${CERT_SOURCE_HOST}")
        if ! "${cert_src[@]}" "cat '${CERT_SOURCE_DIR}/${HOSTNAME_}.crt'" > "${CERT_CHAIN}" 2>/dev/null; then
            rm -f "${CERT_CHAIN}"
            die "拿不到证书：${CERT_SOURCE_HOST}:${CERT_SOURCE_DIR}/${HOSTNAME_}.crt（可用 TT_CERT_CHAIN/TT_CERT_KEY 指定本地 PEM）"
        fi
        if ! "${cert_src[@]}" "cat '${CERT_SOURCE_DIR}/${HOSTNAME_}.key'" > "${CERT_KEY}" 2>/dev/null; then
            rm -f "${CERT_KEY}"
            die "拿不到私钥：${CERT_SOURCE_HOST}:${CERT_SOURCE_DIR}/${HOSTNAME_}.key（可用 TT_CERT_CHAIN/TT_CERT_KEY 指定本地 PEM）"
        fi
    fi
fi
[ -s "${CERT_CHAIN}" ] || die "证书不存在或为空：${CERT_CHAIN}"
[ -s "${CERT_KEY}" ] || die "私钥不存在或为空：${CERT_KEY}"
CERT_COUNT=$(grep -c 'BEGIN CERTIFICATE' "${CERT_CHAIN}" || true)
[ "${CERT_COUNT:-0}" -ge 1 ] || die "证书文件里没有 PEM 证书：${CERT_CHAIN}"
openssl x509 -in "${CERT_CHAIN}" -noout -checkhost "${HOSTNAME_}" >/dev/null 2>&1 \
    || die "证书的 SAN 不匹配 hostname=${HOSTNAME_}（${CERT_CHAIN}）"
CERT_SUBJECT=$(openssl x509 -in "${CERT_CHAIN}" -noout -subject -issuer 2>/dev/null | tr '\n' ' ')
echo "    证书：${CERT_SUBJECT}（${CERT_COUNT} 张 PEM）"

# endpoint 官方二进制（远端没有就上传；本地缓存缺失时从测试机拉）。
if [ -z "${ENDPOINT_BIN}" ]; then
    ENDPOINT_BIN="${WORK_DIR}/trusttunnel_endpoint"
    if [ ! -s "${ENDPOINT_BIN}" ]; then
        note "拉取官方 trusttunnel_endpoint（${ENDPOINT_FETCH_HOST}:${ENDPOINT_FETCH_PATH}）"
        fetch_ssh=(ssh -i "${ENDPOINT_FETCH_KEY}" -p "${ENDPOINT_FETCH_PORT}" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)
        if ! "${fetch_ssh[@]}" "root@${ENDPOINT_FETCH_HOST}" "cat '${ENDPOINT_FETCH_PATH}'" > "${ENDPOINT_BIN}" 2>"${WORK_DIR}/fetch-endpoint.log"; then
            rm -f "${ENDPOINT_BIN}"
            cat "${WORK_DIR}/fetch-endpoint.log" >&2 || true
            die "拿不到 trusttunnel_endpoint（可用 TT_ENDPOINT_BIN_LOCAL 指定本地二进制）"
        fi
        chmod +x "${ENDPOINT_BIN}"
    fi
fi
[ -s "${ENDPOINT_BIN}" ] || die "endpoint 二进制不存在：${ENDPOINT_BIN}"
chmod +x "${ENDPOINT_BIN}"
LOCAL_SHA=$(shasum -a 256 "${ENDPOINT_BIN}" | awk '{print $1}')

# ---------------------------------------------------------------------------
# 1. 构建本机 ProxyProbe（真实 DialerRegistry + TrustTunnelDialer）
# ---------------------------------------------------------------------------
if [ -n "${TT_PROBE_BIN:-}" ]; then
    note "使用已有 ProxyProbe：${PROBE}"
else
    note "构建 ProxyProbe"
    PROBE_OUT="${WORK_DIR}/probe-build.log"
    # run-proxy-probe.sh 构建后会直接拨号；这里给一个必然被拒的本地端口，
    # 构建成功的标志是它已经跑到拨号阶段并打印 FAIL（编译失败则日志里是 error:）。
    if ! OUT="${PROBE}" ./scripts/run-proxy-probe.sh --type trusttunnel \
            --server 127.0.0.1 --port 1 --url http://127.0.0.1:1/ --timeout 3 \
            > "${PROBE_OUT}" 2>&1; then
        :
    fi
    if ! grep -q '^FAIL ' "${PROBE_OUT}"; then
        echo "----- 构建日志尾部 -----" >&2
        tail -20 "${PROBE_OUT}" >&2
        die "ProxyProbe 构建失败（见 ${PROBE_OUT}）"
    fi
fi
[ -x "${PROBE}" ] || die "ProxyProbe 不存在或不可执行：${PROBE}"

# ---------------------------------------------------------------------------
# 2. 远端准备 + 起 endpoint
# ---------------------------------------------------------------------------
note "准备远端目录 ${REMOTE_DIR}"
remote "mkdir -p '${REMOTE_DIR}/certs'"
remote "cat > '${REMOTE_DIR}/certs/fullchain.pem'" < "${CERT_CHAIN}"
remote "cat > '${REMOTE_DIR}/certs/privkey.pem'" < "${CERT_KEY}"

REMOTE_SHA=$(remote "sha256sum '${REMOTE_DIR}/trusttunnel_endpoint' 2>/dev/null | awk '{print \$1}'" || true)
if [ "${REMOTE_SHA}" != "${LOCAL_SHA}" ]; then
    note "上传 endpoint 二进制（${LOCAL_SHA}）"
    remote "cat > '${REMOTE_DIR}/trusttunnel_endpoint'" < "${ENDPOINT_BIN}"
    remote "chmod +x '${REMOTE_DIR}/trusttunnel_endpoint'"
else
    echo "    远端二进制已是最新"
fi

remote "cat > '${REMOTE_DIR}/credentials.toml'" <<EOF
[[client]]
username = "${USERNAME_}"
password = "${PASSWORD_}"
EOF
remote "cat > '${REMOTE_DIR}/rules.toml'" <<'EOF'
# 自检用：无规则 = 默认放行全部连接。
EOF
# vpn.toml 用最小可用配置：TCP(H2) + UDP(QUIC) 双 listener。
remote "cat > '${REMOTE_DIR}/vpn.toml'" <<EOF
listen_address = "0.0.0.0:${PORT}"
credentials_file = "credentials.toml"
rules_file = "rules.toml"

[forward_protocol.direct]

[listen_protocols.http2]

[listen_protocols.quic]
EOF
# allowed_sni 放行错误 SNI：负向用例的失败必须来自客户端证书校验，
# 而不是服务端直接拒绝未知 SNI。
remote "cat > '${REMOTE_DIR}/hosts.toml'" <<EOF
[[main_hosts]]
hostname = "${HOSTNAME_}"
cert_chain_path = "certs/fullchain.pem"
private_key_path = "certs/privkey.pem"
allowed_sni = ["${WRONG_SNI}"]
EOF

[ "${KEEP_REMOTE}" = "1" ] || remote "pkill -f '[t]rusttunnel_endpoint vpn.toml hosts.toml' 2>/dev/null || true"
if remote "ss -tln | grep -q ':${PORT} ' || ss -uln | grep -q ':${PORT} '"; then
    die "远端端口 ${PORT} 已被占用（不是本脚本起的），拒绝继续"
fi

note "启动远端 endpoint"
# 用 ; 分隔，保证 $! 就是 trusttunnel_endpoint（setsid 后同一 pid）而不是子 shell。
remote "cd '${REMOTE_DIR}'; : > endpoint.log; setsid ./[t]rusttunnel_endpoint vpn.toml hosts.toml </dev/null >>endpoint.log 2>&1 & echo \$! > endpoint.pid; echo started" \
    > /dev/null 2>&1 || true
REMOTE_STARTED=1
if ! wait_listen; then
    echo "----- 远端 endpoint.log -----" >&2
    remote "tail -20 '${REMOTE_DIR}/endpoint.log'" >&2 || true
    die "远端 endpoint 没有在 ${REMOTE_HOST}:${PORT} 上监听"
fi
echo "    endpoint 已监听 ${REMOTE_HOST}:${PORT}"

# ---------------------------------------------------------------------------
# 3. 用例
# ---------------------------------------------------------------------------
run_case() {
    local name="$1"; shift
    local expect="$1"; shift   # ok | cert-fail
    local log="${WORK_DIR}/${name}.log"
    local rc=0
    "${PROBE}" --type trusttunnel --server "${REMOTE_HOST}" --port "${PORT}" \
        --username "${USERNAME_}" --password "${PASSWORD_}" \
        --url "${TARGET_URL}" --timeout "${TIMEOUT}" "$@" > "${log}" 2>&1 || rc=$?
    local evidence
    evidence=$(grep -E '^OK |^FAIL |CERTIFICATE_VERIFY_FAILED|first-byte' "${log}" | head -3 | tr '\n' '|')
    if [ "${expect}" = "ok" ]; then
        if [ "${rc}" -eq 0 ] && grep -q 'HTTP/1\.[0-9] 204' "${log}"; then
            PASSED=$((PASSED + 1)); SUMMARY+=("PASS  ${name}  HTTP 204")
            echo "    PASS  ${name}：$(grep -E '^OK ' "${log}" | head -1)"
        else
            FAILED=$((FAILED + 1)); SUMMARY+=("FAIL  ${name}  rc=${rc}  ${evidence}")
            echo "    FAIL  ${name}（期望 204，实际 rc=${rc}）"
            sed -n '1,6p' "${log}" | sed 's/^/          /'
        fi
    else
        if [ "${rc}" -ne 0 ] && grep -q 'CERTIFICATE_VERIFY_FAILED' "${log}"; then
            PASSED=$((PASSED + 1)); SUMMARY+=("PASS  ${name}  CERTIFICATE_VERIFY_FAILED")
            echo "    PASS  ${name}：$(grep -m1 'CERTIFICATE_VERIFY_FAILED' "${log}")"
        else
            FAILED=$((FAILED + 1)); SUMMARY+=("FAIL  ${name}  rc=${rc}  ${evidence}")
            echo "    FAIL  ${name}（期望证书校验失败，实际 rc=${rc}）"
            sed -n '1,6p' "${log}" | sed 's/^/          /'
        fi
    fi
}

note "H3 正向（quic=true、skip-cert-verify=false、SNI=${HOSTNAME_}）"
run_case h3-positive ok --quic true --sni "${HOSTNAME_}" --skip-cert-verify false

note "H3 负向（quic=true、skip-cert-verify=false、SNI=${WRONG_SNI} 必须校验失败）"
run_case h3-negative-sni cert-fail --quic true --sni "${WRONG_SNI}" --skip-cert-verify false

note "H3 对照（quic=true、skip-cert-verify=true、SNI=${WRONG_SNI} 能通）"
run_case h3-skip-control ok --quic true --sni "${WRONG_SNI}" --skip-cert-verify true

note "H2 正向（quic=false、skip-cert-verify=false、SNI=${HOSTNAME_}）"
run_case h2-positive ok --quic false --sni "${HOSTNAME_}" --skip-cert-verify false

note "H2 负向（quic=false、skip-cert-verify=false、SNI=${WRONG_SNI} 必须校验失败）"
run_case h2-negative-sni cert-fail --quic false --sni "${WRONG_SNI}" --skip-cert-verify false

note "H2 对照（quic=false、skip-cert-verify=true、SNI=${WRONG_SNI} 能通）"
run_case h2-skip-control ok --quic false --sni "${WRONG_SNI}" --skip-cert-verify true

# ---------------------------------------------------------------------------
# 4. 汇总
# ---------------------------------------------------------------------------
cleanup_remote
echo
echo "===== TrustTunnel 受信证书 E2E 汇总（${TOPOLOGY} / ${REMOTE_HOST}:${PORT}）====="
printf '%s\n' "${SUMMARY[@]}"
echo "PASS=${PASSED} FAIL=${FAILED}"
if [ "${FAILED}" -ne 0 ]; then
    die "有用例失败（日志在 ${WORK_DIR}）"
fi
echo "全部 PASS"
