#!/bin/bash
# TrustTunnel `ech-opts`（H2/H3）与 `client-fingerprint: chrome`（H2）真实 E2E。
#
# 拓扑（全部 127.0.0.1，动态端口）：
#   python TCP echo                          ← CONNECT 目标端
#   mihomo trusttunnel inbound + ech-key     ← ECH 服务端（h2/h3 同端口 tcp+udp）
#   mihomo trusttunnel inbound（无 ech-key） ← 负向：服务端不支持 ECH
#   ← 本仓库生产 TrustTunnelDialer（H2：HTTP2Client + BoringTLS/RealityTLS；
#     H3：SwiftQUIC + QUICTLSBridge）
#
# 覆盖：
#   ECH H2/H3 正向：ech-opts.config ↔ mihomo ech-key，ECH_ACCEPTED=1 + 1200/8192B 回显；
#   ECH H2/H3 对照：同一服务端客户端不开 ECH 能连；
#   ECH H2/H3 负向：错误 ECHConfigList / 服务端未配 ech-key → 有界失败（≤25s）；
#   ECH 配置错误：enable 缺 config / 非法 base64 / query-server-name / 未知字段
#                 / H3+fingerprint / H2 chrome+ECH 叠加 → 注册期明确拒绝；
#   chrome H2：ClientHello 抓包 vs uTLS 参考逐字段 + JA3 + 归一化逐字节；
#              真实 mihomo trusttunnel E2E；H3 + chrome 注册期拒绝；其它指纹拒绝；
#   默认路径：无 ech/fingerprint 的 H2/H3 真实 E2E + ClientHello 不含 chrome 形态
#             的 ECH GREASE 扩展（默认仍走 HTTP2TLSStream，适配器纯转发）。
#
# 依赖：build/servers/mihomo/mihomo、swiftc、clang++、python3、openssl、go（module
# cache 里有 metacubex/utls，GOPROXY=off 可构建）。缺依赖明确非 0 退出。
# 可重复跑；端口/证书/ECH key 每轮重新生成。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="${PWD}"
D="${ROOT}/build/trusttunnel-ech"
FW="${SELFTEST_TRANSPORT_FW}/SDPTransport.framework"
FWDIR="${SELFTEST_TRANSPORT_FW}"
MIHOMO="${MIHOMO:-${ROOT}/build/servers/mihomo/mihomo}"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
GO="${GO:-go}"
BIN="${TT_ECH_SELFTEST_BIN:-${D}/tt-ech-probe}"
SKIP_BUILD=0
if [ -n "${TT_ECH_SELFTEST_BIN:-}" ]; then SKIP_BUILD=1; fi

mkdir -p "${D}"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "${pid}" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT

fail() { echo ""; echo "FAIL $*"; exit 1; }
info() { echo ""; echo "==> $*"; }

free_port() {
    "${PY}" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

wait_for_log() {
    local file="$1" pattern="$2" label="$3" i
    for i in $(seq 1 400); do
        if grep -Eq "${pattern}" "${file}" 2>/dev/null; then return 0; fi
        sleep 0.05
    done
    echo "服务端启动失败：${label}"
    cat "${file}" 2>/dev/null || true
    exit 1
}

run_case() {
    # run_case <label> <expect: pass|fail> <match> <env...>
    local label="$1" expect="$2" match="$3"; shift 3
    local log="${D}/probe-$(echo "${label}" | tr ' /:（）' '______').log"
    echo ""
    echo "--- ${label} ---"
    local rc=0
    env "$@" "${BIN}" > "${log}" 2>&1 || rc=$?
    cat "${log}"
    if [ "${expect}" = "pass" ]; then
        [ "${rc}" -eq 0 ] || fail "${label}：probe 退出码 ${rc}"
        if [ -n "${match}" ] && ! grep -Fq "${match}" "${log}"; then
            fail "${label}：输出里没有「${match}」"
        fi
        echo "PASS ${label}"
        return 0
    fi
    # expect=fail：probe 内部已断言失败语义，退出码应为 0（它把「预期失败」当成功）
    [ "${rc}" -eq 0 ] || fail "${label}：probe 退出码 ${rc}（预期失败但探针自身失败）"
    if [ -n "${match}" ] && ! grep -Fq "${match}" "${log}"; then
        fail "${label}：输出里没有「${match}」"
    fi
    echo "PASS ${label}"
}

# ── 依赖检查 ─────────────────────────────────────────────────────────
info "依赖检查"
[ -x "${MIHOMO}" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"
[ -f "${FW}/SDPTransport" ] || fail "缺少 SDPTransport：${FW}"
command -v "${PY}" >/dev/null 2>&1 || fail "缺少 python3"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "${OPENSSL}" >/dev/null 2>&1 || fail "缺少 openssl"
command -v "${GO}" >/dev/null 2>&1 || fail "缺少 go"

WORK="${D}/work"
rm -rf "${WORK}"
mkdir -p "${WORK}/certs" "${WORK}/mihomo-home"

# ── 证书 + ECH keypair ───────────────────────────────────────────────
info "生成自签证书与 ECH keypair（mihomo generate ech-keypair）"
"${OPENSSL}" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "${WORK}/mihomo-home/tls.key" -out "${WORK}/mihomo-home/tls.crt" -days 2 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    >/dev/null 2>&1 || fail "自签证书生成失败"

make_keypair() {
    local dir="$1" public_name="$2"
    mkdir -p "${dir}"
    "${MIHOMO}" generate ech-keypair "${public_name}" > "${dir}/keypair.txt" 2>&1 \
        || fail "mihomo generate ech-keypair 失败：${public_name}"
    (
        cd "${dir}"
        "${PY}" - <<'PYKEY'
import pathlib, re
text = pathlib.Path("keypair.txt").read_text()
cfg = re.search(r'^Config: (.*)$', text, re.M)
if cfg is None:
    raise SystemExit("ech-keypair 输出里没有 Config")
key = text.split("Key: ", 1)[1].rstrip() + "\n"
pathlib.Path("config.b64").write_text(cfg.group(1).strip())
pathlib.Path("ech.pem").write_text(key)
PYKEY
    )
    [ -s "${dir}/config.b64" ] || fail "ECHConfigList 为空：${dir}"
    [ -s "${dir}/ech.pem" ] || fail "ECH key PEM 为空：${dir}"
}

ECH_DIR="${WORK}/ech"
WRONG_DIR="${WORK}/ech-wrong"
make_keypair "${ECH_DIR}" "trusttunnel-public.example"
make_keypair "${WRONG_DIR}" "wrong-public.example"
ECH_CONFIG=$(cat "${ECH_DIR}/config.b64")
WRONG_CONFIG=$(cat "${WRONG_DIR}/config.b64")

indent_pem() { sed 's/^/      /' "$1"; }

# ── echo 目标服务 ────────────────────────────────────────────────────
ECHO_PORT=$(free_port)
info "启动 TCP echo（127.0.0.1:${ECHO_PORT}）"
cat > "${WORK}/echo.py" <<'PY'
import socket, sys, threading
port = int(sys.argv[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(64)
print("ready", flush=True)
def pump(c):
    try:
        while True:
            d = c.recv(65536)
            if not d: break
            c.sendall(d)
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=pump, args=(c,), daemon=True).start()
PY
"${PY}" "${WORK}/echo.py" "${ECHO_PORT}" > "${WORK}/echo.log" 2>&1 &
PIDS+=($!)
wait_for_log "${WORK}/echo.log" "ready" "echo"

# ── mihomo trusttunnel inbound ───────────────────────────────────────
info "启动 mihomo trusttunnel inbound（ECH / 无 ECH，tcp+udp 同端口）"
ECH_PORT_LISTEN=$(free_port)
NOECH_PORT=$(free_port)
[ "${ECH_PORT_LISTEN}" != "${NOECH_PORT}" ] || fail "端口冲突，重跑"
CONFIG="${WORK}/mihomo.yaml"
{
    cat <<EOF
mode: direct
log-level: debug
listeners:
  - name: tt-ech
    type: trusttunnel
    listen: 127.0.0.1
    port: ${ECH_PORT_LISTEN}
    users:
      - username: u
        password: p
    certificate: ${WORK}/mihomo-home/tls.crt
    private-key: ${WORK}/mihomo-home/tls.key
    network: [tcp, udp]
    ech-key: |
$(indent_pem "${ECH_DIR}/ech.pem")

  - name: tt-noech
    type: trusttunnel
    listen: 127.0.0.1
    port: ${NOECH_PORT}
    users:
      - username: u
        password: p
    certificate: ${WORK}/mihomo-home/tls.crt
    private-key: ${WORK}/mihomo-home/tls.key
    network: [tcp, udp]
EOF
} > "${CONFIG}"
"${MIHOMO}" -d "${WORK}/mihomo-home" -f "${CONFIG}" > "${WORK}/mihomo.log" 2>&1 &
MIHOMO_PID=$!
PIDS+=($!)
wait_for_log "${WORK}/mihomo.log" "TrustTunnel\[tt-ech\] proxy listening" "mihomo tt-ech"
wait_for_log "${WORK}/mihomo.log" "TrustTunnel\[tt-noech\] proxy listening" "mihomo tt-noech"
echo "  mihomo 两个 trusttunnel listener 就绪（ECH 端口 ${ECH_PORT_LISTEN}，无 ECH 端口 ${NOECH_PORT}）"

# ── 构建探针（生产 TrustTunnelDialer 全栈 + BORING_TLS + QUIC/Reality）──
if [ "${SKIP_BUILD}" = "1" ]; then
    info "使用已有探针（TT_ECH_SELFTEST_BIN）"
    [ -x "${BIN}" ] || fail "TT_ECH_SELFTEST_BIN 不存在或不可执行：${BIN}"
else
info "编译 TrustTunnel ECH 探针（生产拨号器全栈，-D BORING_TLS）"
retry_build() {
    local attempt=1
    while true; do
        if "$@"; then return 0; fi
        if [ "${attempt}" -ge 3 ]; then return 1; fi
        echo "  编译失败（可能有并发修改），重试 ${attempt}/3"
        attempt=$((attempt + 1))
        sleep 1
    done
}
OBJ="${D}/obj"
mkdir -p "${OBJ}"
OBJS=()
for mm in ne/Proxy/Core/BoringTLS.mm ne/Proxy/Reality/RealityTLS.mm \
          ne/Proxy/SwiftQUIC/QUICTLSBridge.mm ne/Proxy/HTTP2/HTTP2TLS.mm \
          ne/Proxy/Hysteria/HysteriaQUICC.mm ne/Proxy/MASQUE/MASQUEC.mm \
          ne/Proxy/SSH/SSHClient.mm ne/Merged/OpenVPNTLS.mm; do
    obj="${OBJ}/$(basename "${mm}" .mm).o"
    retry_build clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 -D BORING_TLS \
        "${SELFTEST_INCLUDES[@]}" \
        -I "${FWDIR}/SDPTransport.framework/Headers" \
        -IVendor/libssh2/include -c "${mm}" -o "${obj}" \
        || fail "编译 ${mm} 失败"
    OBJS+=("${obj}")
done
retry_build swiftc -O -swift-version 5 -D BORING_TLS \
    ${PROXY_SOURCES} \
    "${SELFTEST_NE_SOURCES[@]}" \
    Tools/MITMRuntimeTestStub.swift \
    ne/MITM/NWBridge.swift \
    ne/Capture/PcapRecorder.swift \
    "${OBJS[@]}" \
    Tools/TrustTunnelECHSelfTest/main.swift \
    -import-objc-header ne/bridge.h \
    -F "${FWDIR}" -framework SDPTransport \
    -F "${SELFTEST_TSBRIDGE_FW}" -framework Tsbridge \
    Vendor/libssh2/lib/libssh2.a \
    -L third_party/hev/lib -lhev-socks5-tunnel -lhev-task-system -llwip -lyaml -lresolv \
    -lc++ \
    -Xlinker -rpath -Xlinker "${FWDIR}" \
    -Xlinker -rpath -Xlinker "${SELFTEST_TSBRIDGE_FW}" \
    -o "${BIN}" || fail "TrustTunnel ECH 探针编译失败"
echo "  探针：${BIN}"
fi

# 公共环境
COMMON=(TTECH_SERVER=127.0.0.1 TTECH_SNI=localhost TTECH_USER=u TTECH_PASS=p
        TTECH_TARGET_HOST=127.0.0.1 TTECH_TARGET_PORT="${ECHO_PORT}"
        TTECH_TIMEOUT=25)

# ── ECH H2/H3 正向 ──────────────────────────────────────────────────
info "ECH 正向：客户端 ech-opts.config ↔ mihomo ech-key（H2）"
run_case "H2 ECH 正向（1200/8192B）" pass "ECH_ACCEPTED=1" \
    "${COMMON[@]}" TTECH_MODE=echo TTECH_QUIC=0 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_ECH=config TTECH_ECH_CONFIG="${ECH_CONFIG}" \
    TTECH_SIZES=1200,8192 TTECH_EXPECT_ECH=1

info "ECH 正向：客户端 ech-opts.config ↔ mihomo ech-key（H3）"
run_case "H3 ECH 正向（1200/8192B）" pass "ECH_ACCEPTED=1" \
    "${COMMON[@]}" TTECH_MODE=echo TTECH_QUIC=1 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_ECH=config TTECH_ECH_CONFIG="${ECH_CONFIG}" \
    TTECH_SIZES=1200,8192 TTECH_EXPECT_ECH=1

info "ECH enable=false：带 config 也不开 ECH（mihomo 语义），连接成功且无 ECH_ACCEPTED"
run_case "H2 ECH enable=false（不启用）" pass "RESULT PASS" \
    "${COMMON[@]}" TTECH_MODE=echo TTECH_QUIC=0 TTECH_PORT="$ECH_PORT_LISTEN" \
    TTECH_ECH=disabled TTECH_ECH_CONFIG="$ECH_CONFIG" TTECH_SIZES=1200
run_case "H3 ECH enable=false（不启用）" pass "RESULT PASS" \
    "${COMMON[@]}" TTECH_MODE=echo TTECH_QUIC=1 TTECH_PORT="$ECH_PORT_LISTEN" \
    TTECH_ECH=disabled TTECH_ECH_CONFIG="$ECH_CONFIG" TTECH_SIZES=1200

# ── ECH 对照：客户端不开 ECH ────────────────────────────────────────
info "ECH 对照：服务端支持 ECH，客户端不开 ECH 仍能连（H2/H3）"
run_case "H2 对照（客户端不开 ECH）" pass "RESULT PASS" \
    "${COMMON[@]}" TTECH_MODE=echo TTECH_QUIC=0 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_ECH=none TTECH_SIZES=1200
run_case "H3 对照（客户端不开 ECH）" pass "RESULT PASS" \
    "${COMMON[@]}" TTECH_MODE=echo TTECH_QUIC=1 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_ECH=none TTECH_SIZES=1200

# ── ECH 负向：错误 config / 服务端未配 ech-key ──────────────────────
info "ECH 负向：错误 ECHConfigList（X25519 不匹配）必须明确失败（H2/H3）"
run_case "H2 ECH 错误 config（有界失败）" fail "ECH_REJECTED" \
    "${COMMON[@]}" TTECH_MODE=fail TTECH_QUIC=0 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_ECH=config TTECH_ECH_CONFIG="${WRONG_CONFIG}" \
    TTECH_FAIL_MATCH=ECH_REJECTED TTECH_TIMEOUT=25
run_case "H3 ECH 错误 config（有界失败）" fail "ECH_REJECTED" \
    "${COMMON[@]}" TTECH_MODE=fail TTECH_QUIC=1 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_ECH=config TTECH_ECH_CONFIG="${WRONG_CONFIG}" \
    TTECH_FAIL_MATCH=ECH_REJECTED TTECH_TIMEOUT=25

info "ECH 负向：服务端未配 ech-key，客户端开 ECH 必须明确失败（H2/H3）"
run_case "H2 ECH 打到无 ech-key 服务端" fail "ECH_REJECTED" \
    "${COMMON[@]}" TTECH_MODE=fail TTECH_QUIC=0 TTECH_PORT="${NOECH_PORT}" \
    TTECH_ECH=config TTECH_ECH_CONFIG="${ECH_CONFIG}" \
    TTECH_FAIL_MATCH=ECH_REJECTED TTECH_TIMEOUT=25
run_case "H3 ECH 打到无 ech-key 服务端" fail "ECH_REJECTED" \
    "${COMMON[@]}" TTECH_MODE=fail TTECH_QUIC=1 TTECH_PORT="${NOECH_PORT}" \
    TTECH_ECH=config TTECH_ECH_CONFIG="${ECH_CONFIG}" \
    TTECH_FAIL_MATCH=ECH_REJECTED TTECH_TIMEOUT=25

# ── ECH 配置错误：注册期明确拒绝 ────────────────────────────────────
info "ECH 配置错误（注册期拒绝）"
run_case "ECH enable=true 缺 config" fail "需要 ech-opts.config" \
    "${COMMON[@]}" TTECH_MODE=config-reject TTECH_QUIC=0 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_ECH=no-config TTECH_FAIL_MATCH="需要 ech-opts.config"
run_case "ECH 非法 base64" fail "不是合法 base64" \
    "${COMMON[@]}" TTECH_MODE=config-reject TTECH_QUIC=0 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_ECH=bad-base64 TTECH_FAIL_MATCH="不是合法 base64"
run_case "ECH query-server-name 未实现" fail "query-server-name" \
    "${COMMON[@]}" TTECH_MODE=config-reject TTECH_QUIC=0 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_ECH=query-server-name TTECH_ECH_CONFIG="${ECH_CONFIG}" \
    TTECH_FAIL_MATCH="query-server-name"
run_case "ECH 未知字段" fail "不支持字段" \
    "${COMMON[@]}" TTECH_MODE=config-reject TTECH_QUIC=0 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_ECH=unknown-field TTECH_ECH_CONFIG="${ECH_CONFIG}" \
    TTECH_FAIL_MATCH="不支持字段"

# ── H3 的 client-fingerprint 明确拒绝；其它指纹/组合拒绝 ─────────────
info "client-fingerprint 拒绝矩阵（注册期）"
run_case "H3 + client-fingerprint=chrome 拒绝" fail "QUIC ClientHello" \
    "${COMMON[@]}" TTECH_MODE=config-reject TTECH_QUIC=1 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_FINGERPRINT=chrome TTECH_FAIL_MATCH="QUIC ClientHello"
run_case "H2 + client-fingerprint=firefox 拒绝" fail "只支持 chrome" \
    "${COMMON[@]}" TTECH_MODE=config-reject TTECH_QUIC=0 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_FINGERPRINT=firefox TTECH_FAIL_MATCH="只支持 chrome"
run_case "H2 chrome + ECH 叠加拒绝" fail "不能与 ech-opts 叠加" \
    "${COMMON[@]}" TTECH_MODE=config-reject TTECH_QUIC=0 TTECH_PORT="${ECH_PORT_LISTEN}" \
    TTECH_FINGERPRINT=chrome TTECH_ECH=config TTECH_ECH_CONFIG="${ECH_CONFIG}" \
    TTECH_FAIL_MATCH="不能与 ech-opts 叠加"

run_case "H2 chrome + mTLS 拒绝" fail "不能与 certificate 叠加" \
    "${COMMON[@]}" TTECH_MODE=config-reject TTECH_QUIC=0 TTECH_PORT="$ECH_PORT_LISTEN" \
    TTECH_FINGERPRINT=chrome TTECH_CERT="-----BEGIN CERTIFICATE-----dummy" \
    TTECH_FAIL_MATCH="不能与 certificate 叠加"
run_case "H2 chrome + 证书 pinning 拒绝" fail "不能与 fingerprint 叠加" \
    "${COMMON[@]}" TTECH_MODE=config-reject TTECH_QUIC=0 TTECH_PORT="$ECH_PORT_LISTEN" \
    TTECH_FINGERPRINT=chrome TTECH_CERT_FINGERPRINT="0123" \
    TTECH_FAIL_MATCH="不能与 fingerprint 叠加"
run_case "H2 chrome + name-cert-verify 拒绝" fail "不能与 name-cert-verify 叠加" \
    "${COMMON[@]}" TTECH_MODE=config-reject TTECH_QUIC=0 TTECH_PORT="$ECH_PORT_LISTEN" \
    TTECH_FINGERPRINT=chrome TTECH_NAME_CERT_VERIFY="example.com" \
    TTECH_FAIL_MATCH="不能与 name-cert-verify 叠加"

# ── chrome 指纹：ClientHello 抓包 + 与 uTLS 参考对比 ─────────────────
info "编译 uTLS Chrome 参考（metacubex/utls，GOPROXY=off）"
(
    cd Tools/ClientFingerprintReference
    env GOPROXY=off GOSUMDB=off GOFLAGS=-mod=mod "${GO}" build -o "${D}/cf-reference" .
) || fail "uTLS 参考编译失败（module cache 需要 metacubex/utls）"
CF_SNI="localhost"
"${D}/cf-reference" "${CF_SNI}" > "${D}/reference.json" || fail "uTLS 参考生成失败"

cat > "${D}/capture_server.py" <<'PYCAP'
import socket, sys
port, outpath = int(sys.argv[1]), sys.argv[2]
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(2)
print("READY", flush=True)
for _ in range(2):
    conn, _ = srv.accept()
    conn.settimeout(5)
    try:
        header = b""
        while len(header) < 5:
            chunk = conn.recv(5 - len(header))
            if not chunk: break
            header += chunk
        body = b""
        if len(header) == 5:
            length = int.from_bytes(header[3:5], "big")
            while len(body) < length:
                chunk = conn.recv(length - len(body))
                if not chunk: break
                body += chunk
        with open(outpath, "a") as fh:
            fh.write((header + body).hex() + "\n")
    finally:
        try:
            conn.sendall(bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]))
        except OSError:
            pass
        conn.close()
srv.close()
PYCAP

capture_clienthello() {
    # capture_clienthello <label> <out.hex> <env...>
    local label="$1" out="$2"; shift 2
    local cap_port cap_log
    cap_port=$(free_port)
    cap_log="${D}/capture-${label}.log"
    rm -f "${out}"
    "${PY}" "${D}/capture_server.py" "${cap_port}" "${out}" > "${cap_log}" 2>&1 &
    local cap_pid=$!
    PIDS+=("${cap_pid}")
    wait_for_log "${cap_log}" READY "ClientHello 抓包（${label}）"
    run_case "抓取 ${label} ClientHello" pass "RESULT PASS" \
        "${COMMON[@]}" TTECH_MODE=capture TTECH_QUIC=0 TTECH_PORT="${cap_port}" \
        TTECH_TARGET_HOST=127.0.0.1 TTECH_TARGET_PORT="${cap_port}" "$@"
    kill "${cap_pid}" 2>/dev/null || true
    for _ in $(seq 1 100); do [ -s "${out}" ] && break; sleep 0.05; done
    [ -s "${out}" ] || fail "没有抓到 ${label} 的 ClientHello"
    echo "  ${label}：抓到 $(($(wc -c < "${out}") / 2)) 字节 TLS 记录"
}

info "抓取 chrome H2 的 ClientHello 并与 uTLS 参考逐字段对比"
capture_clienthello chrome "${D}/chrome.hex" \
    TTECH_FINGERPRINT=chrome TTECH_SIZES=1200
"${PY}" Tools/client_fingerprint_compare.py \
    --ours "${D}/chrome.hex" --reference "${D}/reference.json" \
    --sni "${CF_SNI}" --report "${D}/chrome-compare.log" \
    || fail "chrome ClientHello 与 uTLS 参考对比失败"
echo "PASS chrome ClientHello 与 uTLS 参考（JA3/扩展/归一化逐字节）"

info "默认路径（无 fingerprint）ClientHello：不含 chrome 形态的 ECH GREASE 扩展"
capture_clienthello default "${D}/default.hex" TTECH_SIZES=1200
"${PY}" - "${D}/default.hex" "${D}/chrome.hex" <<'PYDEF' || fail "默认/ chrome ClientHello 区分断言失败"
import sys
default_hex = open(sys.argv[1]).read().strip()
chrome_hex = open(sys.argv[2]).read().strip()
def has_ech_grease(hexstr):
    data = bytes.fromhex(hexstr)
    # TLS record -> handshake -> client hello
    if len(data) < 5 + 4: return False
    body = data[5:]
    if body[0] != 0x01: return False
    hello = body[4:]
    p = 2 + 32
    sid_len = hello[p]; p += 1 + sid_len
    cs_len = int.from_bytes(hello[p:p+2], "big"); p += 2 + cs_len
    comp_len = hello[p]; p += 1 + comp_len
    ext_total = int.from_bytes(hello[p:p+2], "big"); p += 2
    end = p + ext_total
    while p + 4 <= end:
        ext_type = int.from_bytes(hello[p:p+2], "big")
        ext_len = int.from_bytes(hello[p+2:p+4], "big")
        if ext_type == 0xfe0d:
            return True
        p += 4 + ext_len
    return False
print("  default ECH GREASE:", has_ech_grease(default_hex),
      " chrome ECH GREASE:", has_ech_grease(chrome_hex))
assert has_ech_grease(default_hex) is False, "默认路径不应有 chrome 的 ECH GREASE"
assert has_ech_grease(chrome_hex) is True, "chrome 形态缺少 ECH GREASE"
print("PASS 默认 ClientHello 不含 ECH GREASE；chrome 形态含 ECH GREASE")
PYDEF

# ── chrome 真实 E2E ─────────────────────────────────────────────────
info "chrome 指纹真实 E2E（H2 → mihomo trusttunnel inbound）"
run_case "H2 chrome 真实 E2E（1200/8192B）" pass "CLIENT_FINGERPRINT=chrome" \
    "${COMMON[@]}" TTECH_MODE=echo TTECH_QUIC=0 TTECH_PORT="${NOECH_PORT}" \
    TTECH_FINGERPRINT=chrome TTECH_SIZES=1200,8192

# ── 默认路径回归（无 ech/fingerprint）────────────────────────────────
info "默认路径回归：无 ech-opts / client-fingerprint 的 H2/H3 真实 E2E"
run_case "默认 H2（1200/8192B）" pass "RESULT PASS" \
    "${COMMON[@]}" TTECH_MODE=echo TTECH_QUIC=0 TTECH_PORT="${NOECH_PORT}" \
    TTECH_SIZES=1200,8192
run_case "默认 H3（1200/8192B）" pass "RESULT PASS" \
    "${COMMON[@]}" TTECH_MODE=echo TTECH_QUIC=1 TTECH_PORT="${NOECH_PORT}" \
    TTECH_SIZES=1200,8192

# ── 服务端状态与日志证据 ────────────────────────────────────────────
info "服务端状态与日志证据"
kill -0 "${MIHOMO_PID}" 2>/dev/null || fail "mihomo 进程中途退出"
if grep -E "listen err|failed to" "${WORK}/mihomo.log" >/dev/null 2>&1; then
    grep -E "listen err|failed to" "${WORK}/mihomo.log" | tail -20
    fail "mihomo 日志有 listener 错误"
fi
echo "  mihomo 关键日志："
grep -E "TrustTunnel\[tt-(ech|noech)\] proxy listening" "${WORK}/mihomo.log" | tail -4
echo "  mihomo 进程存活，两个 listener 均无监听错误"

echo ""
echo "=================================================="
echo "PASS TrustTunnel ECH（H2/H3）+ client-fingerprint（H2）自检"
echo "=================================================="
