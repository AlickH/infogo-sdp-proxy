#!/bin/bash
# Sudoku HTTP 伪装隧道自检：真实 mihomo sudoku inbound + 本机 TCP echo。
#
# 覆盖 legacy（假 HTTP 头）与 stream / poll / ws 三种隧道模式，以及
# path-root 与纯数独下行（enable-pure-downlink）变体。
#
# 依赖 build/servers/mihomo/mihomo；可用 MIHOMO=... 指定别的二进制。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/sudoku-httpmask-selftest"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
KEY="sudoku-selftest-key-0001"
RUN_SERVER_KEY="$KEY"
RUN_CLIENT_KEY="$KEY"

mkdir -p "$D/mihomo-home"

free_tcp_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

[ -x "$MIHOMO" ] || { echo "缺少 mihomo：$MIHOMO" >&2; exit 1; }

echo "==> 编译 Sudoku 探针"
swiftc -O -swift-version 5 -parse-as-library \
    ne/Proxy/Core/ProxyStream.swift ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    Tools/SudokuSelfTestSupport.swift \
    ne/Proxy/SDP/SDPDialer.swift ne/Proxy/Sudoku/SudokuDialer.swift ne/Proxy/Sudoku/SudokuTunnel.swift ne/Proxy/Sudoku/SudokuMultiplex.swift \
    ne/Proxy/Sudoku/SudokuUDP.swift \
    ne/Proxy/Sudoku/SudokuEd25519.swift \
    ne/Proxy/Mieru/MieruDialer.swift ne/Proxy/Mieru/MieruLowEntropy.swift ne/Proxy/Mieru/MieruTrafficPattern.swift \
    ne/Proxy/Mieru/MieruUDPTransport.swift ne/Proxy/Mieru/MieruPacketUnderlay.swift \
    Tools/SudokuSelfTest.swift \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

ECHO_PORT="$(free_tcp_port)"
cat > "$D/tcp_echo.py" <<PY
import socket, threading
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", $ECHO_PORT))
s.listen(64)
print("ready", flush=True)
def handle(c):
    try:
        while True:
            data = c.recv(65536)
            if not data: break
            c.sendall(data)
    except OSError:
        pass
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY
python3 "$D/tcp_echo.py" > "$D/tcp_echo.log" 2>&1 &
ECHO_PID=$!
SERVER_PID=""
cleanup() {
    # 用 if 而不是 `[ -n "$x" ] && kill`：后者在变量为空时整行返回 1，
    # 配合 set -e 会让脚本以非 0 退出——即使所有用例都 PASS（trap 里最后
    # 一条命令的返回值就是退出码）。之前就是这个假失败。
    if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
    if [ -n "$ECHO_PID" ]; then kill "$ECHO_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT
for _ in $(seq 1 100); do grep -q ready "$D/tcp_echo.log" 2>/dev/null && break; sleep 0.05; done

run_mode() {
    local label="$1" mode="$2" pathroot="$3" pure="$4"
    local port="$5" mux="${6:-0}" host="${7:-}"
    # 旧用法 mux=1 表示 multiplex=on；新用法可直接传 on/auto/off。
    [ "$mux" = "1" ] && mux="on"
    [ "$mux" = "0" ] && mux=""
    local config="$D/$label.yaml" log="$D/$label.log"
    local mask_block
    if [ "$mode" = "none" ]; then
        mask_block="    httpmask:
      disable: true"
    else
        mask_block="    httpmask:
      mode: $mode"
        [ -n "$pathroot" ] && mask_block="$mask_block
      path-root: \"$pathroot\""
    fi
    cat > "$config" <<EOF
log-level: debug
mode: rule
listeners:
  - name: sudoku-in
    type: sudoku
    listen: 127.0.0.1
    port: $port
    key: "$RUN_SERVER_KEY"
    aead-method: chacha20-poly1305
    padding-min: 2
    padding-max: 7
    table-type: prefer_entropy
    enable-pure-downlink: $([ "$pure" = "1" ] && echo true || echo false)
$mask_block
rules:
  - MATCH,DIRECT
EOF
    "$MIHOMO" -d "$D/mihomo-home" -f "$config" > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 300); do
        grep -q "Sudoku\[sudoku-in\] inbound listening" "$log" 2>/dev/null && break
        sleep 0.05
    done
    if ! grep -q "Sudoku\[sudoku-in\] inbound listening" "$log" 2>/dev/null; then
        echo "mihomo 启动失败（${label}）" >&2; cat "$log" >&2; exit 1
    fi
    echo "==> sudoku ${label}（mode=$mode path-root=${pathroot:-none} pure=$pure port=${port}）"
    SUDOKU_PORT="$port" SUDOKU_TARGET_PORT="$ECHO_PORT" SUDOKU_KEY="$RUN_CLIENT_KEY" \
    SUDOKU_MODE="$mode" SUDOKU_PATH_ROOT="$pathroot" SUDOKU_PURE="$pure" \
    SUDOKU_MULTIPLEX="$mux" SUDOKU_HOST="$host" \
        "$D/probe"
    # HTTP 隧道模式下每次上传/拉取都是独立 HTTP 请求，无法用 TCP 连接数判断
    # 复用；裸 TCP 模式下两条逻辑流必须只占 1 条连接。
    if [ "$mux" = "on" ] && [ "$mode" = "none" ]; then
        local accepted
        accepted=$(grep -c "\[Sudoku\] accepted" "$log" 2>/dev/null || true)
        if [ "$accepted" != "1" ]; then
            echo "FAIL multiplex 应只建立 1 条 TCP 连接，实际 $accepted" >&2
            tail -40 "$log" >&2
            exit 1
        fi
        echo "PASS multiplex 两条逻辑流共用 1 条 Sudoku 连接"
    fi
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

run_mode "legacy" "legacy" "" 0 "$(free_tcp_port)"
run_mode "stream" "stream" "" 0 "$(free_tcp_port)"
run_mode "poll" "poll" "" 0 "$(free_tcp_port)"
run_mode "ws" "ws" "" 0 "$(free_tcp_port)"
run_mode "stream-pathroot" "stream" "aabbcc" 0 "$(free_tcp_port)"
run_mode "stream-pure" "stream" "" 1 "$(free_tcp_port)"
run_mode "multiplex" "stream" "" 0 "$(free_tcp_port)" 1
run_mode "multiplex-raw" "none" "" 0 "$(free_tcp_port)" 1
run_mode "multiplex-auto" "stream" "" 0 "$(free_tcp_port)" auto
run_mode "multiplex-off" "stream" "" 0 "$(free_tcp_port)" off
run_mode "host-override" "stream" "" 0 "$(free_tcp_port)" "" cdn.example.com
run_mode "host-override-legacy" "legacy" "" 0 "$(free_tcp_port)" "" cdn.example.com

echo "==> sudoku 64B 拆分私钥向量"
python3 scripts/sudoku_splitkey_reference.py vectors > "$D/split-vectors.txt"
SUDOKU_SPLIT_VECTORS="$D/split-vectors.txt" "$D/probe"

echo "==> sudoku 64B 拆分私钥 E2E（服务端用公钥，客户端用 r||k）"
KEYPAIR=$(python3 scripts/sudoku_splitkey_reference.py keypair)
RUN_SERVER_KEY=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["public"])' "$KEYPAIR")
RUN_CLIENT_KEY=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["split"])' "$KEYPAIR")
run_mode "splitkey" "stream" "" 0 "$(free_tcp_port)"
RUN_SERVER_KEY="$KEY"
RUN_CLIENT_KEY="$KEY"

# mihomo 的 sudoku inbound 不终止 TLS（TLS 一般由 CDN/反代提供），所以 HTTPS/WSS
# 只能验证传输层：用同一份 ByteTCP 对真实 CA 证书的站点做一次 TLS + HTTP 探测。
if [ "${SUDOKU_SKIP_TLS_CHECK:-0}" != "1" ]; then
    SUDOKU_TLS_CHECK=1 SUDOKU_PORT=1 SUDOKU_TARGET_PORT=1 SUDOKU_KEY=x "$D/probe"
fi

echo "PASS sudoku HTTP tunnel：legacy/stream/poll/ws + path-root + pure-downlink"
