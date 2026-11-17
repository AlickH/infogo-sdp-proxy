#!/bin/bash
# SSH 原生客户端（libssh2，ne/Proxy/SSH/SSHClient.mm）的真实 sshd 自检。
#
# 用系统 OpenSSH（/usr/sbin/sshd）在高端口起一个非 root 实例，覆盖：
#   - 私钥认证（含 passphrase）
#   - direct-tcpip 通道 1MB 双向回显 + 半关闭（finishSend → 对端 EOF）
#   - host-key pin 正/负向（authorized_keys 行与裸 base64 两种写法）
#   - cancel 时 pending receive 以错误收尾
#
# 不需要 sudo：sshd 以当前用户运行，只接受「当前用户」的公钥登录，
# AuthorizedKeysFile 指向临时文件，StrictModes 关闭。测试完即杀进程。
# 不启动 VPN。
#
#   SSHD=/usr/sbin/sshd ./scripts/run-ssh-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"

SSHD_BIN="${SSHD:-/usr/sbin/sshd}"
if [ ! -x "$SSHD_BIN" ]; then
    echo "找不到 sshd: $SSHD_BIN" >&2
    exit 1
fi
if [ ! -f "$ROOT/Vendor/libssh2/lib/libssh2.a" ]; then
    echo "缺少 Vendor/libssh2/lib/libssh2.a，先跑 ./scripts/build-libssh2.sh" >&2
    exit 1
fi
TRANSPORT_FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
if [ ! -f "$TRANSPORT_FW/SDPTransport" ]; then
    echo "缺少 SDPTransport（BoringSSL）：$TRANSPORT_FW/SDPTransport" >&2
    exit 1
fi

D="$ROOT/build/ssh-selftest"
rm -rf "$D"
mkdir -p "$D"

PASSPHRASE="sdp-ssh-selftest-pass"
ssh-keygen -q -t ed25519 -N "" -f "$D/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "$D/client_ed25519"
ssh-keygen -q -t ed25519 -N "$PASSPHRASE" -f "$D/client_pass_ed25519"
ssh-keygen -q -t rsa -b 2048 -N "" -f "$D/client_rsa"
ssh-keygen -q -t ecdsa -b 256 -N "" -f "$D/client_ecdsa"
# 一个必然不匹配的 host key（另一个新建的 key）。
ssh-keygen -q -t ed25519 -N "" -f "$D/other_host_ed25519"

cat "$D/client_ed25519.pub" "$D/client_pass_ed25519.pub" \
    "$D/client_rsa.pub" "$D/client_ecdsa.pub" > "$D/authorized_keys"

PORT=$(python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)

cat > "$D/sshd_config" <<SSHD
Port $PORT
ListenAddress 127.0.0.1
HostKey $D/host_ed25519
PidFile $D/sshd.pid
AuthorizedKeysFile $D/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
LogLevel VERBOSE
SSHD

"$SSHD_BIN" -D -e -f "$D/sshd_config" > "$D/sshd.log" 2>&1 &
SSHD_PID=$!
trap 'kill $SSHD_PID 2>/dev/null || true' EXIT

for _ in $(seq 1 100); do
    nc -z 127.0.0.1 "$PORT" 2>/dev/null && break
    sleep 0.05
done
if ! nc -z 127.0.0.1 "$PORT" 2>/dev/null; then
    echo "sshd 启动失败"; cat "$D/sshd.log"; exit 1
fi

HOST_KEY_LINE=$(ssh-keygen -y -f "$D/host_ed25519" | awk '{print $1" "$2}')
HOST_KEY_BASE64=$(ssh-keygen -y -f "$D/host_ed25519" | awk '{print $2}')
WRONG_KEY_LINE=$(ssh-keygen -y -f "$D/other_host_ed25519" | awk '{print $1" "$2}')

echo "==> 编译 SSH 自检探针"
xcrun clang++ -fobjc-arc -O2 \
    -I "$ROOT/ne/Proxy/SSH" -I "$ROOT/Vendor/libssh2/include" \
    "$ROOT/Tools/SSHClientProbe.m" "$ROOT/ne/Proxy/SSH/SSHClient.mm" \
    "$ROOT/Vendor/libssh2/lib/libssh2.a" "$TRANSPORT_FW/SDPTransport" \
    -lc++ -framework Security -framework Foundation \
    -o "$D/ssh-probe"

echo "==> 编译 Swift 适配层探针（SSHDialer / SSHProxyStream）"
# ProxyDialer 可能被拆到 ProxyStream.swift（旧布局）或 Dialer.swift（新布局）。
# 独立探针不编译 Registries，只在协议不在 ProxyStream.swift 时补一份镜像。
DIALER_MIRROR_FLAG=""
if ! grep -q "protocol ProxyDialer" "$ROOT/ne/Proxy/Core/ProxyStream.swift"; then
    DIALER_MIRROR_FLAG="-D SSH_PROBE_NEEDS_PROXYDIALER"
fi
xcrun clang++ -fobjc-arc -O2 \
    -I "$ROOT/ne/Proxy/SSH" -I "$ROOT/Vendor/libssh2/include" \
    -c "$ROOT/ne/Proxy/SSH/SSHClient.mm" -o "$D/SSHClient.o"
xcrun swiftc -O -swift-version 6 -strict-concurrency=minimal $DIALER_MIRROR_FLAG \
    -import-objc-header "$ROOT/Tools/SSHProbe-Bridging.h" \
    -I "$ROOT/ne/Proxy" -I "$ROOT/ne/Proxy/SSH" \
    "$ROOT/Tools/SSHStreamProbe.swift" \
    "$ROOT/Tools/SSHProbeSupport.swift" \
    "$ROOT/ne/Proxy/Core/ProxyStream.swift" \
    "$ROOT/ne/Merged/Net/UDPFlow.swift" \
    "$ROOT/ne/Proxy/SSH/SSHDialer.swift" \
    "$D/SSHClient.o" "$ROOT/Vendor/libssh2/lib/libssh2.a" \
    "$TRANSPORT_FW/SDPTransport" \
    -lc++ -framework Security -framework Foundation -framework Network \
    -o "$D/ssh-stream-probe"

echo "==> 真实 OpenSSH sshd port=${PORT}（非 root）"
SSH_SERVER=127.0.0.1 \
    SSH_PORT="$PORT" \
    SSH_USER="$(whoami)" \
    SSH_KEY_FILE="$D/client_ed25519" \
    SSH_PASS_KEY_FILE="$D/client_pass_ed25519" \
    SSH_RSA_KEY_FILE="$D/client_rsa" \
    SSH_ECDSA_KEY_FILE="$D/client_ecdsa" \
    SSH_PASSPHRASE="$PASSPHRASE" \
    SSH_HOST_KEY="$HOST_KEY_LINE" \
    SSH_HOST_KEY_BASE64="$HOST_KEY_BASE64" \
    SSH_WRONG_HOST_KEY="$WRONG_KEY_LINE" \
    "$D/ssh-probe"

echo "==> Swift SSHDialer / ProxyStream 探针"
SSH_SERVER=127.0.0.1 \
    SSH_PORT="$PORT" \
    SSH_USER="$(whoami)" \
    SSH_KEY_FILE="$D/client_ed25519" \
    SSH_PASS_KEY_FILE="$D/client_pass_ed25519" \
    SSH_RSA_KEY_FILE="$D/client_rsa" \
    SSH_ECDSA_KEY_FILE="$D/client_ecdsa" \
    SSH_PASSPHRASE="$PASSPHRASE" \
    SSH_HOST_KEY="$HOST_KEY_LINE" \
    SSH_HOST_KEY_BASE64="$HOST_KEY_BASE64" \
    SSH_WRONG_HOST_KEY="$WRONG_KEY_LINE" \
    "$D/ssh-stream-probe"

echo "==> sshd 日志（认证方式）"
grep -E "Accepted publickey|Failed publickey|Connection from" "$D/sshd.log" | head -10 || true
echo "PASS SSH（真实 OpenSSH sshd，libssh2 客户端）"
