#!/bin/bash
# SSH 原生客户端（纯 Swift：ne/Proxy/SSH/SSHClient.swift + SSHKeyParser.swift）的真实 sshd 自检。
#
# 用系统 OpenSSH（/usr/sbin/sshd）在高端口起一个非 root 实例，覆盖：
#   - 私钥认证（含 passphrase、OpenSSH RSA/ECDSA、PKCS#1 RSA、SEC1 EC P-256/P-384/P-521、
#     aes256-gcm / aes128-gcm 加密私钥；GCM tag 尾随字节拒绝结构性用例）
#   - direct-tcpip 通道 1MB 双向回显 + 半关闭（finishSend → 对端 EOF）
#   - host-key pin 正/负向（authorized_keys 行与裸 base64 两种写法）
#   - 空 host-key 默认拒绝、skipVerify 显式放行
#   - Strict KEX（协议级拒绝 NEWKEYS 前 IGNORE/DEBUG/EXT_INFO；CTR 独立实例验证序列号重置）
#   - host key 协商算法绑定、keyboard-interactive 上限、CHANNEL_CLOSE 终态清理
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

D="$ROOT/build/ssh-selftest"
rm -rf "$D"
mkdir -p "$D"

PASSPHRASE="sdp-ssh-selftest-pass"
ssh-keygen -q -t ed25519 -N "" -f "$D/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "$D/client_ed25519"
ssh-keygen -q -t ed25519 -N "$PASSPHRASE" -f "$D/client_pass_ed25519"
ssh-keygen -q -t rsa -b 2048 -N "" -f "$D/client_rsa"
ssh-keygen -q -t rsa -b 2048 -N "" -m PEM -f "$D/client_rsa_pkcs1"
ssh-keygen -q -t ecdsa -b 256 -N "" -f "$D/client_ecdsa"
ssh-keygen -q -t ed25519 -N "$PASSPHRASE" -Z aes256-gcm@openssh.com -f "$D/client_gcm_ed25519"
ssh-keygen -q -t ed25519 -N "$PASSPHRASE" -Z aes128-gcm@openssh.com -f "$D/client_gcm128_ed25519"
# 传统 EC PRIVATE KEY（SEC1），OpenSSL 4.x 的 ecparam 默认输出该格式。
openssl ecparam -name prime256v1 -genkey -noout -out "$D/client_ec_p256.pem"
openssl ecparam -name secp384r1 -genkey -noout -out "$D/client_ec_p384.pem"
openssl ecparam -name secp521r1 -genkey -noout -out "$D/client_ec_p521.pem"
ssh-keygen -y -f "$D/client_ec_p256.pem" > "$D/client_ec_p256.pub"
ssh-keygen -y -f "$D/client_ec_p384.pem" > "$D/client_ec_p384.pub"
ssh-keygen -y -f "$D/client_ec_p521.pem" > "$D/client_ec_p521.pub"
# 一个必然不匹配的 host key（另一个新建的 key）。
ssh-keygen -q -t ed25519 -N "" -f "$D/other_host_ed25519"
# host key 算法绑定单测用（RSA / ECDSA 主机私钥）。
ssh-keygen -q -t rsa -b 2048 -N "" -f "$D/host_rsa"
ssh-keygen -q -t ecdsa -b 256 -N "" -f "$D/host_ecdsa"

cat "$D/client_ed25519.pub" "$D/client_pass_ed25519.pub" \
    "$D/client_rsa.pub" "$D/client_rsa_pkcs1.pub" "$D/client_ecdsa.pub" \
    "$D/client_gcm_ed25519.pub" "$D/client_gcm128_ed25519.pub" \
    "$D/client_ec_p256.pub" "$D/client_ec_p384.pub" \
    "$D/client_ec_p521.pub" > "$D/authorized_keys"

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
trap 'kill $SSHD_PID ${SSHD_CTR_PID:-} 2>/dev/null || true' EXIT

for _ in $(seq 1 100); do
    nc -z 127.0.0.1 "$PORT" 2>/dev/null && break
    sleep 0.05
done
if ! nc -z 127.0.0.1 "$PORT" 2>/dev/null; then
    echo "sshd 启动失败"; cat "$D/sshd.log"; exit 1
fi

# 第二个 sshd：只提供 AES-CTR + ETM MAC，用来验证 Strict KEX 下 NEWKEYS 后序列号重置。
PORT_CTR=$(python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)
cat > "$D/sshd_ctr_config" <<SSHD
Port $PORT_CTR
ListenAddress 127.0.0.1
HostKey $D/host_ed25519
PidFile $D/sshd_ctr.pid
AuthorizedKeysFile $D/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
Ciphers aes256-ctr
MACs hmac-sha2-256-etm@openssh.com
LogLevel VERBOSE
SSHD

"$SSHD_BIN" -D -e -f "$D/sshd_ctr_config" > "$D/sshd_ctr.log" 2>&1 &
SSHD_CTR_PID=$!
for _ in $(seq 1 100); do
    nc -z 127.0.0.1 "$PORT_CTR" 2>/dev/null && break
    sleep 0.05
done
if ! nc -z 127.0.0.1 "$PORT_CTR" 2>/dev/null; then
    echo "sshd（AES-CTR）启动失败"; cat "$D/sshd_ctr.log"; exit 1
fi

HOST_KEY_LINE=$(ssh-keygen -y -f "$D/host_ed25519" | awk '{print $1" "$2}')
HOST_KEY_BASE64=$(ssh-keygen -y -f "$D/host_ed25519" | awk '{print $2}')
WRONG_KEY_LINE=$(ssh-keygen -y -f "$D/other_host_ed25519" | awk '{print $1" "$2}')

echo "==> 编译纯 Swift SSH 探针（SSHDialer / SSHProxyStream / SSHClient）"
DIALER_MIRROR_FLAG=""
if ! grep -q "protocol ProxyDialer" "$ROOT/ne/Proxy/Core/ProxyStream.swift"; then
    DIALER_MIRROR_FLAG="-D SSH_PROBE_NEEDS_PROXYDIALER"
fi
xcrun swiftc -O -swift-version 6 -strict-concurrency=minimal $DIALER_MIRROR_FLAG \
    "$ROOT/Tools/SSHStreamProbe.swift" \
    "$ROOT/Tools/SSHProbeSupport.swift" \
    "$ROOT/ne/Merged/Core/Diag.swift" \
    "$ROOT/ne/Proxy/Core/ProxyStream.swift" \
    "$ROOT/ne/Merged/Net/UDPFlow.swift" \
    "$ROOT/ne/Proxy/SSH/SSHKeyParser.swift" \
    "$ROOT/ne/Proxy/SSH/SSHClient.swift" \
    "$ROOT/ne/Proxy/SSH/SSHDialer.swift" \
    -framework Security -framework Foundation -framework Network \
    -o "$D/ssh-stream-probe"

echo "==> 真实 OpenSSH sshd port=${PORT}（非 root，纯 Swift 客户端）"
SSH_SERVER=127.0.0.1 \
    SSH_PORT="$PORT" \
    SSH_USER="$(whoami)" \
    SSH_KEY_FILE="$D/client_ed25519" \
    SSH_PASS_KEY_FILE="$D/client_pass_ed25519" \
    SSH_RSA_KEY_FILE="$D/client_rsa" \
    SSH_ECDSA_KEY_FILE="$D/client_ecdsa" \
    SSH_PKCS1_RSA_KEY_FILE="$D/client_rsa_pkcs1" \
    SSH_GCM_KEY_FILE="$D/client_gcm_ed25519" \
    SSH_GCM128_KEY_FILE="$D/client_gcm128_ed25519" \
    SSH_EC_P256_FILE="$D/client_ec_p256.pem" \
    SSH_EC_P384_FILE="$D/client_ec_p384.pem" \
    SSH_EC_P521_FILE="$D/client_ec_p521.pem" \
    SSH_HOST_ED25519_FILE="$D/host_ed25519" \
    SSH_HOST_RSA_FILE="$D/host_rsa" \
    SSH_HOST_ECDSA_FILE="$D/host_ecdsa" \
    SSH_CTR_PORT="$PORT_CTR" \
    SSH_PASSPHRASE="$PASSPHRASE" \
    SSH_HOST_KEY="$HOST_KEY_LINE" \
    SSH_HOST_KEY_BASE64="$HOST_KEY_BASE64" \
    SSH_WRONG_HOST_KEY="$WRONG_KEY_LINE" \
    "$D/ssh-stream-probe"

echo "==> sshd 日志（认证方式）"
grep -E "Accepted publickey|Failed publickey|Connection from" "$D/sshd.log" | head -10 || true
echo "PASS SSH（真实 OpenSSH sshd，纯 Swift 客户端）"
