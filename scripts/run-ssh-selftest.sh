#!/bin/bash
# SSH 原生客户端自检：用系统 OpenSSH（/usr/sbin/sshd）在高端口起一个
# 非 root 实例，验证 tsbridge 的 SSH 出站（私钥认证 + direct-tcpip +
# host key pin）。
#
# 不需要 sudo：sshd 以当前用户运行，只接受「当前用户」的公钥登录，
# AuthorizedKeysFile 指向临时文件，StrictModes 关闭。测试完即杀进程。
#
#   SSHD=/usr/sbin/sshd ./scripts/run-ssh-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/ssh-selftest

SSHD_BIN="${SSHD:-/usr/sbin/sshd}"
if [ ! -x "$SSHD_BIN" ]; then
    echo "找不到 sshd: $SSHD_BIN" >&2
    exit 1
fi

D="$PWD/build/ssh-selftest"
rm -rf "$D"
mkdir -p "$D"
ssh-keygen -q -t ed25519 -N "" -f "$D/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "$D/client_ed25519"
cp "$D/client_ed25519.pub" "$D/authorized_keys"
# 一个必然不匹配的 host key（另一个新建的 key）。
ssh-keygen -q -t ed25519 -N "" -f "$D/other_host_ed25519"

PORT=$(python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)

cat > "$D/sshd_config" <<EOF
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
EOF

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
WRONG_KEY_LINE=$(ssh-keygen -y -f "$D/other_host_ed25519" | awk '{print $1" "$2}')

echo "==> 真实 OpenSSH sshd port=${PORT}（非 root）"
cd tsbridge
GOSUMDB=off \
    SSH_E2E_SERVER=127.0.0.1 \
    SSH_E2E_PORT="$PORT" \
    SSH_E2E_USER="$(whoami)" \
    SSH_E2E_PRIVATE_KEY="$(cat "$D/client_ed25519")" \
    SSH_E2E_HOST_KEY="$HOST_KEY_LINE" \
    SSH_E2E_WRONG_HOST_KEY="$WRONG_KEY_LINE" \
    go test -run TestSSHEndToEnd -v -count=1 .
cd ..
echo "==> sshd 日志"
grep -E "Accepted publickey|Connection from" "$D/sshd.log" | head -5
echo "PASS SSH（真实 OpenSSH sshd）"
