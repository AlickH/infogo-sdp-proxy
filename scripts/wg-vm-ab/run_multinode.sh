#!/bin/bash
# 宿主：安装 App 到 VM 并起「两个 WG 节点」，验证多引擎同时在线与回显。
# 用法：run_multinode.sh <app-dir>
set -euo pipefail
cd "$(dirname "$0")/../.."
APP="$1"
TAG="$(date +%Y%m%d-%H%M%S)"
VM=test@192.168.64.4
SSH="ssh -i $HOME/.ssh/sdp-vm -o StrictHostKeyChecking=no -o ConnectTimeout=8"
SCP="scp -i $HOME/.ssh/sdp-vm -o StrictHostKeyChecking=no"
W=scripts/wg-vm-ab
STAGE=build/wg-vm-ab-stage
LOG="build/wg-vm-ab/multinode-$TAG.log"
[ -d "$APP" ] || { echo "缺少 app: $APP"; exit 1; }
mkdir -p build/wg-vm-ab "$STAGE"
rm -f "$STAGE"/*
ditto -c -k --keepParent "$APP" "$STAGE/Flame.zip"
cp build/wireguard-options-selftest/wg-selftest-server "$STAGE/wg-server-a"
cp build/wireguard-options-selftest/wg-selftest-server "$STAGE/wg-server-b"
cp "$W"/server-multi-a.json "$W"/server-multi-b.json "$W"/profile-multi.yaml \
   "$W"/profiles-e2e.json "$W"/traffic.py "$W"/setup_vm_multi.sh "$W"/vm_multinode.sh "$STAGE/"
mv "$STAGE/profiles-e2e.json" "$STAGE/profiles-multi.json"
$SSH "$VM" 'mkdir -p ~/sdp-e2e-wg'
$SCP "$STAGE"/* "$VM:~/sdp-e2e-wg/" >/dev/null
$SSH "$VM" 'chmod +x ~/sdp-e2e-wg/*.sh ~/sdp-e2e-wg/wg-server-a ~/sdp-e2e-wg/wg-server-b'
$SSH "$VM" 'bash ~/sdp-e2e-wg/setup_vm_multi.sh' > "build/wg-vm-ab/multinode-setup-$TAG.log" 2>&1
tail -8 "build/wg-vm-ab/multinode-setup-$TAG.log"
echo "=== multinode"
$SSH "$VM" 'bash ~/sdp-e2e-wg/vm_multinode.sh' | tee "$LOG"
