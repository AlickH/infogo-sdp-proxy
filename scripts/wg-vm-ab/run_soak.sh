#!/bin/bash
# 宿主：安装指定 App 到 VM 并连上 WG 回显隧道，然后跑 10 分钟稳定压测。
#
# 用法：run_soak.sh <app-dir> [pps] [minutes]
# 输出：build/wg-vm-ab/soak-<tag>.log（含 RESULT_JSON）
set -euo pipefail
cd "$(dirname "$0")/../.."
APP="$1"; PPS="${2:-2000}"; MINUTES="${3:-10}"
TAG="$(date +%Y%m%d-%H%M%S)"
VM=test@192.168.64.4
SSH="ssh -i $HOME/.ssh/sdp-vm -o StrictHostKeyChecking=no -o ConnectTimeout=8"
SCP="scp -i $HOME/.ssh/sdp-vm -o StrictHostKeyChecking=no"
W=scripts/wg-vm-ab
STAGE=build/wg-vm-ab-stage
LOG="build/wg-vm-ab/soak-$TAG.log"
[ -d "$APP" ] || { echo "缺少 app: $APP"; exit 1; }
mkdir -p build/wg-vm-ab "$STAGE"
rm -f "$STAGE"/*
ditto -c -k --keepParent "$APP" "$STAGE/Flame.zip"
cp build/wireguard-options-selftest/wg-selftest-server "$STAGE/wg-server"
cp "$W"/server.json "$W"/profile-e2e.yaml "$W"/profiles-e2e.json \
   "$W"/traffic.py "$W"/measure.sh "$W"/setup_vm.sh "$W"/vm_soak.sh "$STAGE/"
$SSH "$VM" 'mkdir -p ~/sdp-e2e-wg'
$SCP "$STAGE"/* "$VM:~/sdp-e2e-wg/" >/dev/null
$SSH "$VM" 'chmod +x ~/sdp-e2e-wg/*.sh ~/sdp-e2e-wg/wg-server'
$SSH "$VM" 'bash ~/sdp-e2e-wg/setup_vm.sh' > "build/wg-vm-ab/soak-setup-$TAG.log" 2>&1
tail -4 "build/wg-vm-ab/soak-setup-$TAG.log"
echo "=== soak pps=$PPS minutes=$MINUTES"
$SSH "$VM" "bash ~/sdp-e2e-wg/vm_soak.sh $PPS $MINUTES" | tee "$LOG"
