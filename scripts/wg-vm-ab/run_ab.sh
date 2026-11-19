#!/bin/bash
# 宿主机：把当前构建产物与测试资产推到 VM，安装后跑一次测量。
# 用法：run_ab.sh <app-dir> <tag>
set -euo pipefail
cd "$(dirname "$0")/../.."   # 仓库根
REPO="$PWD"
APP="$1"; TAG="$2"
VM=test@192.168.64.4
SSH="ssh -i $HOME/.ssh/sdp-vm -o StrictHostKeyChecking=no -o ConnectTimeout=8"
SCP="scp -i $HOME/.ssh/sdp-vm -o StrictHostKeyChecking=no"

W=scripts/wg-vm-ab
[ -d "$APP" ] || { echo "缺少 app: $APP"; exit 1; }
rm -rf build/wg-vm-ab-stage && mkdir -p build/wg-vm-ab-stage build/wg-vm-ab
ditto -c -k --keepParent "$APP" "build/wg-vm-ab-stage/Flame.zip"
cp build/wireguard-options-selftest/wg-selftest-server build/wg-vm-ab-stage/wg-server
cp $W/server.json $W/profile-e2e.yaml $W/profiles-e2e.json $W/traffic.py $W/measure.sh $W/setup_vm.sh build/wg-vm-ab-stage/

$SSH "$VM" 'mkdir -p ~/sdp-e2e-wg'
$SCP build/wg-vm-ab-stage/* "$VM:~/sdp-e2e-wg/" >/dev/null
$SSH "$VM" 'chmod +x ~/sdp-e2e-wg/setup_vm.sh ~/sdp-e2e-wg/measure.sh ~/sdp-e2e-wg/wg-server'
$SSH "$VM" 'bash ~/sdp-e2e-wg/setup_vm.sh' > "build/wg-vm-ab/setup-$TAG.log" 2>&1
tail -12 "build/wg-vm-ab/setup-$TAG.log"
echo "=== 测量 ${TAG}（大包 10k pps）"
$SSH "$VM" 'bash ~/sdp-e2e-wg/measure.sh 10000 6 1200' | tee "build/wg-vm-ab/measure-$TAG-big.log"
echo "=== 测量 ${TAG}（小包 20k pps）"
$SSH "$VM" 'bash ~/sdp-e2e-wg/measure.sh 20000 5 120' | tee "build/wg-vm-ab/measure-$TAG-small.log"
