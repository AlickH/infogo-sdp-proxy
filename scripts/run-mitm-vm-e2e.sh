#!/bin/bash
# 在 macOS 虚拟机里跑 MITM 端到端验收。
#
# 前置（都是仓库里已有资产）：
#   - 宿主机能 ssh -i ~/.ssh/sdp-vm test@192.168.64.4
#   - build/profiles/{app,ne}.provisionprofile 的 ProvisionedDevices 含 VM UDID
#   - Apple Development 证书 5F098431E65867A391347BB599D1EA7F5983CB8C
#
# 用法：
#   ./scripts/run-mitm-vm-e2e.sh                 # 构建 + 推送 + 执行 + 取回证据
#   ./scripts/run-mitm-vm-e2e.sh --skip-build    # 复用已有构建产物
#
# 产物：build/mitm-vm-e2e/{Products,Flame-mitm.app.zip,evidence/}
set -euo pipefail
cd "$(dirname "$0")/.."

VM_HOST="${VM_HOST:-test@192.168.64.4}"
VM_KEY="${VM_KEY:-$HOME/.ssh/sdp-vm}"
OUT="build/mitm-vm-e2e"
# 每次跑用一个新的测试域名：mDNSResponder 会缓存真实 A 记录，复用旧域名会
# 绕过 tunnel 的 fake-IP，测不到 MITM（VM 里没有 sudo，清不了 DNS 缓存）。
TEST_HOST="${TEST_HOST:-mitm-$(date +%H%M%S).example.org}"
APP="$OUT/Products/Flame.app"
IDENTITY="5F098431E65867A391347BB599D1EA7F5983CB8C"
SKIP_BUILD=0
[ "${1:-}" = "--skip-build" ] && SKIP_BUILD=1

if [ "$SKIP_BUILD" = 0 ]; then
    echo "==> 构建（Release，dev 签名）"
    # 把两个 profile 以 UUID 文件名装进用户目录，xcodebuild 才能自动选中
    for profile in app ne; do
        uuid=$(security cms -D -i "build/profiles/$profile.provisionprofile" 2>/dev/null \
            | plutil -extract UUID raw - 2>/dev/null)
        dir="$HOME/Library/MobileDevice/Provisioning Profiles"
        mkdir -p "$dir"
        cp "build/profiles/$profile.provisionprofile" "$dir/$uuid.mobileprovision"
    done
    xcodebuild build -project Flame.xcodeproj -scheme Flame -configuration Release \
        -derivedDataPath "$OUT/DerivedData" \
        CONFIGURATION_BUILD_DIR="$PWD/$OUT/Products" \
        CODE_SIGN_IDENTITY="$IDENTITY" OTHER_CODE_SIGN_FLAGS= \
        > "$OUT/build.log" 2>&1 || {
            echo "构建失败，最后 40 行：" >&2
            tail -40 "$OUT/build.log" >&2
            exit 1
        }
    grep -q "BUILD SUCCEEDED" "$OUT/build.log" || { echo "构建未成功" >&2; exit 1; }
fi
[ -d "$APP" ] || { echo "缺少 $APP" >&2; exit 1; }
codesign --verify --deep --strict "$APP"

echo "==> 打包并推送到 VM"
mkdir -p "$OUT"
ditto -c -k --keepParent "$APP" "$OUT/Flame-mitm.app.zip"

python3 - "$TEST_HOST" > "$OUT/rewrite.json" <<'PY'
import json, re, sys
host = sys.argv[1]
escaped = re.escape(host)
rules = [
    {"id": "local1", "type": "map-local",
     "match": f"^https://{escaped}/mitm-local$",
     "replace": "inline:SDP-MITM-LOCAL-OK", "hosts": [host]},
    {"id": "url1", "type": "url",
     "match": f"^https://{escaped}/rewritten$",
     "replace": f"https://{host}/index.html", "hosts": [host]},
    {"id": "reqh1", "type": "header-request",
     "match": f"^https://{escaped}/",
     "replace": "X-Mitm-E2E-Request: 1", "hosts": [host]},
    {"id": "rh1", "type": "header-response",
     "match": f"^https://{escaped}/",
     "replace": "X-Mitm-E2E: yes", "hosts": [host]},
]
print(json.dumps(rules, ensure_ascii=False, indent=1))
PY

scp -q -i "$VM_KEY" "$OUT/Flame-mitm.app.zip" "$OUT/rewrite.json" \
    scripts/mitm-vm-e2e-vm.sh scripts/mitm-vm-socks5-relay.py \
    scripts/mitm-vm-origin.py "$VM_HOST:/tmp/" 2>/dev/null || {
    # scp 一次多目标在部分版本会失败，退化成逐个复制
    scp -q -i "$VM_KEY" "$OUT/Flame-mitm.app.zip" "$VM_HOST:/tmp/"
    scp -q -i "$VM_KEY" "$OUT/rewrite.json" "$VM_HOST:/tmp/"
    scp -q -i "$VM_KEY" scripts/mitm-vm-e2e-vm.sh "$VM_HOST:/tmp/"
    scp -q -i "$VM_KEY" scripts/mitm-vm-socks5-relay.py "$VM_HOST:/tmp/"
    scp -q -i "$VM_KEY" scripts/mitm-vm-origin.py "$VM_HOST:/tmp/"
}

echo "==> VM 内执行"
ssh -i "$VM_KEY" "$VM_HOST" "bash /tmp/mitm-vm-e2e-vm.sh /tmp/Flame-mitm.app.zip /tmp/rewrite.json $TEST_HOST" \
    2>&1 | tee "$OUT/vm-run.log"

echo "==> 取回证据"
rm -rf "$OUT/evidence"
scp -q -r -i "$VM_KEY" "$VM_HOST:~/mitm-e2e/evidence" "$OUT/" 2>/dev/null || true
echo "证据：$OUT/evidence"
echo "— 结果摘要 —"
grep -a "^RESULT " "$OUT/vm-run.log" | sed 's/^RESULT //' | column -t -s '=' || true
