#!/bin/bash
# 本地白名单部署监听脚本（在非沙箱的本机终端运行，具备完整的钥匙串 codesign 权限）。
#
# 安全边界：不读取触发文件内容、不执行任意命令，仅响应两个固定触发文件：
#   - build/.deploy-ui.request -> ./scripts/deploy-ui.sh（仅更新主 App 界面，不动 NE 通道）
#   - build/.deploy.request    -> ./scripts/deploy.sh（完整构建并重启 NE 通道）
#
# 运行日志写入 build/.deploy.log，当前状态写入 build/.deploy.status。
# 停止监听：按 Ctrl+C。

set -euo pipefail
cd "$(dirname "$0")/.."

ROOT="$(pwd)"
BUILD_DIR="$ROOT/build"
REQ_UI="$BUILD_DIR/.deploy-ui.request"
REQ_FULL="$BUILD_DIR/.deploy.request"
LOG_FILE="$BUILD_DIR/.deploy.log"
STATUS_FILE="$BUILD_DIR/.deploy.status"

mkdir -p "$BUILD_DIR"

run_whitelisted() {
    local kind="$1"
    local script_path="$2"
    local started_at
    started_at="$(date '+%Y-%m-%d %H:%M:%S')"

    printf 'running:%s:%s\n' "$kind" "$started_at" > "$STATUS_FILE"
    {
        echo "========================================"
        echo "[$started_at] 触发 $kind -> $script_path"
        echo "========================================"
    } | tee "$LOG_FILE"

    set +e
    "$script_path" 2>&1 | tee -a "$LOG_FILE"
    local exit_code=${PIPESTATUS[0]}
    set -e

    local ended_at
    ended_at="$(date '+%Y-%m-%d %H:%M:%S')"
    if [ "$exit_code" -eq 0 ]; then
        printf 'ok:%s:%s\n' "$kind" "$ended_at" > "$STATUS_FILE"
        echo "[$ended_at] 完成（exit=0）" | tee -a "$LOG_FILE"
    else
        printf 'fail:%s:%s:%s\n' "$kind" "$exit_code" "$ended_at" > "$STATUS_FILE"
        echo "[$ended_at] 失败（exit=$exit_code）" | tee -a "$LOG_FILE"
    fi
}

echo "部署监听已启动（Ctrl+C 退出）"
echo "  UI 部署触发文件:   $REQ_UI"
echo "  完整部署触发文件:  $REQ_FULL"
echo "  日志输出:          $LOG_FILE"

while true; do
    if [ -f "$REQ_FULL" ]; then
        rm -f "$REQ_FULL" "$REQ_UI"
        run_whitelisted "deploy" "$ROOT/scripts/deploy.sh"
    elif [ -f "$REQ_UI" ]; then
        rm -f "$REQ_UI"
        run_whitelisted "deploy-ui" "$ROOT/scripts/deploy-ui.sh"
    fi
    sleep 1
done
