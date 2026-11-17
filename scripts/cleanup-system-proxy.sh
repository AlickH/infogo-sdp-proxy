#!/bin/bash
# 只清理「本 App 的 11096 代理」在各网络服务上的残留。
# 默认只报告；--fix 才执行 networksetup 关闭。不会碰其他代理/PAC。
set -uo pipefail

FIX=0
case "${1:-}" in
  --help|-h)
    echo "用法: $0 [--fix]"
    echo "默认只读；--fix 关闭目标为 127.0.0.1/::1:11096 的 HTTP/HTTPS 服务代理。"
    exit 0;;
  --fix) FIX=1;;
  "") ;;
  *) echo "未知参数: $1"; exit 2;;
esac

echo "== 当前生效代理 =="
scutil --proxy

echo
echo "== 11096 监听 =="
lsof -nP -iTCP:11096 2>/dev/null | tail -5 || true

echo
echo "== 各服务代理 =="
networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | while IFS= read -r svc; do
  [ -z "$svc" ] && continue
  case "$svc" in \**) continue;; esac
  for kind in web secureweb; do
    label="HTTP"; [ "$kind" = "secureweb" ] && label="HTTPS"
    out=$(networksetup -get"$kind"proxy "$svc" 2>/dev/null)
    enabled=$(printf '%s\n' "$out" | awk -F': ' '/Enabled:/{print $2; exit}')
    server=$(printf '%s\n' "$out" | awk -F': ' '/Server:/{print $2; exit}')
    port=$(printf '%s\n' "$out" | awk -F': ' '/Port:/{print $2; exit}')
    printf '  %s %s: enabled=%s server=%s port=%s\n' "$svc" "$label" "$enabled" "${server:-}" "${port:-}"
    if [ "$enabled" = "Yes" ] && { [ "$server" = "127.0.0.1" ] || [ "$server" = "::1" ]; } && [ "$port" = "11096" ]; then
      if [ "$FIX" = "1" ]; then
        if networksetup -set"$kind"proxystate "$svc" off 2>/dev/null; then
          echo "    -> 已关闭 $svc $label"
        else
          echo "    -> 关闭失败（可能需要管理员权限）"
        fi
      else
        echo "    -> 这是本 App 的残留；用 --fix 关闭"
      fi
    fi
  done
done

echo
echo "== 完成 =="
