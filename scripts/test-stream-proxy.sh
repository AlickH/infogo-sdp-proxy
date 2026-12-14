#!/bin/bash
# 流式代理的端到端测试。
#
# 验证链路：应用 → 我们的隧道 → StreamProxyEngine(hev+SOCKS) → 代理协议 → 目标
#
# 用本机起的 SOCKS5 服务器当被测代理，避免依赖外部服务器。
#
# **运行前必须停掉其它 VPN（Surge 等）**：假 IP 段、DNS、默认路由都会冲突，
# 两个隧道同时开时结果不可解释。
#
# 协议本身的正确性不需要这个脚本——那部分由 `cd tsbridge && go test` 覆盖，
# 可以在任何环境跑。这个脚本只验证「引擎 + hev」这一层的集成。

set -u

GROUP_DIR="$HOME/Library/Group Containers/KLU8GF65GP.com.alick.sdp-proxy"
PROFILE="$GROUP_DIR/data/profile.yaml"
LOG="$GROUP_DIR/flame-ne.log"
SOCKS_PORT=11080
BACKUP="/tmp/stream-proxy-profile.$$.bak"

cleanup() {
    echo "--- 恢复配置 ---"
    if [ -f "$BACKUP" ]; then
        cp "$BACKUP" "$PROFILE"
        rm -f "$BACKUP"
    fi
    scutil --nc stop "SDP 2" >/dev/null 2>&1
    pkill -f "socksd $SOCKS_PORT" >/dev/null 2>&1
}
trap cleanup EXIT

# 1. 确认没有其它 VPN 在跑
others=$(scutil --nc list | grep "(Connected)" | grep -v "com.alick.sdp-proxy")
if [ -n "$others" ]; then
    echo "!! 检测到其它 VPN 处于连接状态，测试结果不可信："
    echo "$others"
    echo "请先在各自界面里断开，再运行本脚本。"
    exit 1
fi

# 2. 起本地 SOCKS5 服务器（每次重启，保证日志干净）
if [ ! -x /tmp/socksd/socksd ]; then
    echo "!! 缺少 /tmp/socksd/socksd（本地 SOCKS5 测试服务器）"
    exit 1
fi
pkill -f "socksd $SOCKS_PORT" >/dev/null 2>&1
sleep 0.3
rm -f /tmp/socksd.log
(/tmp/socksd/socksd "$SOCKS_PORT" > /tmp/socksd.log 2>&1) &
sleep 1
echo "本地 SOCKS5 就绪: 127.0.0.1:$SOCKS_PORT"

# 3. 写测试配置：只保留这一个代理，把 apple.com 全部指向它
cp "$PROFILE" "$BACKUP"
cat > "$PROFILE" <<YAML
proxies:
  - name: LocalSocks
    type: socks5
    server: 127.0.0.1
    port: "$SOCKS_PORT"
rules:
  - DOMAIN-SUFFIX,apple.com,LocalSocks
  - MATCH,DIRECT
YAML

# 4. 部署并启动
echo "--- 部署 ---"
./scripts/deploy.sh > /tmp/deploy.log 2>&1 || { echo "部署失败，见 /tmp/deploy.log"; exit 1; }

scutil --nc stop "SDP 2" >/dev/null 2>&1
sleep 2
(scutil --nc start "SDP 2" >/dev/null 2>&1 &)
echo "--- 等待隧道就绪 ---"
sleep 18

# 5. 验证代理引擎已创建
echo "--- 引擎日志 ---"
grep -E "\[proxy\]" "$LOG" | tail -5

# 6. 发起一次请求，看流量是否真的走了代理
echo "--- 请求 www.apple.com（应经代理转发）---"
curl -s -m 15 -o /dev/null -w "状态=%{http_code} 耗时=%{time_total}s\n" \
    https://www.apple.com/ 2>&1

sleep 2
echo "--- 代理服务器收到的连接 ---"
grep -a "CONNECT" /tmp/socksd.log | tail -5

# 7. 判定
if grep -a -q "CONNECT" /tmp/socksd.log; then
    echo "✅ 通过：流量确实经过了代理"
else
    echo "❌ 失败：代理服务器没收到连接，流量没走代理"
    echo "--- 相关日志 ---"
    grep -E "\[proxy\]|\[dns\] 判定|\[pump\]" "$LOG" | tail -12
    exit 1
fi
