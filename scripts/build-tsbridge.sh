#!/bin/bash
# 用 gomobile 把 tsbridge/ 里的 Tailscale + ZeroTier Go 桥接包编译成 macOS xcframework。
#
# 产物内含 tailscale.com/tsnet 与 ZeroTier Go 引擎（MPL-2.0），导出
# Tsbridge*（Tailscale）与 TsbridgeZerotier*（ZeroTier）两组 API。
# 不能拆成两个 framework：两个 Go 静态库会重复定义 Go runtime 符号。
# 前置：go install golang.org/x/mobile/cmd/gomobile@latest && gomobile init
set -euo pipefail
cd "$(dirname "$0")/.."

# 清掉代理环境变量：本机 shell 里常驻的 https_proxy 指向一个本地代理，
# 它没在跑时 Go 的模块下载会全部失败（proxyconnect tcp: connection refused），
# 而失败信息看起来像是依赖本身有问题，容易误判。构建只走直连。
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY

# sum.golang.org 在本网络下不可达（Google IP 被阻断），模块下载会卡在
# 校验阶段超时。关掉的是**全局校验和数据库**，不是校验本身：go.sum
# 仍然会逐模块比对哈希，对篡改的防护不受影响。
export GOSUMDB=off
export GOPROXY="${GOPROXY:-direct}"

OUT="${TSBRIDGE_XCFWK:-/tmp/Tsbridge.xcframework}"
TARGET="${TARGET:-macos}"
GOBIN_DIR="$(go env GOPATH)/bin"

# 相对路径转成基于项目根目录的绝对路径（后面会 cd 到 tsbridge/）
case "$OUT" in
    /*) ;;
    *) OUT="$PWD/$OUT" ;;
esac

if ! command -v gomobile >/dev/null 2>&1 && [ ! -x "$GOBIN_DIR/gomobile" ]; then
    cat >&2 <<'EOF'
未找到 gomobile，请先执行：
  go install golang.org/x/mobile/cmd/gomobile@latest
  export PATH="$(go env GOPATH)/bin:$PATH"
  gomobile init
EOF
    exit 1
fi
export PATH="$GOBIN_DIR:$PATH"

cd tsbridge
if ! grep -q "cmd/gobind" go.mod; then
    go get -tool golang.org/x/mobile/cmd/gobind
fi
go mod tidy

# 让 Go/CGO 产物与 App 的部署目标一致，避免链接时出现
# "built for newer macOS version (27.2) than being linked (13.0)" 警告
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

rm -rf "$OUT"
echo "编译 Tsbridge: target=$TARGET deployment=$MACOSX_DEPLOYMENT_TARGET"
# 构建标签：唯一允许基础值是 nomihomo（mihomo GPLv3 已移除），
# 附加 Tailscale 官方 ts_omit_* 裁剪标签，去掉客户端与本桥接层不使用的
# 网页后台、Tailscale SSH、Taildrop、Taildrive、K8s/AWS/Linux 守护进程等模块
# （保留核心组网、DERP/DISCO、MagicDNS、双向访问、Exit Node、子网路由与 tsnet 必需的 serve/acme）。
TAGS="${TSBRIDGE_TAGS:-nomihomo}"
if [ "$TAGS" != "nomihomo" ]; then
    echo "错误：唯一允许的构建标签是 nomihomo（当前 TSBRIDGE_TAGS=${TAGS}）" >&2
    exit 1
fi
TS_OMIT_TAGS="ts_omit_webclient,ts_omit_ssh,ts_omit_taildrop,ts_omit_drive,ts_omit_kube,ts_omit_aws,ts_omit_cloud,ts_omit_bird,ts_omit_tap,ts_omit_iptables,ts_omit_dbus,ts_omit_networkmanager,ts_omit_resolved,ts_omit_sdnotify,ts_omit_linuxdnsfight,ts_omit_synology,ts_omit_androidbin,ts_omit_androiddns,ts_omit_flashappliance,ts_omit_relayserver,ts_omit_capture,ts_omit_appconnectors,ts_omit_c2n,ts_omit_clientupdate,ts_omit_completion,ts_omit_completion_scripts,ts_omit_doctor,ts_omit_cliconndiag,ts_omit_debug,ts_omit_debugeventbus,ts_omit_debugportmapper,ts_omit_desktop_sessions,ts_omit_logtail,ts_omit_netlog,ts_omit_syslog,ts_omit_posture,ts_omit_qrcodes,ts_omit_remoteconfig,ts_omit_runtimemetrics,ts_omit_clientmetrics,ts_omit_usermetrics,ts_omit_syspolicy,ts_omit_systray,ts_omit_tailnetlock,ts_omit_tpm,ts_omit_wakeonlan,ts_omit_webbrowser,ts_omit_ace,ts_omit_identityfederation,ts_omit_outboundproxy,ts_omit_portlist,ts_omit_unixsocketidentity"
FULL_TAGS="${TAGS},${TS_OMIT_TAGS}"
echo "构建标签: $FULL_TAGS"
gomobile bind -trimpath -target="$TARGET" -tags="$FULL_TAGS" -ldflags="-s -w" -o "$OUT" tsbridge

echo "已生成: $OUT"
du -sh "$OUT"
echo "Swift 模块名: Tsbridge（头文件见 \$OUT/macos-arm64_x86_64/Tsbridge.framework/Headers/Tsbridge.objc.h）"
