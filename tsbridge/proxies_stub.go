
package tsbridge

// nomihomo 构建：不链接 mihomo（GPLv3），只保留原生协议。
// 未迁移的协议（SSR 的 auth/obfs 组合、VMess alterId>0、TUIC UDP、
// shadowquic/openvpn/masque 等）在这个构建里不可用，ProxyNew 返回明确错误。

import "fmt"

func ProxyNew(configJSON string) (int32, error) {
	return -1, fmt.Errorf("此构建未包含 mihomo（nomihomo），该协议不可用")
}

func ProxyClose(handle int32) {}

func ProxyType(handle int32) string { return "" }

func ProxyDial(handle int32, host string, port int32, timeoutMS int32) int32 {
	return -1
}

func ProxyTest(handle int32, host string, port int32, timeoutMS int32) int64 {
	return -1
}
