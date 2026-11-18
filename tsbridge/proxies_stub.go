
package tsbridge

// mihomo（GPLv3）已从产物移除。Swift 侧不再调用 ProxyNew；这里只保留
// 旧的 C 符号以免已缓存的 framework 头文件链接失败。未原生化的类型
// 在 StreamProxyEngine 注册阶段就会明确失败，不会走到这里。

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
