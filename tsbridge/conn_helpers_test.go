package tsbridge

// 原生连接句柄的读测试辅助。SSH 的 Go 实现删除后，hy1/hy2 的 E2E 测试
// 仍然用同一套 ConnRead/ConnClosed 句柄。

import (
	"testing"
	"time"
)

func readExactly(t *testing.T, handle int32, size int) []byte {
	t.Helper()
	out := make([]byte, 0, size)
	deadline := time.Now().Add(5 * time.Second)
	for len(out) < size {
		if time.Now().After(deadline) {
			t.Fatalf("读取超时，已收到 %d/%d 字节", len(out), size)
		}
		chunk := ConnRead(handle, int32(size-len(out)))
		if len(chunk) == 0 {
			if ConnClosed(handle) {
				t.Fatalf("连接提前关闭，已收到 %d/%d 字节", len(out), size)
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		out = append(out, chunk...)
	}
	return out
}
