package tsbridge

import (
	"strings"
	"sync"
	"testing"
)

// 设备表快照：创建/释放后热路径必须立刻看到新状态，不存在的句柄返回 nil。
func TestWgDeviceTablePublish(t *testing.T) {
	wgResetDevice()
	d0 := wgGetDevice()
	if d0 == nil {
		t.Fatal("句柄 0 应创建默认设备")
	}
	if got := wgDeviceFor(0); got != d0 {
		t.Fatalf("句柄 0 快照不一致：%p != %p", got, d0)
	}

	id := wgNewDevice()
	if got := wgDeviceFor(id); got == nil {
		t.Fatal("新句柄不在快照里")
	}
	if got := wgDeviceFor(id + 1000); got != nil {
		t.Fatal("不存在的句柄应返回 nil")
	}
	wgReleaseDevice(id)
	if got := wgDeviceFor(id); got != nil {
		t.Fatal("release 后句柄仍可见")
	}
	wgReleaseDevice(0)
}

// 并发读设备表 + 并发创建/释放：用 -race 跑，验证原子快照没有数据竞争。
func TestWgDeviceLookupConcurrent(t *testing.T) {
	wgResetDevice()
	if wgGetDevice() == nil {
		t.Fatal("默认设备创建失败")
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = wgDeviceFor(0)
				_ = wgDeviceFor(1)
				_ = WgStatsOn(0)
				// 队列 512 会很快满，返回错误正是预期路径之一
				_ = WgDeliverInboundPacketOn(0, []byte{0x45, 0, 0, 20})
			}
		}()
	}
	for i := 0; i < 50; i++ {
		id := wgNewDevice()
		wgReleaseDevice(id)
	}
	close(stop)
	wg.Wait()
	wgReleaseDevice(0)
}

// 数据面计数：Write（解密产出）走 out 队列，WgReadOutboundPacketOn 取出，
// WgStatsOn 的 out_enqueued 必须同步增长。
func TestWgStatsCounters(t *testing.T) {
	wgResetDevice()
	d := wgGetDevice()
	if d == nil {
		t.Fatal("默认设备创建失败")
	}
	pkt := []byte{0x45, 0, 0, 20}
	if _, err := d.Write([][]byte{pkt}, 0); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := WgReadOutboundPacketOn(0)
	if len(got) != len(pkt) {
		t.Fatalf("读出包长度 %d，期望 %d", len(got), len(pkt))
	}
	stats := WgStatsOn(0)
	if !strings.Contains(stats, "out_enqueued=1") {
		t.Fatalf("out_enqueued 未增长：%s", stats)
	}
	if !strings.Contains(stats, "queue_depth=512") {
		t.Fatalf("queue_depth 缺失：%s", stats)
	}
	if WgDecryptedCount() != 1 {
		t.Fatalf("WgDecryptedCount=%d，期望 1", WgDecryptedCount())
	}
	wgReleaseDevice(0)
}
