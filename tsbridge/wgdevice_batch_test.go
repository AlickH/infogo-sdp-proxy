package tsbridge

import (
	"errors"
	"testing"
)

// 内存 TUN 的批量读：一次 Read 应取出“已就绪的一批”包，保持顺序与长度。
func TestWgPacketDeviceBatchRead(t *testing.T) {
	d := newWgPacketDevice()
	defer d.Close()

	payloads := [][]byte{
		{0x45, 0x00, 0x00, 0x14, 1},
		{0x45, 0x00, 0x00, 0x14, 2},
		{0x45, 0x00, 0x00, 0x14, 3},
	}
	for _, p := range payloads {
		if err := d.enqueueCopy(p); err != nil {
			t.Fatalf("enqueueCopy: %v", err)
		}
	}

	bufs := make([][]byte, wgBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, wgBatchSize)
	const offset = 16
	n, err := d.Read(bufs, sizes, offset)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if n != len(payloads) {
		t.Fatalf("批量读出 %d 个包，期望 %d（已入队的都应一次取出）", n, len(payloads))
	}
	for i, want := range payloads {
		got := bufs[i][offset : offset+sizes[i]]
		if len(got) != len(want) || got[len(got)-1] != want[len(want)-1] {
			t.Fatalf("第 %d 个包内容/长度不符：got=%v want=%v", i, got, want)
		}
	}
}

// 批量写：wireguard-go 可能一次交多个已解密包，顺序与内容必须保持。
func TestWgPacketDeviceBatchWrite(t *testing.T) {
	d := newWgPacketDevice()
	defer d.Close()

	bufs := [][]byte{
		{0x45, 0, 0, 20, 1},
		{0x45, 0, 0, 20, 2},
	}
	n, err := d.Write(bufs, 0)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != len(bufs) {
		t.Fatalf("Write 返回 %d，期望 %d", n, len(bufs))
	}
	for i := range bufs {
		select {
		case got := <-d.out:
			if len(got) == 0 || got[len(got)-1] != bufs[i][len(bufs[i])-1] {
				t.Fatalf("第 %d 个包顺序/内容不符：got=%v want=%v", i, got, bufs[i])
			}
		default:
			t.Fatalf("第 %d 个包没取到", i)
		}
	}
}

// BatchSize 必须 > 1，否则上游 TUN reader 仍逐包读。
func TestWgPacketDeviceBatchSize(t *testing.T) {
	d := newWgPacketDevice()
	defer d.Close()
	if got := d.BatchSize(); got != wgBatchSize || got <= 1 {
		t.Fatalf("BatchSize=%d，期望 %d", got, wgBatchSize)
	}
}

// enqueueCopy 测试用：走生产入队路径（带计数与队列满语义）。
func (d *wgPacketDevice) enqueueCopy(pkt []byte) error {
	select {
	case d.in <- append([]byte(nil), pkt...):
		d.inEnqueued.Add(1)
		return nil
	case <-d.closed:
		return errors.New("device closed")
	default:
		d.inDropped.Add(1)
		return errors.New("queue full")
	}
}

// 批量读不能丢包：入队 100 个带序号的小包，循环 Read 直到取满，
// 序号集合必须完整（回归：selftest 的 udp-stream 曾少量丢包）。
func TestWgPacketDeviceBatchReadNoLoss(t *testing.T) {
	d := newWgPacketDevice()
	defer d.Close()
	const total = 100
	for i := 0; i < total; i++ {
		pkt := make([]byte, 40)
		pkt[0] = 0x45
		pkt[1] = byte(i)
		if err := d.enqueueCopy(pkt); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	bufs := make([][]byte, wgBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, wgBatchSize)
	seen := map[byte]bool{}
	rounds := 0
	for len(seen) < total {
		rounds++
		if rounds > 20 {
			t.Fatalf("Read 循环 %d 轮仍未取满（已取 %d/%d）", rounds, len(seen), total)
		}
		n, err := d.Read(bufs, sizes, 0)
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		if n == 0 {
			t.Fatalf("Read 返回 0（还有 %d 个未取）", total-len(seen))
		}
		for i := 0; i < n; i++ {
			seen[bufs[i][1]] = true
		}
	}
	if len(seen) != total {
		t.Fatalf("只取到 %d/%d 个包", len(seen), total)
	}
}
