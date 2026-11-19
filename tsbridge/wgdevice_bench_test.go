package tsbridge

import (
	"sync"
	"sync/atomic"
	"testing"
)

// 多 handle 并发投递基准（清单 5.3）。
//
// 只测热路径本身：WgDeliverInboundPacketOn 的「读设备表 + 入队等待」。
// 每个设备的 in 队列由后台协程排空，保证测的不是「队列满了快速报错」。
//
// 对照项 benchLegacyLookup 用旧实现的形态（每包 sync.Mutex + map 读）
// 做同样的事，用来量化「设备表无锁快照」去掉了多少串行化成本——
// 它是同代码形态的模拟，不是 git 历史版本，这一点在结果里注明。
func benchmarkDeliver(b *testing.B, handles int, parallel bool) {
	b.Helper()
	ids := make([]int32, handles)
	devs := make([]*wgPacketDevice, handles)
	stops := make([]chan struct{}, handles)
	var wg sync.WaitGroup
	for i := 0; i < handles; i++ {
		ids[i] = wgNewDevice()
		devs[i] = wgDeviceFor(ids[i])
		d := devs[i]
		stop := make(chan struct{})
		stops[i] = stop
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				case <-d.in:
				}
			}
		}()
	}
	pkt := make([]byte, 1200)
	var next uint64
	b.ResetTimer()
	if parallel {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				i := int(atomic.AddUint64(&next, 1)) % handles
				_ = WgDeliverInboundPacketOn(ids[i], pkt)
			}
		})
	} else {
		for i := 0; i < b.N; i++ {
			_ = WgDeliverInboundPacketOn(ids[0], pkt)
		}
	}
	b.StopTimer()
	for _, stop := range stops {
		close(stop)
	}
	wg.Wait()
	for _, id := range ids {
		wgReleaseDevice(id)
	}
}

func BenchmarkWgDeliverSingleHandle(b *testing.B) {
	benchmarkDeliver(b, 1, false)
}

func BenchmarkWgDeliver8HandlesParallel(b *testing.B) {
	benchmarkDeliver(b, 8, true)
}

// benchLegacyLookup 复刻旧设备表的读法：全局 mutex + map。
func benchLegacyLookup(b *testing.B, handles int, parallel bool) {
	b.Helper()
	var mu sync.Mutex
	table := make(map[int32]*wgPacketDevice, handles)
	for i := 0; i < handles; i++ {
		table[int32(i)] = newWgPacketDevice()
	}
	var next uint64
	b.ResetTimer()
	if parallel {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				i := int32(atomic.AddUint64(&next, 1)) % int32(handles)
				mu.Lock()
				d := table[i]
				mu.Unlock()
				_ = d
			}
		})
	} else {
		for i := 0; i < b.N; i++ {
			mu.Lock()
			d := table[0]
			mu.Unlock()
			_ = d
		}
	}
}

func BenchmarkLegacyLookupSingle(b *testing.B) { benchLegacyLookup(b, 1, false) }
func BenchmarkLegacyLookup8Parallel(b *testing.B) {
	benchLegacyLookup(b, 8, true)
}

// 现实现（原子快照）的同形态对照：只读快照 + map。
func benchAtomicLookup(b *testing.B, handles int, parallel bool) {
	b.Helper()
	ids := make([]int32, handles)
	for i := 0; i < handles; i++ {
		ids[i] = wgNewDevice()
	}
	var next uint64
	b.ResetTimer()
	if parallel {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				i := int(atomic.AddUint64(&next, 1)) % handles
				_ = wgDeviceFor(ids[i])
			}
		})
	} else {
		for i := 0; i < b.N; i++ {
			_ = wgDeviceFor(ids[0])
		}
	}
	b.StopTimer()
	for _, id := range ids {
		wgReleaseDevice(id)
	}
}

func BenchmarkAtomicLookupSingle(b *testing.B) { benchAtomicLookup(b, 1, false) }
func BenchmarkAtomicLookup8Parallel(b *testing.B) {
	benchAtomicLookup(b, 8, true)
}

// 出向读路径基准：生产者持续向 out 队列投包，消费者用单包/批量 API 取。
// 对应清单 5.3 的「双向」——入向投递在 BenchmarkWgDeliver*，这里测出向。
func benchmarkRead(b *testing.B, maxBatch int32, parallel bool) {
	b.Helper()
	id := wgNewDevice()
	d := wgDeviceFor(id)
	stop := make(chan struct{})
	var prod sync.WaitGroup
	prod.Add(1)
	go func() {
		defer prod.Done()
		pkt := []byte{0x45, 0, 0, 20}
		for {
			select {
			case <-stop:
				return
			default:
			}
			select {
			case d.out <- append([]byte(nil), pkt...):
				d.outEnqueued.Add(1)
			default:
			}
		}
	}()
	b.ResetTimer()
	consumed := int64(0)
	if parallel {
		var total atomic.Int64
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				out := WgReadOutboundPacketsOn(id, maxBatch)
				if len(out) > 0 {
					total.Add(1)
				}
			}
		})
		consumed = total.Load()
	} else {
		for i := 0; i < b.N; i++ {
			if out := WgReadOutboundPacketsOn(id, maxBatch); len(out) > 0 {
				consumed++
			}
		}
	}
	b.StopTimer()
	close(stop)
	prod.Wait()
	wgReleaseDevice(id)
	_ = consumed
}

func BenchmarkWgReadSingle(b *testing.B)       { benchmarkRead(b, 1, false) }
func BenchmarkWgReadBatch32(b *testing.B)      { benchmarkRead(b, 32, false) }
func BenchmarkWgReadBatch32Parallel(b *testing.B) { benchmarkRead(b, 32, true) }
