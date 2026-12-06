package tsbridge

import (
	"math/rand"
	"net/netip"
	"sync"
	"testing"
)

// TestPropWgBatchReadNoLoss verifies the batch Read packet-conservation invariant (39f68d4):
// across randomized queue depths and batch sizes, 100% of enqueued packets are read in exact FIFO order.
func TestPropWgBatchReadNoLoss(t *testing.T) {
	rng := rand.New(rand.NewSource(0x5EEDF1A3))
	const trials = 200
	bufs := make([][]byte, 64)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, 64)

	for trial := 0; trial < trials; trial++ {
		d := newWgPacketDevice()
		total := 1 + rng.Intn(wgQueueDepth-1)
		batchCap := 1 + rng.Intn(64)

		expected := make([][]byte, total)
		for i := 0; i < total; i++ {
			pkt := make([]byte, 24+rng.Intn(64))
			pkt[0] = 0x45
			pkt[1] = byte(i >> 8)
			pkt[2] = byte(i)
			expected[i] = pkt
			if err := d.enqueueCopy(pkt); err != nil {
				d.Close()
				t.Fatalf("trial %d enqueue %d: %v", trial, i, err)
			}
		}

		gotCount := 0
		for gotCount < total {
			n, err := d.Read(bufs[:batchCap], sizes[:batchCap], 16)
			if err != nil {
				d.Close()
				t.Fatalf("trial %d Read: %v", trial, err)
			}
			for j := 0; j < n; j++ {
				got := bufs[j][16 : 16+sizes[j]]
				want := expected[gotCount]
				if len(got) != len(want) || got[1] != want[1] || got[2] != want[2] {
					d.Close()
					t.Fatalf("trial %d pkt %d mismatch: got len=%d (%d,%d), want len=%d (%d,%d)",
						trial, gotCount, len(got), got[1], got[2], len(want), want[1], want[2])
				}
				gotCount++
			}
		}
		d.Close()
	}
}

// TestPropWgBatchWriteOrder verifies FIFO conservation on batch Write.
func TestPropWgBatchWriteOrder(t *testing.T) {
	rng := rand.New(rand.NewSource(0xBADC0FFE))
	for trial := 0; trial < 200; trial++ {
		d := newWgPacketDevice()
		count := 1 + rng.Intn(32)
		bufs := make([][]byte, count)
		for i := 0; i < count; i++ {
			b := make([]byte, 20+rng.Intn(32))
			b[0] = 0x45
			b[4] = byte(i)
			bufs[i] = b
		}
		n, err := d.Write(bufs, 0)
		if err != nil || n != count {
			d.Close()
			t.Fatalf("trial %d Write returned (%d, %v), want %d", trial, n, err, count)
		}
		for i := 0; i < count; i++ {
			got := <-d.out
			if len(got) != len(bufs[i]) || got[4] != bufs[i][4] {
				d.Close()
				t.Fatalf("trial %d out[%d] mismatch", trial, i)
			}
		}
		d.Close()
	}
}

// TestPropIsForNetstackIsolation verifies isForNetstack only accepts packets
// whose dst == state.local AND whose (proto, dstPort) was registered by netstack.
func TestPropIsForNetstackIsolation(t *testing.T) {
	rng := rand.New(rand.NewSource(0x12345678))
	local := netip.MustParseAddr("10.0.0.2")
	other := netip.MustParseAddr("10.0.0.3")
	state := &wgNetstackState{
		local: local,
		ports: make(map[uint32]struct{}),
	}

	for trial := 0; trial < 200; trial++ {
		proto := byte(6)
		if rng.Intn(2) == 1 {
			proto = 17
		}
		srcPort := uint16(1024 + rng.Intn(30000))
		dstPort := uint16(1024 + rng.Intn(30000))

		// Register outbound packet
		outPkt := make([]byte, 28)
		outPkt[0] = 0x45
		outPkt[9] = proto
		outPkt[20] = byte(srcPort >> 8)
		outPkt[21] = byte(srcPort)
		state.noteOutboundPort(outPkt)

		// Matching return packet to local:srcPort -> must be true
		inMatch := make([]byte, 28)
		inMatch[0] = 0x45
		inMatch[9] = proto
		copy(inMatch[16:20], local.AsSlice())
		inMatch[22] = byte(srcPort >> 8)
		inMatch[23] = byte(srcPort)
		if !isForNetstack(inMatch, state) {
			t.Fatalf("trial %d: matching return packet was not steered to netstack", trial)
		}

		// Packet to different IP -> must be false
		inWrongIP := append([]byte(nil), inMatch...)
		copy(inWrongIP[16:20], other.AsSlice())
		if isForNetstack(inWrongIP, state) {
			t.Fatalf("trial %d: packet to non-local IP falsely steered to netstack", trial)
		}

		// Unregistered port (dstPort != srcPort) -> must be false
		if dstPort != srcPort {
			inUnreg := append([]byte(nil), inMatch...)
			inUnreg[22] = byte(dstPort >> 8)
			inUnreg[23] = byte(dstPort)
			// Only assert if not previously registered
			key := uint32(proto)<<16 | uint32(dstPort)
			state.portsMu.RLock()
			_, already := state.ports[key]
			state.portsMu.RUnlock()
			if !already && isForNetstack(inUnreg, state) {
				t.Fatalf("trial %d: unregistered port %d falsely steered to netstack", trial, dstPort)
			}
		}
	}
}

// TestPropWgTableConcurrentSnapshot verifies concurrent wgNewDevice/wgDeviceFor/wgReleaseDevice under -race.
func TestPropWgTableConcurrentSnapshot(t *testing.T) {
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				id := wgNewDevice()
				if d := wgDeviceFor(id); d == nil {
					t.Errorf("wgDeviceFor(%d) returned nil right after wgNewDevice", id)
				}
				wgReleaseDevice(id)
			}
		}()
	}
	wg.Wait()
}

// TestWitnessIsForNetstackEmptySlicePanic witnesses the implicit slice-bounds bug at tsbridge/wgdevice.go:203.
func TestWitnessIsForNetstackEmptySlicePanic(t *testing.T) {
	state := &wgNetstackState{
		local: netip.MustParseAddr("10.0.0.2"),
		ports: make(map[uint32]struct{}),
	}
	panicked := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
			}
		}()
		_ = isForNetstack([]byte{}, state)
	}()
	if !panicked {
		t.Fatalf("expected isForNetstack([]byte{}, state) to panic on HEAD, but it did not")
	}
}
