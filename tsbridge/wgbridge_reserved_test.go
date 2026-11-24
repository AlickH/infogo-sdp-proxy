package tsbridge

import (
	"testing"

	"github.com/metacubex/wireguard-go/conn"
)

type stubBind struct {
	sent     [][]byte
	incoming [][]byte
}

func (s *stubBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n := 0
		for i, src := range s.incoming {
			if i >= len(packets) {
				break
			}
			copy(packets[i], src)
			sizes[i] = len(src)
			n++
		}
		return n, nil
	}
	return []conn.ReceiveFunc{fn}, port, nil
}
func (s *stubBind) Close() error                                 { return nil }
func (s *stubBind) SetMark(mark uint32) error                    { return nil }
func (s *stubBind) ParseEndpoint(string) (conn.Endpoint, error)  { return nil, nil }
func (s *stubBind) BatchSize() int                               { return 4 }
func (s *stubBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	for _, b := range bufs {
		cp := append([]byte(nil), b...)
		s.sent = append(s.sent, cp)
	}
	return nil
}

func TestWGReservedBindSendAndReceive(t *testing.T) {
	stub := &stubBind{
		incoming: [][]byte{
			{0x04, 0xAA, 0xBB, 0xCC, 0x11, 0x22},
			{0x01, 0x02, 0x03}, // <= 3 bytes untouched
		},
	}
	bind := &wgReservedBind{Bind: stub, reserved: [3]byte{10, 20, 30}}

	// 1. Send rewrites pkt[1..3]
	out := [][]byte{{0x01, 0x00, 0x00, 0x00, 0x99}}
	if err := bind.Send(out, nil); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if len(stub.sent) != 1 || stub.sent[0][1] != 10 || stub.sent[0][2] != 20 || stub.sent[0][3] != 30 {
		t.Fatalf("Send did not write reserved bytes: %v", stub.sent)
	}

	// 2. Open receive clears pkt[1..3] for len > 3
	fns, _, err := bind.Open(0)
	if err != nil || len(fns) != 1 {
		t.Fatalf("Open failed: err=%v len=%d", err, len(fns))
	}
	pkts := [][]byte{make([]byte, 16), make([]byte, 16)}
	sizes := make([]int, 2)
	eps := make([]conn.Endpoint, 2)
	n, err := fns[0](pkts, sizes, eps)
	if err != nil || n != 2 {
		t.Fatalf("Receive failed: n=%d err=%v", n, err)
	}
	if pkts[0][0] != 0x04 || pkts[0][1] != 0 || pkts[0][2] != 0 || pkts[0][3] != 0 || pkts[0][4] != 0x11 {
		t.Fatalf("Receive did not zero pkt[1..3]: %v", pkts[0][:sizes[0]])
	}
	if pkts[1][1] != 0x02 || pkts[1][2] != 0x03 {
		t.Fatalf("Short packet should remain untouched: %v", pkts[1][:sizes[1]])
	}
}
