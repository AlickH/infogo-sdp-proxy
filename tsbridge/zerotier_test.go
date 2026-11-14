package tsbridge

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestAdHocLifecycle(t *testing.T) {
	dir := t.TempDir()
	cfg := fmt.Sprintf(`{"network":"ff00160050000000","stateDir":%q}`, dir)
	if err := ZerotierStart(cfg); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer ZerotierStop()

	var status map[string]any
	if err := json.Unmarshal([]byte(ZerotierStatus()), &status); err != nil {
		t.Fatalf("status json: %v (%s)", err, ZerotierStatus())
	}
	if status["running"] != true {
		t.Fatalf("running = %v", status["running"])
	}
	assigned, _ := status["assigned"].([]any)
	if len(assigned) == 0 {
		t.Fatalf("no assigned address: %s", ZerotierStatus())
	}
	t.Logf("status: %s", ZerotierStatus())

	reader := make(chan []byte, 1)
	go func() { reader <- ZerotierReadOutboundPacket() }()
	ZerotierStop()
	select {
	case packet := <-reader:
		if packet != nil {
			t.Fatalf("expected nil after stop, got %d bytes", len(packet))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ReadOutboundPacket did not unblock on Stop")
	}
}

func TestBadConfig(t *testing.T) {
	if err := ZerotierStart(`{"network":"nope","stateDir":"/tmp/x"}`); err == nil {
		ZerotierStop()
		t.Fatal("expected invalid network error")
	}
}
