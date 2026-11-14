package zerotier

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestAdHocLifecycle(t *testing.T) {
	dir := t.TempDir()
	cfg := fmt.Sprintf(`{"network":"ff00160050000000","stateDir":%q}`, dir)
	if err := Start(cfg); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer Stop()

	var status map[string]any
	if err := json.Unmarshal([]byte(Status()), &status); err != nil {
		t.Fatalf("status json: %v (%s)", err, Status())
	}
	if status["running"] != true {
		t.Fatalf("running = %v", status["running"])
	}
	assigned, _ := status["assigned"].([]any)
	if len(assigned) == 0 {
		t.Fatalf("no assigned address: %s", Status())
	}
	t.Logf("status: %s", Status())

	reader := make(chan []byte, 1)
	go func() { reader <- ReadOutboundPacket() }()
	Stop()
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
	if err := Start(`{"network":"nope","stateDir":"/tmp/x"}`); err == nil {
		Stop()
		t.Fatal("expected invalid network error")
	}
}
