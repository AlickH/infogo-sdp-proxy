package tsbridge

import (
	"encoding/json"
	"fmt"
	"strings"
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

// orbit 的配置校验：非法 world/seed/重复 world 必须在联网之前被拒绝。
func TestOrbitConfigValidation(t *testing.T) {
	base := `"network":"ff00160050000000","stateDir":%q`
	cases := []struct {
		name  string
		orbit string
		want  string
	}{
		{"world 非十六进制", `[{"world":"zzzzzzzzzzzzzzzz","seed":"deadbeef01"}]`, "orbit"},
		{"world 长度错", `[{"world":"c000","seed":"deadbeef01"}]`, "orbit"},
		{"world 全零", `[{"world":"0000000000000000","seed":"deadbeef01"}]`, "orbit"},
		{"seed 非十六进制", `[{"world":"c00000000000abcd","seed":"xyz"}]`, "orbit"},
		{"seed 保留地址", `[{"world":"c00000000000abcd","seed":"0000000000"}]`, "orbit"},
		{"world 重复", `[{"world":"c00000000000abcd","seed":"deadbeef01"},{"world":"c00000000000abcd","seed":"deadbeef02"}]`, "duplicate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fmt.Sprintf(`{%s,"orbit":%s}`, fmt.Sprintf(base, t.TempDir()), tc.orbit)
			err := ZerotierStart(cfg)
			if err == nil {
				ZerotierStop()
				t.Fatalf("非法 orbit 应被拒绝")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误信息应包含 %q，实际 %v", tc.want, err)
			}
		})
	}
}

// 合法 orbit 在 ad-hoc 网络（无控制器）下也要能启动，并在 status 里回显。
// 真实 moon/controller 的 orbit 网络行为需要外部 ZeroTier controller，
// 见报告里的 [!] 说明。
func TestOrbitStatusAdHoc(t *testing.T) {
	dir := t.TempDir()
	cfg := fmt.Sprintf(`{"network":"ff00160050000000","stateDir":%q,
		"orbit":[{"world":"c00000000000abcd","seed":"deadbeef01"},
		         {"world":"d00000000000beef","seed":"deadbeef02"}]}`, dir)
	if err := ZerotierStart(cfg); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer ZerotierStop()
	raw := ZerotierStatus()
	var status map[string]any
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		t.Fatalf("status json: %v (%s)", err, raw)
	}
	orbits, _ := status["orbits"].([]any)
	if len(orbits) != 2 {
		t.Fatalf("status.orbits 应有 2 项: %s", raw)
	}
	first, _ := orbits[0].(map[string]any)
	if first["world"] != "c00000000000abcd" || first["seed"] != "deadbeef01" {
		t.Fatalf("orbit[0] = %v", first)
	}
	t.Logf("status: %s", raw)
}
