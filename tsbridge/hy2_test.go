package tsbridge

import "testing"

func TestParseHy2Bandwidth(t *testing.T) {
	cases := []struct {
		raw  any
		want uint64
	}{
		{float64(5000), 625_000_000},       // mihomo: 5000 Mbps
		{"5000", 625_000_000},
		{"100 Mbps", 12_500_000},
		{"12.5 MB/s", 12_500_000},
		{"1000 kbps", 125_000},
		{"", 0},
		{"abc", 0},
	}
	for _, c := range cases {
		got := bandwidthField(map[string]any{"up": c.raw}, "up")
		if got != c.want {
			t.Errorf("bandwidthField(%v) = %d, want %d", c.raw, got, c.want)
		}
	}
	cfg, err := parseHy2Config(map[string]any{
		"server": "example.com", "port": float64(443), "password": "p",
		"up": float64(5000), "down": "1000",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UpBps != 625_000_000 || cfg.DownBps != 125_000_000 {
		t.Fatalf("up/down = %d/%d", cfg.UpBps, cfg.DownBps)
	}
}
