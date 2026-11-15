package tsbridge

import (
	"encoding/base64"
	"testing"
)

func TestParseHy1Config(t *testing.T) {
	base := map[string]any{
		"server": "example.com", "port": float64(443),
		"up": "100 Mbps", "down": "50 Mbps",
	}
	cfg, err := parseHy1Config(base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UpBps != 12_500_000 || cfg.DownBps != 6_250_000 {
		t.Fatalf("up/down = %d/%d", cfg.UpBps, cfg.DownBps)
	}
	if cfg.SNI != "example.com" {
		t.Fatalf("sni = %q", cfg.SNI)
	}
	if len(cfg.ALPN) != 1 || cfg.ALPN[0] != "hysteria" {
		t.Fatalf("alpn = %v", cfg.ALPN)
	}
	if len(cfg.Auth) != 0 {
		t.Fatalf("auth 应为空")
	}

	// auth 是 base64（mihomo 语义），auth-str 是明文；auth 优先。
	cfg, err = parseHy1Config(map[string]any{
		"server": "example.com", "port": float64(443),
		"up-speed": float64(100), "down-speed": float64(100),
		"auth":     base64.StdEncoding.EncodeToString([]byte("token")),
		"auth-str": "ignored",
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(cfg.Auth) != "token" {
		t.Fatalf("auth = %q", cfg.Auth)
	}
	if cfg.UpBps != 12_500_000 {
		t.Fatalf("up-speed 换算错误: %d", cfg.UpBps)
	}

	cfg, err = parseHy1Config(map[string]any{
		"server": "example.com", "port": float64(443),
		"up": "100 Mbps", "down": "50 Mbps", "auth-str": "plain",
		"alpn": "hysteria,foo",
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(cfg.Auth) != "plain" {
		t.Fatalf("auth-str = %q", cfg.Auth)
	}
	if len(cfg.ALPN) != 2 || cfg.ALPN[1] != "foo" {
		t.Fatalf("alpn = %v", cfg.ALPN)
	}

	bad := []map[string]any{
		{"server": "x", "port": float64(443), "down": "1 Mbps"}, // 缺 up
		{"server": "x", "port": float64(443), "up": "1 Mbps"},   // 缺 down
		{"server": "x", "port": float64(0), "up": "1 Mbps", "down": "1 Mbps"},
		{"server": "x", "port": float64(443), "up": "1 Mbps", "down": "1 Mbps",
			"obfs": "pw"},
		{"server": "x", "port": float64(443), "up": "1 Mbps", "down": "1 Mbps",
			"protocol": "wechat"},
		{"server": "x", "port": float64(443), "up": "1 Mbps", "down": "1 Mbps",
			"ports": "1000-2000"},
	}
	for _, mapping := range bad {
		if _, err := parseHy1Config(mapping); err == nil {
			t.Fatalf("应当拒绝: %v", mapping)
		}
	}
}

func TestHy1UDPFramingRoundTrip(t *testing.T) {
	message := hy1UDPMessage{Host: "example.com", Port: 53,
		Data: []byte("dns payload")}
	frame := encodeHy1UDPMessage(7, message, 0, 0, 1)
	parsed, ok := parseHy1UDPFrame(frame)
	if !ok {
		t.Fatal("解析失败")
	}
	if parsed.sessionID != 7 || parsed.message.Host != "example.com" ||
		parsed.message.Port != 53 || string(parsed.message.Data) != "dns payload" ||
		parsed.fragCount != 1 {
		t.Fatalf("解析结果不一致: %+v", parsed)
	}

	// 分片：按 40 字节上限切，重组后应与原文一致。
	large := hy1UDPMessage{Host: "a", Port: 9,
		Data: []byte("0123456789abcdefghijklmnopqrstuvwxyz")}
	fragments := fragmentHy1UDPMessage(3, large, 40)
	if len(fragments) < 2 {
		t.Fatalf("应该分片，实际 %d 片", len(fragments))
	}
	defragger := &hy1Defragger{}
	var assembled *hy1UDPMessage
	for _, fragment := range fragments {
		parsed, ok := parseHy1UDPFrame(fragment)
		if !ok {
			t.Fatal("分片解析失败")
		}
		if message := defragger.Feed(parsed); message != nil {
			assembled = message
		}
	}
	if assembled == nil {
		t.Fatal("分片未重组")
	}
	if string(assembled.Data) != string(large.Data) {
		t.Fatalf("重组数据不一致: %q", assembled.Data)
	}
}
