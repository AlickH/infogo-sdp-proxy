//go:build !nomihomo

package tsbridge

// 协议类型表的权威测试。
//
// 配置文件里允许的类型名必须在这里有对应条目——写错类型名不会在配置
// 校验时被发现（引擎照样创建，只是构造失败），所以用这个测试兜住。
//
// 注意 https / socks5-tls / shadowsocks 是**用户写法**，Swift 侧会翻译成
// mihomo 的 http+tls / socks5+tls / ss。这里测的是翻译后的目标类型。

import (
	"encoding/json"
	"testing"
)

func TestProxyTypeConstructs(t *testing.T) {
	cases := []struct {
		typ    string
		fields map[string]any
	}{
		// 标准代理协议
		{"http", map[string]any{"server": "1.2.3.4", "port": 8080}},
		{"http", map[string]any{"server": "1.2.3.4", "port": 443, "tls": true}},
		{"socks5", map[string]any{"server": "1.2.3.4", "port": 1080}},
		{"socks5", map[string]any{"server": "1.2.3.4", "port": 1080, "tls": true}},
		{"ssh", map[string]any{"server": "1.2.3.4", "port": 22,
			"username": "u", "private-key": sshTestKey}},
		{"masque", map[string]any{"server": "1.2.3.4", "port": 443,
			"private-key": masqueTestKey, "public-key": masqueTestPub, "ip": "10.0.0.3/32"}},

		// 社区协议
		{"trojan", map[string]any{"server": "1.2.3.4", "port": 443, "password": "x"}},
		{"ss", map[string]any{"server": "1.2.3.4", "port": 8388,
			"cipher": "aes-128-gcm", "password": "x"}},
		{"vmess", map[string]any{"server": "1.2.3.4", "port": 443,
			"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": 0, "cipher": "auto"}},
		{"vless", map[string]any{"server": "1.2.3.4", "port": 443,
			"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}},
		{"snell", map[string]any{"server": "1.2.3.4", "port": 443, "psk": "x", "version": 2}},
		{"tuic", map[string]any{"server": "1.2.3.4", "port": 443,
			"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "password": "x"}},
		{"hysteria2", map[string]any{"server": "1.2.3.4", "port": 443, "password": "x"}},
		{"anytls", map[string]any{"server": "1.2.3.4", "port": 443, "password": "x"}},
	}

	for _, c := range cases {
		name := c.typ
		if v, ok := c.fields["tls"]; ok && v == true {
			name += "-tls"
		}
		t.Run(name, func(t *testing.T) {
			cfg := map[string]any{"name": "t-" + name, "type": c.typ}
			for k, v := range c.fields {
				cfg[k] = v
			}
			b, _ := json.Marshal(cfg)
			h, err := ProxyNew(string(b))
			if err != nil {
				t.Fatalf("构造 %s 失败: %v", c.typ, err)
			}
			defer ProxyClose(h)
			if got := ProxyType(h); got == "" {
				t.Fatal("ProxyType 返回空")
			} else {
				t.Logf("%s → %s", c.typ, got)
			}
		})
	}
}

// TestHTTPSIsNotAType 记录一个已经踩过的坑：mihomo 没有 https 类型。
// 若哪天有人把 https 塞进 engineKind 的透传分支，这个测试会提醒他。
func TestHTTPSIsNotAType(t *testing.T) {
	b, _ := json.Marshal(map[string]any{
		"name": "x", "type": "https", "server": "1.2.3.4", "port": 443,
	})
	if _, err := ProxyNew(string(b)); err == nil {
		t.Fatal("mihomo 不应该接受 https 作为独立类型；应翻译成 http + tls")
	}
}

// 测试用的密钥材料。ssh 需要合法 OpenSSH 私钥、masque 需要 EC 私钥，
// 否则构造阶段就会失败——那种失败与「类型名是否正确」无关，会把
// 真正要测的东西掩盖掉。
const sshTestKey = `-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACB5+nxjo0xbHsh4Ch26sOh7OkoaFo+DIdRjlUvhLeeUaQAAAJgJoWMgCaFj
IAAAAAtzc2gtZWQyNTUxOQAAACB5+nxjo0xbHsh4Ch26sOh7OkoaFo+DIdRjlUvhLeeUaQ
AAAEC5CHqJCf0rctlQNtzS6Lsu8L4pphpMn301HqOtjJEPmHn6fGOjTFseyHgKHbqw6Hs6
ShoWj4Mh1GOVS+Et55RpAAAAEGFsaWNrQEFNYWMubG9jYWwBAgMEBQ==
-----END OPENSSH PRIVATE KEY-----
`

const masqueTestKey = `MHcCAQEEICLD/7/X4qt23XaZpapZaxznNVUu7OBTtbGO4iysWRzioAoGCCqGSM49AwEHoUQDQgAEeX/su9wfzqMGWAG+b+2WYrhLUyY7WeA62QAIuk3/FhRIv1WVUTLMiwB/xb64pWOry0kTK4N5JzcQcaAvRGkTMA==`

const masqueTestPub = `MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeX/su9wfzqMGWAG+b+2WYrhLUyY7WeA62QAIuk3/FhRIv1WVUTLMiwB/xb64pWOry0kTK4N5JzcQcaAvRGkTMA==`

// TestWeakTypedConfig 配置里的数字写成字符串也应被接受。
//
// mihomo 的 decoder 开了 WeaklyTypedInput，所以 Swift 侧不需要把
// "443" 转成 443。这个测试把这个依赖关系钉住：哪天换了参数来源或
// 改了 decoder 选项，这里会先报出来。
func TestWeakTypedConfig(t *testing.T) {
	cfg := map[string]any{
		"name": "weak", "type": "socks5",
		"server": "1.2.3.4",
		"port":   "1080",     // 字符串而非数字
	}
	b, _ := json.Marshal(cfg)
	h, err := ProxyNew(string(b))
	if err != nil {
		t.Fatalf("字符串形式的 port 应被接受: %v", err)
	}
	ProxyClose(h)
}
