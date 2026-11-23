// Chrome 120 形态 ClientHello 的 uTLS 参考生成器。
//
// 用途：给 scripts/run-client-fingerprint-selftest.sh 提供"真 uTLS"字节，
// 与本项目 RealityTLS.mm 自建的 Chrome 指纹 ClientHello 做逐字段对比。
//
// 关键点：
//   - 用的是 mihomo v1.19.34 实际依赖的 metacubex/utls（不是 upstream 的另一份
//     实现），所以参考就是 mihomo `client-fingerprint` 的真实渲染器；
//   - `canonical` 用 uTLS 的 Chrome 120 规格、但**不调用** uTLS 的
//     ShuffleChromeTLSExtensions，从而得到确定性的扩展顺序，便于逐字节比；
//     真 Chrome/uTLS 每次连接会随机打乱非 GREASE/padding 扩展，`stock` 就是
//     这种随机顺序的 HelloChrome_120，用来验证"扩展集合一致、顺序属于打乱空间"；
//   - ECH GREASE 的 payload 长度在 Chrome 里从 4 个值里随机挑。为了得到可
//     逐字节对比的参考，canonical 对每个长度（wire 144/176/208/240）各生成
//     一份（CandidatePayloadLens 传 128/160/192/224，AES-128-GCM 加 16 字节 tag）。
//
// 输出（stdout，JSON）：
//   {"sni":"...","canonical":[{"wire_payload":144,"hello":"<hex>"},...],
//    "stock":{"hello":"<hex>"}}
// hello 是握手消息（含 4 字节握手头），与线上 TLS 记录去掉 5 字节记录头后的
// 字节一一对应。
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"

	utls "github.com/metacubex/utls"
)

// 与 scripts/run-client-fingerprint-selftest.sh 里的 SNI 保持一致；Chrome 的
// ClientHello 长度会随 SNI 变化，padding 是否出现也跟着变，必须同 SNI 才可比。
const defaultSNI = "example.com"

type canonicalHello struct {
	WirePayload int    `json:"wire_payload"`
	Hello       string `json:"hello"`
}

type output struct {
	SNI       string           `json:"sni"`
	Canonical []canonicalHello `json:"canonical"`
	Stock     struct {
		Hello string `json:"hello"`
	} `json:"stock"`
}

// chrome120Spec 是 uTLS `HelloChrome_120` 的规格，扩展顺序为声明顺序
// （没有 ShuffleChromeTLSExtensions），ECH GREASE 的 payload 长度固定。
func chrome120Spec(payloadLenBeforeTag uint16) *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		CipherSuites: []uint16{
			utls.GREASE_PLACEHOLDER,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []byte{0x00},
		Extensions: []utls.TLSExtension{
			&utls.UtlsGREASEExtension{},
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.GREASE_PLACEHOLDER,
				utls.X25519,
				utls.CurveP256,
				utls.CurveP384,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0x00}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
			&utls.StatusRequestExtension{},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256,
				utls.PSSWithSHA256,
				utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA384,
				utls.PKCS1WithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA512,
			}},
			&utls.SCTExtension{},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.CurveID(utls.GREASE_PLACEHOLDER), Data: []byte{0}},
				{Group: utls.X25519},
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.SupportedVersionsExtension{Versions: []uint16{
				utls.GREASE_PLACEHOLDER,
				utls.VersionTLS13,
				utls.VersionTLS12,
			}},
			&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{
				utls.CertCompressionBrotli,
			}},
			&utls.ApplicationSettingsExtension{SupportedProtocols: []string{"h2"}},
			&utls.GREASEEncryptedClientHelloExtension{
				CandidatePayloadLens: []uint16{payloadLenBeforeTag},
			},
			&utls.UtlsGREASEExtension{},
			&utls.UtlsPaddingExtension{GetPaddingLen: utls.BoringPaddingStyle},
		},
	}
}

// buildCanonical 用给定规格渲染一条 ClientHello（只构造、不联网）。
func buildCanonical(spec *utls.ClientHelloSpec, sni string) ([]byte, error) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	config := &utls.Config{
		ServerName:         sni,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true,
	}
	uconn := utls.UClient(client, config, utls.HelloCustom)
	if err := uconn.ApplyPreset(spec); err != nil {
		return nil, fmt.Errorf("ApplyPreset: %w", err)
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("BuildHandshakeState: %w", err)
	}
	return append([]byte(nil), uconn.HandshakeState.Hello.Raw...), nil
}

// buildStock 用 uTLS 原样的 HelloChrome_120（含随机扩展打乱、随机 ECH payload）。
func buildStock(sni string) ([]byte, error) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	config := &utls.Config{
		ServerName:         sni,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true,
	}
	uconn := utls.UClient(client, config, utls.HelloChrome_120)
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("BuildHandshakeState: %w", err)
	}
	return append([]byte(nil), uconn.HandshakeState.Hello.Raw...), nil
}

// buildFirefoxReference 渲染 uTLS HelloFirefox_120 的 canonical ClientHello。
//
// 扩展顺序取 UTLSIdToSpec 的声明顺序；ECH GREASE 的 payload 长度固定为
// 128+16（便于与线上随机长度做"长度属于候选集"的结构对比）。
func buildFirefoxReference() {
	sni := defaultSNI
	if len(os.Args) > 2 && os.Args[2] != "" {
		sni = os.Args[2]
	}
	payloadBeforeTag := uint16(128)
	if len(os.Args) > 3 {
		if parsed, err := strconv.ParseUint(os.Args[3], 10, 16); err == nil {
			payloadBeforeTag = uint16(parsed)
		}
	}
	spec, err := utls.UTLSIdToSpec(utls.HelloFirefox_120)
	if err != nil {
		fmt.Fprintf(os.Stderr, "UTLSIdToSpec: %v\n", err)
		os.Exit(1)
	}
	for index, extension := range spec.Extensions {
		if _, ok := extension.(*utls.GREASEEncryptedClientHelloExtension); ok {
			spec.Extensions[index] = &utls.GREASEEncryptedClientHelloExtension{
				CandidatePayloadLens: []uint16{payloadBeforeTag},
			}
		}
	}
	raw, err := buildCanonical(&spec, sni)
	if err != nil {
		fmt.Fprintf(os.Stderr, "buildCanonical: %v\n", err)
		os.Exit(1)
	}
	out := map[string]string{
		"profile": "firefox",
		"sni":     sni,
		"hello":   hex.EncodeToString(raw),
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "json: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(encoded))
}

// buildSafari26Reference 渲染 uTLS HelloSafari_26_3（PQ）。
func buildSafari26Reference() {
	sni := defaultSNI
	if len(os.Args) > 2 && os.Args[2] != "" {
		sni = os.Args[2]
	}
	spec, err := utls.UTLSIdToSpec(utls.HelloSafari_26_3)
	if err != nil {
		fmt.Fprintf(os.Stderr, "UTLSIdToSpec: %v\n", err)
		os.Exit(1)
	}
	raw, err := buildCanonical(&spec, sni)
	if err != nil {
		fmt.Fprintf(os.Stderr, "buildCanonical: %v\n", err)
		os.Exit(1)
	}
	out := map[string]string{
		"profile": "safari-26",
		"sni":     sni,
		"hello":   hex.EncodeToString(raw),
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "json: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(encoded))
}

// buildFirefox148Reference 渲染 uTLS HelloFirefox_148（PQ）的 canonical
// ClientHello；ECH payload 长度可指定。
func buildFirefox148Reference() {
	sni := defaultSNI
	if len(os.Args) > 2 && os.Args[2] != "" {
		sni = os.Args[2]
	}
	payloadBeforeTag := uint16(128)
	if len(os.Args) > 3 {
		if parsed, err := strconv.ParseUint(os.Args[3], 10, 16); err == nil {
			payloadBeforeTag = uint16(parsed)
		}
	}
	spec, err := utls.UTLSIdToSpec(utls.HelloFirefox_148)
	if err != nil {
		fmt.Fprintf(os.Stderr, "UTLSIdToSpec: %v\n", err)
		os.Exit(1)
	}
	for index, extension := range spec.Extensions {
		if _, ok := extension.(*utls.GREASEEncryptedClientHelloExtension); ok {
			spec.Extensions[index] = &utls.GREASEEncryptedClientHelloExtension{
				CandidatePayloadLens: []uint16{payloadBeforeTag},
			}
		}
	}
	raw, err := buildCanonical(&spec, sni)
	if err != nil {
		fmt.Fprintf(os.Stderr, "buildCanonical: %v\n", err)
		os.Exit(1)
	}
	out := map[string]string{
		"profile": "firefox-148",
		"sni":     sni,
		"hello":   hex.EncodeToString(raw),
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "json: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(encoded))
}

// buildChrome133Reference 渲染 uTLS HelloChrome_133（PQ）的 canonical
// ClientHello；ECH payload 长度可指定，便于和线上样本做归一化逐字节对比。
func buildChrome133Reference() {
	sni := defaultSNI
	if len(os.Args) > 2 && os.Args[2] != "" {
		sni = os.Args[2]
	}
	payloadBeforeTag := uint16(128)
	if len(os.Args) > 3 {
		if parsed, err := strconv.ParseUint(os.Args[3], 10, 16); err == nil {
			payloadBeforeTag = uint16(parsed)
		}
	}
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		fmt.Fprintf(os.Stderr, "UTLSIdToSpec: %v\n", err)
		os.Exit(1)
	}
	for index, extension := range spec.Extensions {
		if _, ok := extension.(*utls.GREASEEncryptedClientHelloExtension); ok {
			spec.Extensions[index] = &utls.GREASEEncryptedClientHelloExtension{
				CandidatePayloadLens: []uint16{payloadBeforeTag},
			}
		}
	}
	raw, err := buildCanonical(&spec, sni)
	if err != nil {
		fmt.Fprintf(os.Stderr, "buildCanonical: %v\n", err)
		os.Exit(1)
	}
	out := map[string]string{
		"profile": "chrome-133",
		"sni":     sni,
		"hello":   hex.EncodeToString(raw),
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "json: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(encoded))
}

// buildSafariReference 渲染 uTLS HelloSafari_16_0 的 canonical ClientHello。
func buildSafariReference() {
	sni := defaultSNI
	if len(os.Args) > 2 && os.Args[2] != "" {
		sni = os.Args[2]
	}
	spec, err := utls.UTLSIdToSpec(utls.HelloSafari_16_0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "UTLSIdToSpec: %v\n", err)
		os.Exit(1)
	}
	raw, err := buildCanonical(&spec, sni)
	if err != nil {
		fmt.Fprintf(os.Stderr, "buildCanonical: %v\n", err)
		os.Exit(1)
	}
	out := map[string]string{
		"profile": "safari",
		"sni":     sni,
		"hello":   hex.EncodeToString(raw),
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "json: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(encoded))
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--firefox" {
		buildFirefoxReference()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--safari" {
		buildSafariReference()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--chrome133" {
		buildChrome133Reference()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--firefox148" {
		buildFirefox148Reference()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--safari26" {
		buildSafari26Reference()
		return
	}
	sni := defaultSNI
	if len(os.Args) > 1 && os.Args[1] != "" {
		sni = os.Args[1]
	}
	var out output
	out.SNI = sni
	// CandidatePayloadLens 是加密前的长度；wire 上每条 +16（AES-128-GCM tag）。
	for _, beforeTag := range []uint16{128, 160, 192, 224} {
		raw, err := buildCanonical(chrome120Spec(beforeTag), sni)
		if err != nil {
			fmt.Fprintf(os.Stderr, "canonical payload=%d: %v\n", beforeTag, err)
			os.Exit(1)
		}
		out.Canonical = append(out.Canonical, canonicalHello{
			WirePayload: int(beforeTag) + 16,
			Hello:       hex.EncodeToString(raw),
		})
	}
	stock, err := buildStock(sni)
	if err != nil {
		fmt.Fprintf(os.Stderr, "stock: %v\n", err)
		os.Exit(1)
	}
	out.Stock.Hello = hex.EncodeToString(stock)
	encoded, err := json.Marshal(out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(encoded))
}
