module infogo-sdp-proxy/Tools/ClientFingerprintReference

go 1.25

// 固定成与 mihomo v1.19.34 一致的 uTLS 实现（metacubex/utls）以及本机
// module cache 里已有的依赖版本，保证 GOPROXY=off 也能重复构建。
require (
	github.com/andybalholm/brotli v1.2.2
	github.com/klauspost/compress v1.20.0
	github.com/metacubex/utls v1.9.0-alpha.1
	golang.org/x/crypto v0.33.0
	golang.org/x/exp v0.0.0-20241009180824-f66d83c29e7c
	golang.org/x/sys v0.30.0
)
