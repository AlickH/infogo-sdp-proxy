#!/bin/bash
# HTTP/2 安全与生命周期自检：真实 TLS（空 SNI / IP SAN / DNS SNI）+ 注入型 bridge 帧层回归。
# 不依赖公网：TLS 源站是本机 Go h2-origin，证书由临时 CA 现场签发。
set -euo pipefail
cd "$(dirname "$0")/.."
BUILD="build/h2-security"
mkdir -p "$BUILD"
WORK="$(mktemp -d -t h2-security)"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do kill "$pid" >/dev/null 2>&1 || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

command -v openssl >/dev/null || { echo "缺少 openssl"; exit 1; }
command -v python3 >/dev/null || { echo "缺少 python3"; exit 1; }

echo "==> 编译 h2 源站"
( cd Tools/h2-origin && GOPROXY="${GOPROXY:-https://proxy.golang.org}" GOFLAGS=-mod=mod \
    go build -o "$WORK/h2-origin" . ) || { echo "❌ 源站编译失败"; exit 1; }

echo "==> 生成临时 CA / IP SAN 证书 / DNS-only 证书"
cat > "$WORK/ca.ext" <<'EOF'
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
EOF
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$WORK/ca.key" -out "$WORK/ca.pem" -days 2 \
  -subj "/CN=H2 Security Test CA" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1

cat > "$WORK/ip.ext" <<'EOF'
subjectAltName=IP:127.0.0.1,DNS:localhost
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=serverAuth
EOF
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$WORK/ip.key" -out "$WORK/ip.csr" -subj "/CN=127.0.0.1" >/dev/null 2>&1
openssl x509 -req -in "$WORK/ip.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" \
  -CAcreateserial -out "$WORK/ip.pem" -days 2 -extfile "$WORK/ip.ext" -sha256 >/dev/null 2>&1

cat > "$WORK/dns.ext" <<'EOF'
subjectAltName=DNS:localhost
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=serverAuth
EOF
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$WORK/dns.key" -out "$WORK/dns.csr" -subj "/CN=localhost" >/dev/null 2>&1
openssl x509 -req -in "$WORK/dns.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" \
  -CAcreateserial -out "$WORK/dns.pem" -days 2 -extfile "$WORK/dns.ext" -sha256 >/dev/null 2>&1

free_port() {
  python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}
IP_PORT="$(free_port)"
DNS_PORT="$(free_port)"

"$WORK/h2-origin" -port "$IP_PORT" -cert "$WORK/ip.pem" -key "$WORK/ip.key" >"$WORK/ip.log" 2>&1 &
PIDS+=($!)
"$WORK/h2-origin" -port "$DNS_PORT" -cert "$WORK/dns.pem" -key "$WORK/dns.key" >"$WORK/dns.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do
  grep -q "^READY" "$WORK/ip.log" 2>/dev/null && grep -q "^READY" "$WORK/dns.log" 2>/dev/null && break
  sleep 0.05
done
grep -q "^READY" "$WORK/ip.log" && grep -q "^READY" "$WORK/dns.log" || {
  echo "❌ TLS 源站未就绪"; cat "$WORK/ip.log" "$WORK/dns.log" 2>/dev/null; exit 1;
}
echo "  IP SAN 源站 127.0.0.1:$IP_PORT，DNS-only 源站 127.0.0.1:$DNS_PORT"

echo "==> 编译安全自检（-DBORING_TLS）"
xcrun swiftc -O -swift-version 5 -parse-as-library -DBORING_TLS -suppress-warnings \
  ne/Proxy/SwiftTLS/*.swift \
  ne/Proxy/Core/BoringTLS.swift \
  ne/Proxy/Core/BoringTLSStream.swift \
  ne/Proxy/Core/ProxyStream.swift \
  ne/Proxy/HTTP2/HTTP2Client.swift \
  ne/Proxy/HTTP2/HPACK.swift \
  ne/Proxy/SwiftQUIC/QUICHuffman.swift \
  Tools/H2ClientTestSupport.swift \
  Tools/H2SecuritySelfTest.swift \
  -framework Foundation -framework Network -framework Security \
  -o "$BUILD/h2-security-selftest" || { echo "❌ 安全自检编译失败"; exit 1; }

echo "==> 运行安全自检"
set +e
"$BUILD/h2-security-selftest" "$IP_PORT" "$DNS_PORT" "$WORK/ca.pem"
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
  echo "==> 源站日志"; cat "$WORK/ip.log" "$WORK/dns.log" 2>/dev/null || true
fi
exit "$RC"
