#!/usr/bin/env python3
"""VM 内的本地 HTTPS 源站：给 MITM 验收当「真实上游」。

证书由 VM 内的测试 CA 签发，NE 通过 `mitm.upstream-ca-path` 显式信任该 CA
（不跳过校验）；SNI/主机名仍需匹配，所以证书 SAN 必须包含测试域名。

用法：python3 mitm-vm-origin.py 18443 cert.pem key.pem [logfile]
"""
import gzip
import hashlib
import http.server
import ssl
import sys
from urllib.parse import urlparse


def main():
    port = int(sys.argv[1])
    cert, key = sys.argv[2], sys.argv[3]
    log_path = sys.argv[4] if len(sys.argv) > 4 else ""

    class Handler(http.server.BaseHTTPRequestHandler):
        def _record(self):
            if log_path:
                with open(log_path, "a") as fh:
                    fh.write(f"{self.command} {self.path} "
                             f"len={self.headers.get('Content-Length') or 0} "
                             f"hdr={self.headers.get('X-Mitm-E2E-Request') or '-'}\n")

        def _send(self, body, content_type="text/plain; charset=utf-8", extra=None):
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("X-Origin", "yes")
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._record()
            parsed = urlparse(self.path)
            if parsed.path == "/large":
                # 大 body：客户端按 X-Sha256 校验完整性
                size = int(parsed.query.split("size=")[-1]) if "size=" in parsed.query else 200_000
                body = (b"0123456789abcdef" * (size // 16 + 1))[:size]
                self._send(body, extra={"X-Sha256": hashlib.sha256(body).hexdigest()})
                return
            if parsed.path == "/gzip":
                raw = b"GZIP-OK " * 2000
                body = gzip.compress(raw)
                self._send(body, extra={"Content-Encoding": "gzip",
                                        "X-Uncompressed": str(len(raw))})
                return
            self._send(("SDP-ORIGIN path=" + self.path
                        + " hdr=" + (self.headers.get("X-Mitm-E2E-Request") or "-")).encode())

        def do_POST(self):
            self._record()
            length = int(self.headers.get("Content-Length") or 0)
            data = self.rfile.read(length) if length else b""
            digest = hashlib.sha256(data).hexdigest()
            self._send(("SDP-ECHO len=" + str(len(data)) + " sha=" + digest).encode())

        def log_message(self, *args):
            pass

    # ThreadingHTTPServer：并发场景下串行服务器会把请求排队到超时，
    # 会污染「并发 8 条」的验收结论。
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    # VM 里的 Python 是 macOS 自带的 3.9（LibreSSL 2.8）。它对 TLS 1.3 的
    # ECDSA 服务端支持不完整：客户端一协商 TLS 1.3 就回 handshake_failure。
    # 验收只需要一条可用 TLS，固定 1.2 最稳（BoringTLS 最低也是 1.2）。
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print(f"origin listening on 127.0.0.1:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
