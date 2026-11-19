#!/usr/bin/env python3
"""TrustTunnel pool 压测用的 VPS 侧目标服务（只用于自检，不是产品代码）。

- echo 服务：把收到的字节原样回显；客户端半关闭（EOF）后把剩余数据回完后关闭。
  用于 concurrent / pool / long / halfclose 用例。
- http204 服务：对任意请求回 204，验证 CONNECT 后普通 HTTP 往返。
- blackhole 服务（可选）：接受连接后不读不回，用于超时类负向（默认不开）。

输出 "READY echo=<port> http=<port>"，SIGTERM/SIGINT 退出。
"""
import argparse
import signal
import socket
import sys
import threading


def serve(port, handler, name):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(512)

    def loop():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True, name=name).start()
    return server


def echo_handler(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def http204_handler(conn):
    try:
        conn.settimeout(10)
        buf = b""
        while b"\r\n\r\n" not in buf:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
        conn.sendall(b"HTTP/1.1 204 No Content\r\n"
                     b"Content-Length: 0\r\nConnection: close\r\n\r\n")
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--echo-port", type=int, required=True)
    parser.add_argument("--http-port", type=int, required=True)
    args = parser.parse_args()

    serve(args.echo_port, echo_handler, "echo")
    serve(args.http_port, http204_handler, "http204")
    print("READY echo=%d http=%d" % (args.echo_port, args.http_port), flush=True)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()


if __name__ == "__main__":
    main()
