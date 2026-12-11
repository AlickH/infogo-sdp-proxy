#!/usr/bin/env python3
"""本地 SOCKS5 测试服务端 + 目标端口占位，用于 NativeProbeSelfTest。

- 11085: SOCKS5 CONNECT 代理，只连 127.0.0.1:11086
- 11086: 占位目标，接受连接后保持
"""
import socket
import threading

SOCKS_PORT = 11085
TARGET_PORT = 11086


def read_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return buf


def relay(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client):
    try:
        head = read_exact(client, 2)
        nmethods = head[1]
        read_exact(client, nmethods)
        client.sendall(b"\x05\x00")
        req = read_exact(client, 4)
        if req[0] != 5 or req[1] != 1:
            return
        atyp = req[3]
        if atyp == 1:
            host = socket.inet_ntoa(read_exact(client, 4))
        elif atyp == 3:
            length = read_exact(client, 1)[0]
            host = read_exact(client, length).decode()
        elif atyp == 4:
            read_exact(client, 16)
            host = "::1"
        else:
            return
        port = int.from_bytes(read_exact(client, 2), "big")
        upstream = socket.create_connection((host, port), timeout=5)
        client.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") +
                       (0).to_bytes(2, "big"))
        threading.Thread(target=relay, args=(client, upstream), daemon=True).start()
        relay(upstream, client)
    except OSError:
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def handle_http(conn):
    """目标端口的 HTTP 占位端：keep-alive 回答每个 HEAD 请求（204），供两轮测速验证。"""
    try:
        buf = b""
        while True:
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > 16384:
                    return
            conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            buf = b""
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def hold_target():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", TARGET_PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_http, args=(conn,), daemon=True).start()


threading.Thread(target=hold_target, daemon=True).start()
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", SOCKS_PORT))
srv.listen(16)
print("ready", flush=True)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
