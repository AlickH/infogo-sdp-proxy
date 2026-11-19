#!/usr/bin/env python3
"""SOCKS5 回显探针（Go 参考客户端的驱动，不参与生产代码）。

用法：socks_echo.py SOCKS_PORT SIZE ECHO_PORT
连接 socks（无认证）→ CONNECT 127.0.0.1:ECHO_PORT → 发 SIZE 字节 → 校验回显。
exit 0 且打印 PASS 表示成功。
"""

import socket
import struct
import sys


def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        data = sock.recv(n - len(buf))
        if not data:
            raise SystemExit("EOF（已收 %d/%d 字节）" % (len(buf), n))
        buf += data
    return buf


def main():
    socks_port = int(sys.argv[1])
    size = int(sys.argv[2])
    echo_port = int(sys.argv[3])
    sock = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    sock.sendall(b"\x05\x01\x00")
    if read_exact(sock, 2) != b"\x05\x00":
        raise SystemExit("SOCKS5 握手失败")
    payload = bytes((i * 37 + 11) & 0xFF for i in range(size))
    sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
                 + struct.pack(">H", echo_port))
    reply = read_exact(sock, 10)
    if reply[1] != 0:
        raise SystemExit("SOCKS5 CONNECT 失败 rep=%d" % reply[1])
    sock.sendall(payload)
    got = read_exact(sock, size)
    if got != payload:
        raise SystemExit("回显内容不一致（%d/%d）" % (len(got), len(payload)))
    print("PASS echo size=%d" % size)


if __name__ == "__main__":
    main()
