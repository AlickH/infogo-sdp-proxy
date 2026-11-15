#!/usr/bin/env python3
"""最小 STUN 服务器（RFC 5389 Binding），给 EasyTier wire 互通测试用。

官方 easytier 的 NAT 类型判定要求至少两个不同来源地址的 STUN 响应；本脚本
可以一次绑定多个 host:port（例如 127.0.0.1:34780 与 127.0.0.2:34781），
对 Binding Request 回 XOR-MAPPED-ADDRESS。CHANGE-REQUEST 被忽略——所以
客户端会判定为 PortRestricted（cone），足够验证打洞链路。

用法：
  python3 scripts/easytier-stun-server.py 127.0.0.1:34780 127.0.0.2:34781
"""
import select
import socket
import struct
import sys

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101
XOR_MAPPED_ADDRESS = 0x0020
MAPPED_ADDRESS = 0x0001


def encode_address(attribute, host, port, transaction_id):
    if attribute == XOR_MAPPED_ADDRESS:
        port ^= (MAGIC_COOKIE >> 16) & 0xFFFF
        raw = struct.unpack("!I", socket.inet_aton(host))[0] ^ MAGIC_COOKIE
        address = struct.pack("!I", raw)
    else:
        address = socket.inet_aton(host)
    value = b"\x00\x01" + struct.pack("!H", port) + address
    padding = (4 - len(value) % 4) % 4
    return struct.pack("!HH", attribute, len(value)) + value + b"\x00" * padding


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    sockets = []
    for spec in sys.argv[1:]:
        host, _, port = spec.rpartition(":")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, int(port)))
        sockets.append(sock)
        print(f"[stun] listening on {host}:{port}", flush=True)

    while True:
        readable, _, _ = select.select(sockets, [], [], 1.0)
        for sock in readable:
            try:
                data, source = sock.recvfrom(2048)
            except OSError:
                continue
            if len(data) < 20:
                continue
            message_type, length, cookie = struct.unpack("!HHI", data[:8])
            if message_type != BINDING_REQUEST or cookie != MAGIC_COOKIE:
                continue
            transaction_id = data[8:20]
            body = encode_address(
                XOR_MAPPED_ADDRESS, source[0], source[1], transaction_id
            ) + encode_address(MAPPED_ADDRESS, source[0], source[1], transaction_id)
            header = struct.pack("!HH", BINDING_SUCCESS, len(body)) + data[4:8] + transaction_id
            sock.sendto(header + body, source)
    return 0


if __name__ == "__main__":
    sys.exit(main())
