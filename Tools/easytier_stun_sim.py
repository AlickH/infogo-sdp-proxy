#!/usr/bin/env python3
"""本机 STUN 服务端 + NAT 行为模拟器。

给 `easytier-nat-selftest` 用：同一个进程里扮演多台 STUN 服务器，并按
指定的 NAT 类型决定「映射地址」和「换址响应能不能打到客户端」。这样
NAT 类型探测（CHANGE-REQUEST 三种探测、端口预测、symmetric-easy 的
额外映射探测）可以在本机确定性地验证，不依赖公网 NAT。

用法：
    python3 Tools/easytier_stun_sim.py <mode> <ip1,ip2,ip3>

- ip1 = 服务器 1 的主地址，ip2 = 服务器 2，ip3 = 换 IP 响应用的地址
  （客户端从没给它发过包）。ip1 通常是 127.0.0.1。
- 端口固定 34780；服务器 1/2 的「换端口」响应用 34781。
- 额外映射探测（symmetric-easy 判定）用 ip1:34782：端口不同就是不同的
  目的地址，对 NAT 来说会产生一条新映射。

mode: open | nopat | full-cone | restricted | port-restricted |
      symmetric | symmetric-inc | symmetric-dec
"""

import selectors
import socket
import struct
import sys
import time

MAGIC_COOKIE = 0x2112A442
PUBLIC_IP = "203.0.113.9"
PRIMARY_PORT = 34780
ALT_PORT = 34781
EXTRA_PORT = 34782
CHANGE_REQUEST = 0x0003
XOR_MAPPED = 0x0020


def parse_request(data):
    if len(data) < 20:
        return None
    msg_type, length, cookie = struct.unpack("!HHI", data[:8])
    if cookie != MAGIC_COOKIE:
        return None
    change_ip = change_port = False
    offset = 20
    while offset + 4 <= 20 + length:
        attr_type, attr_len = struct.unpack("!HH", data[offset:offset + 4])
        value = data[offset + 4:offset + 4 + attr_len]
        if attr_type == CHANGE_REQUEST and attr_len == 4:
            flags = struct.unpack("!I", value)[0]
            change_ip = bool(flags & 0x04)
            change_port = bool(flags & 0x02)
        offset += 4 + attr_len + ((4 - attr_len % 4) % 4)
    return {"tid": data[8:20], "change_ip": change_ip, "change_port": change_port}


def xor_mapped_attr(ip, port):
    xport = port ^ (MAGIC_COOKIE >> 16)
    addr = struct.unpack("!I", socket.inet_aton(ip))[0] ^ MAGIC_COOKIE
    value = struct.pack("!BBHI", 0, 1, xport, addr)
    return struct.pack("!HH", XOR_MAPPED, len(value)) + value


def build_response(tid, mapped_ip, mapped_port):
    attrs = xor_mapped_attr(mapped_ip, mapped_port)
    return struct.pack("!HHI", 0x0101, len(attrs), MAGIC_COOKIE) + tid + attrs


class Simulator:
    def __init__(self, mode, ips):
        self.mode = mode
        self.selector = selectors.DefaultSelector()
        self.sockets = {}
        self.mappings = {}
        self.sent_ips = {}
        self.sent_addrs = {}
        self.next_port = 45000
        self.symmetric_port = 40000
        self.symmetric_used = {}
        self.ip1, self.ip2, self.alt_ip = ips

        self._bind(self.ip1, PRIMARY_PORT, server=1, role="primary")
        self._bind(self.ip1, ALT_PORT, server=1, role="altport")
        self._bind(self.ip2, PRIMARY_PORT, server=2, role="primary")
        self._bind(self.ip2, ALT_PORT, server=2, role="altport")
        self._bind(self.alt_ip, PRIMARY_PORT, server=0, role="altip")
        self._bind(self.ip1, EXTRA_PORT, server=1, role="extra")

    def _bind(self, ip, port, server, role):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((ip, port))
        sock.setblocking(False)
        self.selector.register(sock, selectors.EVENT_READ, (ip, port, server, role))
        self.sockets[(ip, port)] = sock

    # ---- NAT 映射 ----

    def mapped_for(self, client, dest):
        mode = self.mode
        if mode == "open":
            return client
        if mode == "nopat":
            return (PUBLIC_IP, client[1])
        if mode in ("full-cone", "restricted", "port-restricted"):
            if client not in self.mappings:
                self.next_port += 1
                self.mappings[client] = (PUBLIC_IP, self.next_port)
            return self.mappings[client]
        key = (client, dest)
        if key not in self.symmetric_used:
            if mode == "symmetric-inc":
                self.symmetric_port += 7
            elif mode == "symmetric-dec":
                self.symmetric_port -= 7
            else:
                self.symmetric_port += 37
            self.symmetric_used[key] = (PUBLIC_IP, self.symmetric_port)
        return self.symmetric_used[key]

    def allowed(self, client, reply, dest):
        mode = self.mode
        if mode in ("open", "nopat", "full-cone"):
            return True
        if mode == "restricted":
            return reply[0] in self.sent_ips.get(client, set())
        if mode == "port-restricted":
            return reply in self.sent_addrs.get(client, set())
        return reply == dest

    def note_sent(self, client, dest):
        self.sent_ips.setdefault(client, set()).add(dest[0])
        self.sent_addrs.setdefault(client, set()).add(dest)

    def reply_address(self, recv, change_ip, change_port, server):
        if change_ip:
            return (self.alt_ip, PRIMARY_PORT)
        if change_port:
            return (recv[0], ALT_PORT)
        return recv

    def run(self):
        print("READY", flush=True)
        deadline = time.time() + 120
        while time.time() < deadline:
            for key, _ in self.selector.select(timeout=0.2):
                sock = key.fileobj
                ip, port, server, role = key.data
                if role not in ("primary", "extra"):
                    continue
                try:
                    data, client = sock.recvfrom(4096)
                except BlockingIOError:
                    continue
                request = parse_request(data)
                if request is None:
                    continue
                dest = (ip, port)
                self.note_sent(client, dest)
                reply = self.reply_address(dest, request["change_ip"], request["change_port"], server)
                if not self.allowed(client, reply, dest):
                    continue
                mapped = self.mapped_for(client, dest)
                target = self.sockets.get(reply)
                if target is None:
                    continue
                try:
                    target.sendto(build_response(request["tid"], mapped[0], mapped[1]), client)
                except OSError:
                    pass


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "full-cone"
    ips = (sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1").split(",")
    if len(ips) != 3:
        print("需要 3 个 IP（ip1 服务器1，ip2 服务器2，ip3 换 IP 地址）", file=sys.stderr)
        sys.exit(2)
    Simulator(mode, ips).run()


if __name__ == "__main__":
    main()
