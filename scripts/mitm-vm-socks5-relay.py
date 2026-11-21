#!/usr/bin/env python3
"""最小 SOCKS5 CONNECT 中继：给 VM 内的 MITM 验收当「本地上游节点」。

NE 的 SOCKS5 拨号器把 example.org:443 交给它，它按请求的目标直连出去并双向
转发。不做认证、不支持 UDP/ASSOCIATE——验收只需要 CONNECT。

用法：python3 mitm-vm-socks5-relay.py 18888
"""
import os
import socket
import struct
import sys
import threading

# 真实 DNS：VM 的系统解析走 NE 的 fake-IP（198.18/16），用它会连回隧道形成
# 「中继→假IP→隧道→中继」的死循环。这里直接问公共 DNS 拿真实 IP。
REAL_DNS = ("223.5.5.5", 53)
# 中继自己的出站必须绕开隧道（默认路由是 utun），否则又回到 NE。
PHYSICAL_INTERFACE = "en0"


def _if_index(name):
    try:
        return socket.if_nametoindex(name)
    except OSError:
        return 0


def _bound_socket(kind):
    sock = socket.socket(socket.AF_INET, kind)
    index = _if_index(PHYSICAL_INTERFACE)
    if index:
        # macOS: IP_BOUND_IF = 25，让出站从物理网卡走，不进 utun。
        sock.setsockopt(socket.IPPROTO_IP, 25, struct.pack("I", index))
    return sock


def resolve_real(host):
    """用公共 DNS 解析 A 记录；IP 字面量直接返回。"""
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass
    query = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for label in host.split("."):
        raw = label.encode()
        query += bytes([len(raw)]) + raw
    query += b"\x00\x00\x01\x00\x01"
    sock = _bound_socket(socket.SOCK_DGRAM)
    sock.settimeout(3)
    try:
        sock.sendto(query, REAL_DNS)
        data, _ = sock.recvfrom(1024)
    finally:
        sock.close()
    offset = 0
    while True:
        offset = data.find(b"\xc0\x0c\x00\x01\x00\x01", offset)
        if offset < 0:
            return None
        rdlength = int.from_bytes(data[offset + 10:offset + 12], "big")
        if rdlength == 4:
            return socket.inet_ntoa(data[offset + 12:offset + 16])
        offset += 12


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
        for sock in (a, b):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client):
    try:
        version, count = read_exact(client, 2)
        if version != 0x05:
            client.close()
            return
        read_exact(client, count)                      # 方法列表
        client.sendall(b"\x05\x00")                   # no-auth
        version, cmd, _rsv, atyp = read_exact(client, 4)
        if version != 0x05 or cmd != 0x01:
            client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            client.close()
            return
        if atyp == 0x01:
            host = socket.inet_ntoa(read_exact(client, 4))
        elif atyp == 0x03:
            length = read_exact(client, 1)[0]
            host = read_exact(client, length).decode()
        elif atyp == 0x04:
            host = socket.inet_ntop(socket.AF_INET6, read_exact(client, 16))
        else:
            client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            client.close()
            return
        port = int.from_bytes(read_exact(client, 2), "big")
        print(f"connect {host}:{port}", flush=True)
        try:
            mapped = REMAP.get(f"{host}:{port}")
            if mapped:
                # 重映射到 VM 内的本地源站：不走隧道、不解析域名，避免回环。
                mapped_host, mapped_port = mapped
                upstream = socket.create_connection((mapped_host, int(mapped_port)),
                                                    timeout=15)
                print(f"remap {host}:{port} -> {mapped_host}:{mapped_port}", flush=True)
            else:
                real_ip = resolve_real(host)
                if real_ip is None:
                    raise OSError(f"resolve failed {host}")
                upstream = _bound_socket(socket.SOCK_STREAM)
                upstream.settimeout(15)
                upstream.connect((real_ip, port))
        except OSError as error:
            print(f"connect failed {host}:{port} {error}", flush=True)
            client.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            client.close()
            return
        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        threading.Thread(target=relay, args=(client, upstream), daemon=True).start()
        threading.Thread(target=relay, args=(upstream, client), daemon=True).start()
    except (OSError, ConnectionError):
        try:
            client.close()
        except OSError:
            pass


def _load_remap():
    """REMAP="example.org:443=127.0.0.1:18443,other:443=..." → dict"""
    result = {}
    raw = os.environ.get("REMAP", "").strip()
    if not raw:
        return result
    for item in raw.split(","):
        if "=" not in item:
            continue
        left, right = item.split("=", 1)
        target_host, _, target_port = right.rpartition(":")
        result[left] = (target_host, target_port)
    return result


REMAP = _load_remap()


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18888
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(64)
    print(f"socks5 relay listening on 127.0.0.1:{port}", flush=True)
    while True:
        client, _ = server.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
