#!/usr/bin/env python3
"""挑两个「从回环客户端可达」的非回环 IPv4，给 NAT 模拟器用。"""
import socket
import subprocess

ips = []
for line in subprocess.check_output(["ifconfig", "-a"], text=True).splitlines():
    line = line.strip()
    if line.startswith("inet "):
        ip = line.split()[1]
        if not ip.startswith("127.") and ip not in ips:
            ips.append(ip)

good = []
for ip in ips:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        server.bind((ip, 34995))
        server.settimeout(0.3)
        client.bind(("127.0.0.1", 0))
        client.settimeout(0.3)
        client.sendto(b"x", (ip, 34995))
        _, source = server.recvfrom(8)
        server.sendto(b"y", source)
        client.recvfrom(8)
        good.append(ip)
    except OSError:
        pass
    finally:
        server.close()
        client.close()

print(",".join(good[:2]))
