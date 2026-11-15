#!/usr/bin/env python3
"""OpenVPN 自检用的 userspace tun：ICMP / ICMPv6 echo request → echo reply。

OpenVPN 2.7 的 `--dev-node unix:<program>` 会把 socketpair 的 fd 通过
环境变量 TUNTAP_SOCKET_FD 交给子进程，子进程读写的是裸 IP 包。这样就能在
不 root、不建 utun 的前提下验证真实数据面：我们的客户端往隧道里发的包，
会先被官方 OpenVPN 服务端解密/解压，再写进这个「tun」；这里回一个 echo
reply，再经服务端的（可选 LZO 压缩）数据通道回到客户端。

只做最小工作：IPv4/IPv6 头 + ICMP echo，不解析扩展头/分片。
"""
import os
import socket
import sys


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def echo_reply(packet: bytes) -> bytes:
    version = packet[0] >> 4
    if version == 4:
        ihl = (packet[0] & 0x0F) * 4
        src, dst = packet[12:16], packet[16:20]
        reply = bytearray(packet)
        reply[12:16] = dst
        reply[16:20] = src
        reply[ihl] = 0          # echo reply
        reply[ihl + 1] = 0
        reply[ihl + 2:ihl + 4] = b"\x00\x00"
        ck = checksum(bytes(reply[ihl:]))
        reply[ihl + 2] = ck >> 8
        reply[ihl + 3] = ck & 0xFF
        reply[10:12] = b"\x00\x00"
        ipck = checksum(bytes(reply[:ihl]))
        reply[10] = ipck >> 8
        reply[11] = ipck & 0xFF
        return bytes(reply)
    if version == 6:
        total = len(packet)
        src, dst = packet[8:24], packet[24:40]
        reply = bytearray(packet)
        reply[8:24] = dst
        reply[24:40] = src
        reply[40] = 129         # ICMPv6 echo reply
        reply[41] = 0
        reply[42:44] = b"\x00\x00"
        pseudo = bytes(reply[8:24]) + bytes(reply[24:40]) + bytes([0, 0, 0, total & 0xFF, 0, 0, 0, 58])
        ck = checksum(pseudo + bytes(reply[40:]))
        reply[42] = ck >> 8
        reply[43] = ck & 0xFF
        return bytes(reply)
    raise ValueError(f"unsupported IP version {version}")


def main() -> int:
    fd = int(os.environ["TUNTAP_SOCKET_FD"])
    log = open(os.environ.get("TUN_ECHO_LOG", "/dev/null"), "a", buffering=1)
    sock = socket.socket(fileno=fd)
    log.write(f"tun start fd={fd} type={os.environ.get('TUNTAP_DEV_TYPE')} "
              f"mtu={os.environ.get('TUNTAP_MTU')}\n")
    while True:
        try:
            packet = sock.recv(65536)
        except OSError as exc:
            log.write(f"recv error: {exc}\n")
            return 1
        if len(packet) < 20:
            log.write(f"drop short len={len(packet)}\n")
            continue
        version = packet[0] >> 4
        if version == 4:
            ihl = (packet[0] & 0x0F) * 4
            if len(packet) < ihl + 8 or packet[9] != 1 or packet[ihl] != 8:
                log.write(f"drop v4 len={len(packet)} proto={packet[9]}\n")
                continue
        elif version == 6:
            if len(packet) < 48 or packet[6] != 58 or packet[40] != 128:
                log.write(f"drop v6 len={len(packet)} next={packet[6] if len(packet) > 6 else -1}\n")
                continue
        else:
            log.write(f"drop version={version}\n")
            continue
        try:
            sock.send(echo_reply(packet))
        except OSError as exc:
            log.write(f"send error: {exc}\n")
            return 1
        log.write(f"echo reply len={len(packet)}\n")


if __name__ == "__main__":
    sys.exit(main())
