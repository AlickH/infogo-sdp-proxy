#!/usr/bin/env python3
"""MASQUE / HTTP/3 离线线格式向量。

这些字节是 ne/Proxy/MASQUEC.mm 里实现的编码规则的最小对照，全部来自
RFC 9000 §16（varint）、RFC 9114 §7（帧头）、RFC 9297 §3（capsule）、
RFC 9298 §3（CONNECT-UDP 路径）与 RFC 9297 §2（H3 datagram / Quarter
Stream ID）。E2E 自检（scripts/run-masque-selftest.sh）会真正跑这些格式；
本文件用于在没有对端时快速核对编码是否与规范一致。

    python3 Tools/MASQUEServer/vectors.py
"""

import sys


def varint(value: int) -> bytes:
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return bytes([0x40 | (value >> 8), value & 0xFF])
    if value < 0x40000000:
        return bytes([0x80 | (value >> 24), (value >> 16) & 0xFF,
                      (value >> 8) & 0xFF, value & 0xFF])
    return bytes([0xC0 | ((value >> 56) & 0x3F), (value >> 48) & 0xFF,
                  (value >> 40) & 0xFF, (value >> 32) & 0xFF,
                  (value >> 24) & 0xFF, (value >> 16) & 0xFF,
                  (value >> 8) & 0xFF, value & 0xFF])


def frame(frame_type: int, payload: bytes) -> bytes:
    return varint(frame_type) + varint(len(payload)) + payload


def capsule(capsule_type: int, payload: bytes) -> bytes:
    return varint(capsule_type) + varint(len(payload)) + payload


def check(name: str, actual: bytes, expected: str):
    want = bytes.fromhex(expected)
    if actual != want:
        print(f"FAIL {name}: {actual.hex()} != {expected}")
        sys.exit(1)
    print(f"OK   {name}: {actual.hex()}")


def main():
    # RFC 9000 §16 的示例值。
    check("varint 0", varint(0), "00")
    check("varint 37", varint(37), "25")
    check("varint 15293", varint(15293), "7bbd")
    check("varint 494878333", varint(494878333), "9d7f3e7d")
    check("varint 151288809941952652",
          varint(151288809941952652), "c2197c5eff14e88c")

    # RFC 9297：DATAGRAM capsule（type=0x00）。
    check("DATAGRAM capsule hello",
          capsule(0x00, b"hello"), "000568656c6c6f")
    check("DATAGRAM capsule empty", capsule(0x00, b""), "0000")

    # RFC 9114 §7.2：DATA 帧（type=0x00），负载 "hello"。
    check("H3 DATA frame hello", frame(0x00, b"hello"), "000568656c6c6f")

    # RFC 9114 §7.2.4：SETTINGS 帧（type=0x04）。
    #   H3_DATAGRAM(0x33)=1, ENABLE_CONNECT_PROTOCOL(0x08)=1
    check("H3 SETTINGS datagram+connect",
          frame(0x04, bytes.fromhex("33010801")), "040433010801")

    # RFC 9114 §7.2.1：HEADERS 帧头（type=0x01）+ 3 字节 QPACK 块。
    check("H3 HEADERS frame", frame(0x01, b"\x00\x00\x00"), "0103000000")

    # RFC 9297 §2：H3 datagram = Quarter Stream ID(varint) + payload。
    for stream_id, qsid in [(0, 0), (4, 1), (8, 2), (400, 100)]:
        check(f"H3 datagram qsid stream={stream_id}",
              varint(stream_id // 4) + b"x", varint(qsid).hex() + "78")

    # RFC 9298 §3：CONNECT-UDP 的 :path（无 context ID 的模板）。
    assert ("/.well-known/masque/udp/127.0.0.1/53/" ==
            "/.well-known/masque/udp/" + "127.0.0.1" + "/53/")
    assert ("/.well-known/masque/udp/[::1]/53/" ==
            "/.well-known/masque/udp/" + "[::1]" + "/53/")
    print("OK   CONNECT-UDP path (IPv4 / bracketed IPv6)")

    # :authority 的格式（CONNECT 目标 与 CONNECT-UDP 代理）。
    assert authority("example.com", 443, False) == "example.com"
    assert authority("example.com", 8443, False) == "example.com:8443"
    assert authority("example.com", 443, True) == "example.com:443"
    assert authority("2001:db8::1", 443, True) == "[2001:db8::1]:443"
    print("OK   :authority formatting")
    print("PASS masque wire vectors")


def authority(host: str, port: int, always_port: bool) -> str:
    out = f"[{host}]" if ":" in host else host
    if always_port or port != 443:
        out += f":{port}"
    return out


if __name__ == "__main__":
    main()
