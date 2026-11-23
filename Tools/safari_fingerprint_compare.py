#!/usr/bin/env python3
"""对比本项目 Safari 16 ClientHello 与 uTLS HelloSafari_16_0 参考。

Safari 16 带 GREASE（cipher / 扩展 / groups / versions / key_share）和
BoringSSL padding。比较时把 GREASE 归一成 0x0a0a、随机字段置零，再逐字节比。
"""

import json
import sys

GREASE = 0x0A0A


def is_grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def norm_grease(v: int) -> int:
    return GREASE if is_grease(v) else v


def parse(data: bytes):
    if data[0] == 0x16:
        data = data[5:]
    assert data[0] == 1
    length = int.from_bytes(data[1:4], "big")
    body = data[4:4 + length]
    pos = 0
    version = body[pos:pos + 2]; pos += 2
    random = body[pos:pos + 32]; pos += 32
    sid_len = body[pos]; pos += 1
    sid = body[pos:pos + sid_len]; pos += sid_len
    cs_len = int.from_bytes(body[pos:pos + 2], "big"); pos += 2
    ciphers = [int.from_bytes(body[pos + i:pos + i + 2], "big")
               for i in range(0, cs_len, 2)]
    pos += cs_len
    comp_len = body[pos]; pos += 1
    comp = body[pos:pos + comp_len]; pos += comp_len
    ext_len = int.from_bytes(body[pos:pos + 2], "big"); pos += 2
    end = pos + ext_len
    exts = []
    while pos < end:
        t = int.from_bytes(body[pos:pos + 2], "big")
        size = int.from_bytes(body[pos + 2:pos + 4], "big")
        exts.append((t, body[pos + 4:pos + 4 + size]))
        pos += 4 + size
    return version, random, sid, ciphers, comp, exts


def norm_body(t: int, body: bytes) -> bytes:
    if t == 0x000A:  # supported_groups
        total = int.from_bytes(body[:2], "big")
        groups = [norm_grease(int.from_bytes(body[2 + i:4 + i], "big"))
                  for i in range(0, total, 2)]
        return total.to_bytes(2, "big") + b"".join(g.to_bytes(2, "big") for g in groups)
    if t == 0x002B:  # supported_versions
        count = body[0]
        versions = [norm_grease(int.from_bytes(body[1 + i:3 + i], "big"))
                    for i in range(0, count, 2)]
        return bytes([count]) + b"".join(v.to_bytes(2, "big") for v in versions)
    if t == 0x0033:  # key_share
        total = int.from_bytes(body[:2], "big")
        out = bytearray(body)
        pos = 2
        while pos < len(out):
            group = norm_grease(int.from_bytes(out[pos:pos + 2], "big"))
            out[pos:pos + 2] = group.to_bytes(2, "big")
            size = int.from_bytes(out[pos + 2:pos + 4], "big")
            out[pos + 4:pos + 4 + size] = b"\x00" * size
            pos += 4 + size
        return bytes(out)
    return body


def normalize(data: bytes) -> bytes:
    version, _, sid, ciphers, comp, exts = parse(data)
    nciphers = b"".join(norm_grease(c).to_bytes(2, "big") for c in ciphers)
    ext_bytes = b""
    for t, body in exts:
        nt = norm_grease(t)
        nb = norm_body(t, body)
        ext_bytes += nt.to_bytes(2, "big") + len(nb).to_bytes(2, "big") + nb
    body = (version + b"\x00" * 32 + bytes([len(sid)]) + b"\x00" * len(sid)
            + len(nciphers).to_bytes(2, "big") + nciphers
            + bytes([len(comp)]) + comp
            + len(ext_bytes).to_bytes(2, "big") + ext_bytes)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def main() -> int:
    if len(sys.argv) != 3:
        print("用法: safari_fingerprint_compare.py <ours.hex> <reference.json>")
        return 2
    ours = bytes.fromhex(open(sys.argv[1]).read().strip())
    ref = json.load(open(sys.argv[2]))
    theirs = bytes.fromhex(ref["hello"])
    failures = []

    def check(ok, label, detail=""):
        print(("PASS " if ok else "FAIL ") + label + (f"（{detail}）" if detail else ""))
        if not ok:
            failures.append(label)

    _, _, _, ours_ciphers, _, ours_exts = parse(ours)
    _, _, _, ref_ciphers, _, ref_exts = parse(theirs)
    check([norm_grease(c) for c in ours_ciphers] == [norm_grease(c) for c in ref_ciphers],
          "cipher 列表（GREASE 归一）",
          f"{len(ours_ciphers)} vs {len(ref_ciphers)}"
          if len(ours_ciphers) != len(ref_ciphers) else "")
    check([norm_grease(t) for t, _ in ours_exts] == [norm_grease(t) for t, _ in ref_exts],
          "扩展顺序（GREASE 归一）")
    check(any(is_grease(c) for c in ours_ciphers), "带 GREASE cipher")
    check(any(is_grease(t) for t, _ in ours_exts), "带 GREASE 扩展")
    ours_n, ref_n = normalize(ours), normalize(theirs)
    check(ours_n == ref_n, "GREASE/随机字段归一后逐字节",
          "" if ours_n == ref_n else f"{len(ours_n)} vs {len(ref_n)} 字节")
    print(f"\n{len(ours_exts)} 个扩展，{len(ours_ciphers)} 个 cipher，"
          + (f"{len(failures)} 项失败" if failures else "全部通过"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
