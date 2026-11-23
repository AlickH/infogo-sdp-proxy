#!/usr/bin/env python3
"""对比本项目 Firefox 148（PQ）ClientHello 与 uTLS HelloFirefox_148。

Firefox 不打乱扩展顺序；归一化 random/session_id/key_share 公钥/ECH
随机字段后逐字节比较。
"""

import json
import sys


def parse(data: bytes):
    if data[0] == 0x16:
        data = data[5:]
    assert data[0] == 1
    length = int.from_bytes(data[1:4], "big")
    body = data[4:4 + length]
    pos = 0
    version = body[pos:pos + 2]; pos += 2
    pos += 32
    sid_len = body[pos]; pos += 1 + sid_len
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
    return version, ciphers, comp, exts, sid_len


def norm_body(t: int, body: bytes) -> bytes:
    if t == 0x0033:
        out = bytearray(body)
        pos = 2
        while pos < len(out):
            size = int.from_bytes(out[pos + 2:pos + 4], "big")
            out[pos + 4:pos + 4 + size] = b"\x00" * size
            pos += 4 + size
        return bytes(out)
    if t == 0xFE0D:
        out = bytearray(body)
        out[5] = 0
        encap_len = int.from_bytes(out[6:8], "big")
        out[8:8 + encap_len] = b"\x00" * encap_len
        start = 10 + encap_len
        payload_len = int.from_bytes(out[8 + encap_len:start], "big")
        out[start:start + payload_len] = b"\x00" * payload_len
        return bytes(out)
    return body


def normalize(data: bytes) -> bytes:
    version, ciphers, comp, exts, sid_len = parse(data)
    cbytes = b"".join(c.to_bytes(2, "big") for c in ciphers)
    ext_bytes = b""
    for t, body in exts:
        nb = norm_body(t, body)
        ext_bytes += t.to_bytes(2, "big") + len(nb).to_bytes(2, "big") + nb
    body = (version + b"\x00" * 32 + bytes([sid_len]) + b"\x00" * sid_len
            + len(cbytes).to_bytes(2, "big") + cbytes
            + bytes([len(comp)]) + comp
            + len(ext_bytes).to_bytes(2, "big") + ext_bytes)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def key_share_groups(data: bytes):
    _, _, _, exts, _ = parse(data)
    for t, body in exts:
        if t == 0x0033:
            out, pos = [], 2
            while pos < len(body):
                group = int.from_bytes(body[pos:pos + 2], "big")
                size = int.from_bytes(body[pos + 2:pos + 4], "big")
                out.append((group, size))
                pos += 4 + size
            return out
    return []


def main() -> int:
    if len(sys.argv) != 3:
        print("用法: firefox148_fingerprint_compare.py <ours.hex> <reference.json>")
        return 2
    ours = bytes.fromhex(open(sys.argv[1]).read().strip())
    ref = json.load(open(sys.argv[2]))
    theirs = bytes.fromhex(ref["hello"])
    failures = []

    def check(ok, label, detail=""):
        print(("PASS " if ok else "FAIL ") + label + (f"（{detail}）" if detail else ""))
        if not ok:
            failures.append(label)

    _, ours_ciphers, _, ours_exts, _ = parse(ours)
    _, ref_ciphers, _, ref_exts, _ = parse(theirs)
    check(ours_ciphers == ref_ciphers, "cipher 列表",
          f"{len(ours_ciphers)} 个" if ours_ciphers == ref_ciphers else "不同")
    check([t for t, _ in ours_exts] == [t for t, _ in ref_exts], "扩展顺序",
          "" if [t for t, _ in ours_exts] == [t for t, _ in ref_exts] else "不同")
    check(any(g == 0x11EC and size == 1216 for g, size in key_share_groups(ours)),
          "key_share 含 X25519MLKEM768(1216)", str(key_share_groups(ours)))
    check(key_share_groups(ours) == key_share_groups(theirs), "key_share 组/长度")
    ours_n, ref_n = normalize(ours), normalize(theirs)
    check(ours_n == ref_n, "随机字段归一后逐字节",
          "" if ours_n == ref_n else f"{len(ours_n)} vs {len(ref_n)} 字节")
    print(f"\n{len(ours_exts)} 个扩展，{len(ours_ciphers)} 个 cipher，"
          + (f"{len(failures)} 项失败" if failures else "全部通过"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
