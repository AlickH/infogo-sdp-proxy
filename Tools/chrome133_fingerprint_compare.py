#!/usr/bin/env python3
"""对比本项目 Chrome 133（PQ）ClientHello 与 uTLS HelloChrome_133。

归一化：GREASE（cipher/扩展/groups/versions/key_share）、random、session_id、
所有 key_share 公钥、ECH config/encap/payload；之后逐字节比较。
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
    if t == 0x000A:
        total = int.from_bytes(body[:2], "big")
        groups = [norm_grease(int.from_bytes(body[2 + i:4 + i], "big"))
                  for i in range(0, total, 2)]
        return total.to_bytes(2, "big") + b"".join(g.to_bytes(2, "big") for g in groups)
    if t == 0x002B:
        count = body[0]
        versions = [norm_grease(int.from_bytes(body[1 + i:3 + i], "big"))
                    for i in range(0, count, 2)]
        return bytes([count]) + b"".join(v.to_bytes(2, "big") for v in versions)
    if t == 0x0033:
        out = bytearray(body)
        pos = 2
        while pos < len(out):
            group = norm_grease(int.from_bytes(out[pos:pos + 2], "big"))
            out[pos:pos + 2] = group.to_bytes(2, "big")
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
    nciphers = b"".join(norm_grease(c).to_bytes(2, "big") for c in ciphers)
    # Chrome 133 每次连接都会随机打乱扩展顺序；比较前按归一化类型排序，
    # 顺序本身不是稳定指纹。
    normalized = sorted(((norm_grease(t), norm_body(t, body)) for t, body in exts),
                        key=lambda item: (item[0], len(item[1])))
    ext_bytes = b""
    for nt, nb in normalized:
        ext_bytes += nt.to_bytes(2, "big") + len(nb).to_bytes(2, "big") + nb
    body = (version + b"\x00" * 32 + bytes([sid_len]) + b"\x00" * sid_len
            + len(nciphers).to_bytes(2, "big") + nciphers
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
                out.append((norm_grease(group), size))
                pos += 4 + size
            return out
    return []


def main() -> int:
    if len(sys.argv) != 3:
        print("用法: chrome133_fingerprint_compare.py <ours.hex> <reference.json>")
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
    check([norm_grease(c) for c in ours_ciphers] == [norm_grease(c) for c in ref_ciphers],
          "cipher 列表（GREASE 归一）")
    ours_types = sorted(norm_grease(t) for t, _ in ours_exts)
    ref_types = sorted(norm_grease(t) for t, _ in ref_exts)
    check(ours_types == ref_types, "扩展集合（排序后，GREASE 归一）",
          "" if ours_types == ref_types else "集合不同")
    ours_groups = key_share_groups(ours)
    check(any(g == 0x11EC and size == 1216 for g, size in ours_groups),
          "key_share 含 X25519MLKEM768(1216)", str(ours_groups))
    check(ours_groups == key_share_groups(theirs), "key_share 组/长度", str(ours_groups))
    ours_n, ref_n = normalize(ours), normalize(theirs)
    check(ours_n == ref_n, "GREASE/随机字段归一后逐字节",
          "" if ours_n == ref_n else f"{len(ours_n)} vs {len(ref_n)} 字节")
    print(f"\n{len(ours_exts)} 个扩展，{len(ours_ciphers)} 个 cipher，"
          + (f"{len(failures)} 项失败" if failures else "全部通过"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
