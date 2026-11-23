#!/usr/bin/env python3
"""对比本项目 Firefox 120 ClientHello 与 uTLS HelloFirefox_120 参考。

- 比较 cipher 列表、扩展声明顺序、确定性扩展内容、key_share 组/长度、
  ECH GREASE 结构、JA3。
- 随机字段（random、session_id、X25519/P256 公钥、ECH config/encap/payload）
  只比较结构，不比较字节。
- ECH payload 长度允许 uTLS 的候选集 144/176/208/240（wire 长度）。
"""

import argparse
import json
import sys

DETERMINISTIC = [0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0023,
                 0x0010, 0x0005, 0x0022, 0x000D, 0x002B, 0x002D, 0x001C]
ECH_LENGTHS = {144, 176, 208, 240}


def parse(data: bytes):
    if data[0] == 0x16:
        data = data[5:]
    assert data[0] == 1, "不是 ClientHello"
    length = int.from_bytes(data[1:4], "big")
    body = data[4:4 + length]
    pos = 0
    pos += 2 + 32
    sid_len = body[pos]
    pos += 1 + sid_len
    cs_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    ciphers = [int.from_bytes(body[pos + i:pos + i + 2], "big")
               for i in range(0, cs_len, 2)]
    pos += cs_len
    pos += 1 + body[pos]
    ext_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    end = pos + ext_len
    extensions = []
    while pos < end:
        ext_type = int.from_bytes(body[pos:pos + 2], "big")
        size = int.from_bytes(body[pos + 2:pos + 4], "big")
        extensions.append((ext_type, body[pos + 4:pos + 4 + size]))
        pos += 4 + size
    return ciphers, extensions


def ext_map(extensions):
    return {t: b for t, b in extensions}


def key_share_shape(body: bytes):
    total = int.from_bytes(body[:2], "big")
    pos, out = 2, []
    while pos < total + 2:
        group = int.from_bytes(body[pos:pos + 2], "big")
        size = int.from_bytes(body[pos + 2:pos + 4], "big")
        out.append((group, size))
        pos += 4 + size
    return out


def groups(body: bytes):
    total = int.from_bytes(body[:2], "big")
    return [int.from_bytes(body[2 + i:4 + i], "big") for i in range(0, total, 2)]


def ja3(ciphers, extensions):
    curves, points = [], b""
    for ext_type, body in extensions:
        if ext_type == 0x000A:
            curves = groups(body)
        elif ext_type == 0x000B:
            points = body[1:]
    return "-".join([
        ",".join(str(c) for c in ciphers),
        ",".join(str(t) for t, _ in extensions),
        ",".join(str(c) for c in curves),
        points.hex(),
    ])


def parse_full(data: bytes):
    if data[0] == 0x16:
        data = data[5:]
    assert data[0] == 1
    length = int.from_bytes(data[1:4], "big")
    body = data[4:4 + length]
    pos = 0
    version = body[pos:pos + 2]
    pos += 2
    random = body[pos:pos + 32]
    pos += 32
    sid_len = body[pos]
    pos += 1
    sid = body[pos:pos + sid_len]
    pos += sid_len
    cs_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    ciphers = body[pos:pos + cs_len]
    pos += cs_len
    comp_len = body[pos]
    pos += 1
    comp = body[pos:pos + comp_len]
    pos += comp_len
    ext_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    end = pos + ext_len
    exts = []
    while pos < end:
        ext_type = int.from_bytes(body[pos:pos + 2], "big")
        size = int.from_bytes(body[pos + 2:pos + 4], "big")
        exts.append((ext_type, body[pos + 4:pos + 4 + size]))
        pos += 4 + size
    return version, random, sid, ciphers, comp, exts


def normalize(data: bytes) -> bytes:
    version, random, sid, ciphers, comp, exts = parse_full(data)
    norm_exts = b""
    for ext_type, body in exts:
        if ext_type == 0x0033:
            # client_shares_len(2) + [group(2) len(2) key]
            out = bytearray(body)
            pos = 2
            while pos < len(out):
                size = int.from_bytes(out[pos + 2:pos + 4], "big")
                out[pos + 4:pos + 4 + size] = b"\x00" * size
                pos += 4 + size
            body = bytes(out)
        elif ext_type == 0xFE0D:
            out = bytearray(body)
            out[5] = 0  # config_id
            encap_len = int.from_bytes(out[6:8], "big")
            out[8:8 + encap_len] = b"\x00" * encap_len
            payload_start = 10 + encap_len
            payload_len = int.from_bytes(out[8 + encap_len:payload_start], "big")
            out[payload_start:payload_start + payload_len] = b"\x00" * payload_len
            body = bytes(out)
        norm_exts += ext_type.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body
    body = (version + b"\x00" * 32 + bytes([len(sid)]) + b"\x00" * len(sid)
            + len(ciphers).to_bytes(2, "big") + ciphers
            + bytes([len(comp)]) + comp
            + len(norm_exts).to_bytes(2, "big") + norm_exts)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def ech_payload_before_tag(data: bytes) -> int:
    _, exts = parse(data)
    body = ext_map(exts)[0xFE0D]
    encap_len = int.from_bytes(body[6:8], "big")
    wire = int.from_bytes(body[8 + encap_len:10 + encap_len], "big")
    return wire - 16


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ours", required=True)
    parser.add_argument("--reference")
    parser.add_argument("--print-payload-before-tag", action="store_true")
    args = parser.parse_args()
    ours = bytes.fromhex(open(args.ours).read().strip())
    if args.print_payload_before_tag:
        print(ech_payload_before_tag(ours))
        return 0
    if not args.reference:
        parser.error("--reference is required")
    reference = json.load(open(args.reference))
    theirs = bytes.fromhex(reference["hello"])
    ours_ciphers, ours_exts = parse(ours)
    ref_ciphers, ref_exts = parse(theirs)
    failures = []

    def check(ok, label, detail=""):
        print(("PASS " if ok else "FAIL ") + label + (f"（{detail}）" if detail else ""))
        if not ok:
            failures.append(label)

    check(ours_ciphers == ref_ciphers, "cipher 列表",
          f"{len(ours_ciphers)} 个" if ours_ciphers == ref_ciphers
          else f"{ours_ciphers} != {ref_ciphers}")
    ours_types = [t for t, _ in ours_exts]
    ref_types = [t for t, _ in ref_exts]
    check(ours_types == ref_types, "扩展声明顺序",
          "" if ours_types == ref_types else f"{ours_types} != {ref_types}")
    ours_map, ref_map = ext_map(ours_exts), ext_map(ref_exts)
    for ext_type in DETERMINISTIC:
        if ext_type not in ref_map:
            continue
        check(ours_map.get(ext_type) == ref_map[ext_type],
              f"扩展 0x{ext_type:04x} 内容",
              f"{ours_map.get(ext_type, b'').hex()} != {ref_map[ext_type].hex()}"
              if ours_map.get(ext_type) != ref_map[ext_type] else "")
    if 0x0033 in ref_map:
        ours_shape = key_share_shape(ours_map[0x0033])
        ref_shape = key_share_shape(ref_map[0x0033])
        check(ours_shape == ref_shape, "key_share 组/长度",
              "" if ours_shape == ref_shape else f"{ours_shape} != {ref_shape}")
    if 0xFE0D in ref_map:
        ours_ech, ref_ech = ours_map[0xFE0D], ref_map[0xFE0D]
        # outer(1) + kdf(2) + aead(2) + config(1) + encap_len(2) + encap
        def ech_head(body):
            encap_len = int.from_bytes(body[6:8], "big")
            return (body[1:5], encap_len)
        check(ech_head(ours_ech) == ech_head(ref_ech),
              "ECH GREASE 头（kdf/aead/encap 长度）",
              "" if ech_head(ours_ech) == ech_head(ref_ech)
              else f"{ech_head(ours_ech)} != {ech_head(ref_ech)}")
        ours_payload = int.from_bytes(ours_ech[8 + ech_head(ours_ech)[1]:10 + ech_head(ours_ech)[1]], "big")
        check(ours_payload in ECH_LENGTHS, "ECH payload 长度属于候选集", str(ours_payload))
    ours_ja3, ref_ja3 = ja3(ours_ciphers, ours_exts), ja3(ref_ciphers, ref_exts)
    check(ours_ja3 == ref_ja3, "JA3",
          "" if ours_ja3 == ref_ja3 else ours_ja3 + " != " + ref_ja3)
    check(all((c & 0x0F0F) != 0x0A0A for c in ours_ciphers), "无 GREASE cipher")
    check(all((t & 0x0F0F) != 0x0A0A for t in ours_types), "无 GREASE 扩展")

    normalized_equal = normalize(ours) == normalize(theirs)
    check(normalized_equal, "归一化后逐字节",
          "" if normalized_equal else "随机字段归一化后仍有差异")
    print(f"\n{len(ours_exts)} 个扩展，{len(ours_ciphers)} 个 cipher，"
          + (f"{len(failures)} 项失败" if failures else "全部通过"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
