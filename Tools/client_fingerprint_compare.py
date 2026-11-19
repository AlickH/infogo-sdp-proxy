#!/usr/bin/env python3
"""把本项目自建的 Chrome 指纹 ClientHello 与 uTLS 参考做字段级对比。

输入：
  --ours       线上抓到的 TLS 记录（hex 文本，含 5 字节记录头）
  --reference  Tools/ClientFingerprintReference 生成的 JSON（canonical + stock）
  --sni        期望的 SNI
  --report     可选：把逐项对比结果追加写到这个文件

比对策略（三层，由弱到强）：
  1. uTLS 原样 `HelloChrome_120`（stock，随机打乱扩展顺序、随机 ECH payload）：
     归一化 GREASE 后断言 cipher 列表/扩展集合/各扩展内容一致——证明"指纹集合"
     与 mihomo 实际用的 uTLS 一致；扩展顺序不同是 Chrome 106+ 的既定随机化，
     单独列为允许差异。
  2. 同一规格但不打乱扩展顺序、ECH payload 长度固定的 canonical 参考：
     扩展声明顺序、每个扩展内容逐字段一致。
  3. 把随机字段（random/session_id/GREASE 值/X25519 公钥/ECH GREASE 的
     config_id+encap+payload）归一化成固定值后，两条 ClientHello 逐**字节**比较。
     这一步等价于"字段级 + 线格式级"都一致。

退出码 0 = 全部断言通过；非 0 = 有断言失败（打印 FAIL 原因）。
"""

import argparse
import json
import sys

GREASE = 0x0A0A

EXT_SNI = 0x0000
EXT_EMS = 0x0017
EXT_RENEG = 0xFF01
EXT_GROUPS = 0x000A
EXT_POINTS = 0x000B
EXT_TICKET = 0x0023
EXT_ALPN = 0x0010
EXT_STATUS = 0x0005
EXT_SIGALGS = 0x000D
EXT_SCT = 0x0012
EXT_KEYSARE = 0x0033
EXT_PSK_MODES = 0x002D
EXT_VERSIONS = 0x002B
EXT_COMPRESS_CERT = 0x001B
EXT_ALPS = 0x4469
EXT_ECH = 0xFE0D
EXT_PADDING = 0x0015

# 扩展内容确定的那些类型：归一化后必须逐字节相同。
DETERMINISTIC_EXTS = {
    EXT_SNI, EXT_EMS, EXT_RENEG, EXT_POINTS, EXT_TICKET, EXT_ALPN,
    EXT_STATUS, EXT_SIGALGS, EXT_SCT, EXT_PSK_MODES, EXT_COMPRESS_CERT,
    EXT_ALPS,
}

failures = []
checked = []
report_lines = []


def is_grease(value: int) -> bool:
    """RFC 8701：0x?a?a 且高低字节相同。"""
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


def norm_grease(value: int) -> int:
    return GREASE if is_grease(value) else value


def check(ok: bool, label: str, detail: str = "") -> None:
    line = f"{'PASS' if ok else 'FAIL'} {label}" + (f"（{detail}）" if detail else "")
    print(line)
    report_lines.append(line)
    if ok:
        checked.append(label)
    else:
        failures.append(line)


def parse_client_hello(data: bytes):
    """解析 TLS 记录或裸 ClientHello 握手消息 → 结构化字典。

    抓包拿到的是完整 TLS 记录（5 字节记录头 + 握手消息）；uTLS 参考导出的
    `HandshakeState.Hello.Raw` 是裸握手消息（含 4 字节握手头），这里两种都接受。
    """
    if len(data) < 5:
        raise ValueError("数据短于 5 字节")
    if data[0] == 0x16:
        record_version = data[1:3]
        record_len = int.from_bytes(data[3:5], "big")
        if len(data) != 5 + record_len:
            raise ValueError(
                f"记录长度不符：头部声明 {record_len}，实际 {len(data) - 5}")
        payload = data[5:]
        wire_len = len(data)
    elif data[0] == 0x01 and int.from_bytes(data[1:4], "big") == len(data) - 4:
        record_version = b"\x03\x03"
        payload = data
        wire_len = 4 + len(data)
    else:
        raise ValueError(f"既不是 TLS 记录也不是 ClientHello（type=0x{data[0]:02x}）")
    if len(payload) < 4 or payload[0] != 0x01:
        raise ValueError("记录内容不是 ClientHello")
    hs_len = int.from_bytes(payload[1:4], "big")
    if len(payload) != 4 + hs_len:
        raise ValueError(f"握手长度不符：声明 {hs_len}，实际 {len(payload) - 4}")
    body = payload[4:]
    if len(body) < 35:
        raise ValueError("ClientHello 过短")
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(body):
            raise ValueError("ClientHello 越界")
        out = body[pos:pos + n]
        pos += n
        return out

    legacy_version = int.from_bytes(take(2), "big")
    random = take(32)
    sid_len = take(1)[0]
    session_id = take(sid_len)
    cs_len = int.from_bytes(take(2), "big")
    if cs_len % 2:
        raise ValueError("cipher suites 长度不是偶数")
    ciphers = [int.from_bytes(take(2), "big") for _ in range(cs_len // 2)]
    comp_len = take(1)[0]
    compression = take(comp_len)
    ext_total = int.from_bytes(take(2), "big")
    ext_end = pos + ext_total
    if ext_end > len(body):
        raise ValueError("扩展长度越界")
    extensions = []
    while pos < ext_end:
        ext_type = int.from_bytes(take(2), "big")
        ext_len = int.from_bytes(take(2), "big")
        extensions.append((ext_type, take(ext_len)))
    if pos != ext_end:
        raise ValueError("扩展解析错位")
    if pos != len(body):
        raise ValueError("ClientHello 尾部有多余字节")
    return {
        "record_version": record_version,
        "legacy_version": legacy_version,
        "random": random,
        "session_id": session_id,
        "ciphers": ciphers,
        "compression": compression,
        "extensions": extensions,
        "wire_len": wire_len,
    }


def ext_map(hello):
    """type(归一化 GREASE) → [body, ...]，保持出现顺序（GREASE 应各只出现一次）。"""
    out: dict[int, list[bytes]] = {}
    for ext_type, body in hello["extensions"]:
        out.setdefault(norm_grease(ext_type), []).append(body)
    return out


def parse_ech_body(body: bytes) -> dict:
    if len(body) < 42:
        raise ValueError("ECH GREASE 扩展过短")
    if body[0] != 0:
        raise ValueError(f"ECH GREASE 的 ClientHelloType 应为 outer(0)，实际 {body[0]}")
    kdf = int.from_bytes(body[1:3], "big")
    aead = int.from_bytes(body[3:5], "big")
    config_id = body[5]
    encap_len = int.from_bytes(body[6:8], "big")
    if 8 + encap_len + 2 > len(body):
        raise ValueError("ECH GREASE encap 越界")
    encap = body[8:8 + encap_len]
    payload_len = int.from_bytes(body[8 + encap_len:10 + encap_len], "big")
    payload = body[10 + encap_len:]
    if payload_len != len(payload):
        raise ValueError(
            f"ECH GREASE payload 长度不符：声明 {payload_len}，实际 {len(payload)}")
    return {
        "kdf": kdf, "aead": aead, "config_id": config_id,
        "encap": encap, "payload": payload,
    }


def parse_key_share(body: bytes) -> dict:
    if len(body) < 2:
        raise ValueError("key_share 过短")
    total = int.from_bytes(body[:2], "big")
    if total != len(body) - 2:
        raise ValueError("key_share list 长度不符")
    shares = []
    pos = 2
    while pos < len(body):
        group = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        klen = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        if pos + klen > len(body):
            raise ValueError("key_share 越界")
        shares.append((group, body[pos:pos + klen]))
        pos += klen
    return {"shares": shares}


def normalize_groups(body: bytes) -> bytes:
    n = int.from_bytes(body[:2], "big")
    if n != len(body) - 2 or n % 2:
        raise ValueError("supported_groups 长度不符")
    groups = [norm_grease(int.from_bytes(body[i:i + 2], "big"))
              for i in range(2, len(body), 2)]
    return b"__groups__" + json.dumps(groups, sort_keys=True).encode()


def normalize_versions(body: bytes) -> bytes:
    n = body[0]
    if n != len(body) - 1 or n % 2:
        raise ValueError("supported_versions 长度不符")
    versions = [norm_grease(int.from_bytes(body[i:i + 2], "big"))
                for i in range(1, len(body), 2)]
    return b"__versions__" + json.dumps(versions, sort_keys=True).encode()


def normalize_ext_body(ext_type: int, body: bytes) -> bytes:
    """把扩展内容归一化：随机字段替换成占位符，GREASE 值映射成 0x0a0a。"""
    ext_type = norm_grease(ext_type)
    if ext_type == EXT_GROUPS:
        return normalize_groups(body)
    if ext_type == EXT_VERSIONS:
        return normalize_versions(body)
    if ext_type == EXT_KEYSARE:
        parsed = parse_key_share(body)
        out = []
        for group, data in parsed["shares"]:
            group = norm_grease(group)
            if is_grease(group) or group == GREASE:
                out.append((group, data.hex()))
            else:
                # 非 GREASE 组的公钥是随机 X25519 公钥，只比长度。
                out.append((group, "random:%d" % len(data)))
        return b"__keyshare__" + json.dumps(out).encode()
    if ext_type == EXT_ECH:
        parsed = parse_ech_body(body)
        return b"__ech__" + json.dumps({
            "kdf": parsed["kdf"],
            "aead": parsed["aead"],
            "encap_len": len(parsed["encap"]),
            "payload_len": len(parsed["payload"]),
        }, sort_keys=True).encode()
    if ext_type == EXT_SNI:
        # SNI 内容是确定的，但要按"主机名"比较，避免长度前缀被误当随机值。
        if len(body) < 2:
            raise ValueError("SNI 过短")
        list_len = int.from_bytes(body[:2], "big")
        if list_len != len(body) - 2:
            raise ValueError("SNI list 长度不符")
        name_type = body[2]
        name_len = int.from_bytes(body[3:5], "big")
        return b"__sni__" + json.dumps({
            "name_type": name_type,
            "name": body[5:5 + name_len].decode("ascii"),
        }, sort_keys=True).encode()
    return body


def normalize_hello(hello) -> bytes:
    """把整条 ClientHello 重编码成"随机字段已归一"的字节串，用于逐字节比较。"""
    parts = [b"v", hello["legacy_version"].to_bytes(2, "big")]
    parts.append(b"random:" + b"\x00" * 32)
    parts.append(b"sid:" + b"\x00" * len(hello["session_id"]))
    ciphers = [norm_grease(c) for c in hello["ciphers"]]
    parts.append(b"ciphers:" + json.dumps(ciphers).encode())
    parts.append(b"comp:" + hello["compression"])
    exts = []
    for ext_type, body in hello["extensions"]:
        exts.append((norm_grease(ext_type), normalize_ext_body(ext_type, body)))
    parts.append(b"exts:" + json.dumps(
        [(t, b.hex()) for t, b in exts]).encode())
    return b"|".join(parts)


def ja3(hello, include_order: bool = True) -> str:
    """JA3 字符串：GREASE 值过滤掉（与 JA3 参考实现一致）。"""
    version = hello["legacy_version"]
    ciphers = [str(c) for c in hello["ciphers"] if not is_grease(c)]
    exts = [str(t) for t, _ in hello["extensions"] if not is_grease(t)]
    groups = []
    for ext_type, body in hello["extensions"]:
        if norm_grease(ext_type) == EXT_GROUPS:
            groups = [str(norm_grease(int.from_bytes(body[i:i + 2], "big")))
                      for i in range(2, len(body), 2)
                      if not is_grease(int.from_bytes(body[i:i + 2], "big"))]
    points = []
    for ext_type, body in hello["extensions"]:
        if norm_grease(ext_type) == EXT_POINTS:
            points = [str(b) for b in body[1:]]
    ext_list = exts if include_order else sorted(exts, key=int)
    return ",".join([str(version), "-".join(ciphers), "-".join(ext_list),
                     "-".join(groups), "-".join(points)])


def ja3_without_padding(hello) -> str:
    """JA3 字段集合比较用：扩展类型排序后拼接，去掉 padding（其有无取决于
    ECH GREASE 的随机 payload 长度）。"""
    copy = dict(hello)
    copy["extensions"] = [(t, b) for t, b in hello["extensions"]
                          if norm_grease(t) != EXT_PADDING]
    return ja3(copy, include_order=False)


def compare(ours, reference, sni: str) -> None:
    print(f"== 被检 ClientHello：{len(ours['extensions'])} 个扩展，"
          f"记录 {ours['wire_len']} 字节")
    report_lines.append(
        f"== ours: {len(ours['extensions'])} ext, {ours['wire_len']} B")

    check(ours["record_version"] == b"\x03\x03",
          "TLS 记录版本 0x0303", ours["record_version"].hex())
    check(ours["legacy_version"] == 0x0303,
          "ClientHello legacy_version 0x0303", hex(ours["legacy_version"]))
    check(len(ours["session_id"]) == 32,
          "legacy_session_id 32 字节（Chrome/uTLS 的 middlebox 兼容值）",
          str(len(ours["session_id"])))
    check(ours["compression"] == b"\x00", "compression_methods = [null]")

    # ── 1) 与 uTLS 原样 HelloChrome_120（随机打乱）比较集合与内容 ──
    stock = parse_client_hello(bytes.fromhex(reference["stock"]["hello"]))
    ours_map = ext_map(ours)
    stock_map = ext_map(stock)
    check([norm_grease(c) for c in ours["ciphers"]]
          == [norm_grease(c) for c in stock["ciphers"]],
          "cipher suites 列表与 uTLS HelloChrome_120 一致（归一化 GREASE）")
    # padding 是否出现取决于 ECH GREASE 的随机 payload 长度（255<长度<512 才补
    # 到 512），stock 每次随机、我们也会随机，所以集合比较排除 padding。
    ours_set = set(ours_map) - {EXT_PADDING}
    stock_set = set(stock_map) - {EXT_PADDING}
    check(ours_set == stock_set,
          "扩展类型集合与 uTLS HelloChrome_120 一致（归一化 GREASE，padding 单独比）",
          f"{len(ours_set)} vs {len(stock_set)}")
    for ext_type in sorted(ours_set):
        if ext_type in (GREASE, EXT_ECH):
            continue
        a = normalize_ext_body(ext_type, ours_map[ext_type][0])
        b = normalize_ext_body(ext_type, stock_map[ext_type][0])
        check(a == b, f"扩展 0x{ext_type:04x} 内容与 uTLS 一致")
    # ECH GREASE：结构一致（长度可以不同，Chrome 在 4 个长度里随机）
    ours_ech = parse_ech_body(ours_map[EXT_ECH][0])
    stock_ech = parse_ech_body(stock_map[EXT_ECH][0])
    check(ours_ech["kdf"] == stock_ech["kdf"] and ours_ech["aead"] == stock_ech["aead"]
          and len(ours_ech["encap"]) == len(stock_ech["encap"]) == 32,
          "ECH GREASE 结构一致（kdf/aead/encap 32B）")
    check(len(ours_ech["payload"]) in (144, 176, 208, 240),
          "ECH GREASE payload 长度属于 Chrome 的 4 个取值",
          str(len(ours_ech["payload"])))
    if (EXT_PADDING in ours_map) != (EXT_PADDING in stock_map):
        print("NOTE padding 扩展有无与本次 stock 参考不同：stock 的 ECH GREASE "
              "payload 长度随机，padding 只在未打 padding 的记录长度落在 "
              "(255,512) 时出现；两者都已按 BoringPaddingStyle 规则算过，允许差异")
        report_lines.append("NOTE padding 有无与本次 stock 参考不同（随机 ECH "
                            "payload 长度导致，canonical 比较仍严格断言）")

    # ── 2) 与 canonical 参考（声明顺序、同 ECH payload 长度）逐字段比较 ──
    target_payload = len(ours_ech["payload"])
    canonical = None
    for item in reference["canonical"]:
        if item["wire_payload"] == target_payload:
            canonical = parse_client_hello(bytes.fromhex(item["hello"]))
            break
    if canonical is None:
        check(False, "找到同 ECH payload 长度的 canonical 参考",
              str(target_payload))
        return
    check(True, "canonical 参考匹配 ECH payload 长度", f"{target_payload}B")

    check([norm_grease(c) for c in ours["ciphers"]]
          == [norm_grease(c) for c in canonical["ciphers"]],
          "cipher suites 列表与 canonical 参考逐一相等")
    ours_types = [norm_grease(t) for t, _ in ours["extensions"]]
    canon_types = [norm_grease(t) for t, _ in canonical["extensions"]]
    check(ours_types == canon_types, "扩展顺序与 uTLS 声明顺序一致",
          f"{[hex(t) for t in ours_types]}")
    for ext_type in sorted(DETERMINISTIC_EXTS | {EXT_GROUPS, EXT_VERSIONS,
                                                EXT_KEYSARE}):
        if ext_type not in ext_map(ours) or ext_type not in ext_map(canonical):
            continue
        a = normalize_ext_body(ext_type, ext_map(ours)[ext_type][0])
        b = normalize_ext_body(ext_type, ext_map(canonical)[ext_type][0])
        check(a == b, f"扩展 0x{ext_type:04x} 与 canonical 参考一致")
    # SNI 必须就是期望的主机名（cy 链接的是真实服务端域名）。
    sni_body = ext_map(ours).get(EXT_SNI, [None])[0]
    if sni_body is not None:
        got_sni = normalize_ext_body(EXT_SNI, sni_body).decode()
        check(json.loads(got_sni.split("__sni__", 1)[1])["name"] == sni,
              "SNI 与配置一致", sni)
    # padding：uTLS 与我们的实现都用 BoringPaddingStyle，出现与否必须一致。
    has_padding = EXT_PADDING in ext_map(ours)
    check(has_padding == (EXT_PADDING in ext_map(canonical)),
          "padding 扩展出现与否与 canonical 参考一致",
          f"padding={has_padding}")

    # ── 3) 归一化后逐字节比较 ──
    ours_norm = normalize_hello(ours)
    canon_norm = normalize_hello(canonical)
    check(ours_norm == canon_norm, "随机字段归一化后 ClientHello 逐字节相等",
          f"{len(ours_norm)}B vs {len(canon_norm)}B")

    # ── JA3 ──
    ours_ja3 = ja3(ours)
    canon_ja3 = ja3(canonical)
    stock_ja3 = ja3(stock)
    check(ours_ja3 == canon_ja3, "JA3 字符串与 canonical 参考一致", ours_ja3)
    ours_ja3_sorted = ja3_without_padding(ours)
    stock_ja3_sorted = ja3_without_padding(stock)
    check(ours_ja3_sorted == stock_ja3_sorted,
          "JA3 字段集合（扩展排序后、排除 padding）与 uTLS HelloChrome_120 一致")
    if stock_ja3 != ours_ja3:
        print("NOTE uTLS HelloChrome_120 每次连接随机打乱扩展顺序，"
              "stock JA3 与本次顺序不同（Chrome 106+ 的既定行为，允许差异）：")
        report_lines.append("NOTE stock JA3（随机打乱）与 canonical JA3 不同")
    print(f"JA3(ours)     = {ours_ja3}")
    print(f"JA3(canonical)= {canon_ja3}")
    print(f"JA3(stock)    = {stock_ja3}")
    report_lines.append(f"JA3(ours)={ours_ja3}")
    report_lines.append(f"JA3(stock)={stock_ja3}")
    report_lines.append(f"record_len={ours['wire_len']} "
                        f"ech_payload={target_payload} padding={has_padding}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ours", required=True, help="抓包得到的 TLS 记录 hex 文件")
    parser.add_argument("--reference", required=True, help="uTLS 参考 JSON")
    parser.add_argument("--sni", default="example.com")
    parser.add_argument("--report", default="")
    args = parser.parse_args()
    try:
        with open(args.ours) as fh:
            raw = bytes.fromhex("".join(fh.read().split()))
        with open(args.reference) as fh:
            reference = json.load(fh)
        ours = parse_client_hello(raw)
    except (ValueError, OSError, json.JSONDecodeError) as error:
        print(f"FAIL 解析失败：{error}")
        return 1
    compare(ours, reference, args.sni)
    if args.report:
        with open(args.report, "a") as fh:
            fh.write("\n".join(report_lines) + "\n")
    if failures:
        print(f"\n{len(failures)} 项失败，{len(checked)} 项通过")
        return 1
    print(f"\n{len(checked)} 项断言全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
