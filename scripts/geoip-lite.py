#!/usr/bin/env python3
"""从完整 MaxMind Country MMDB 生成精简库，或评估裁剪粒度。

为什么需要：完整 GeoLite2-Country 的搜索树约 3.2MB，其中 99% 是树结构
（node_count 545,436）。体积无法靠删字段降低——Surge 的 130KB 库数据段
只剩 322 字节，证明字段已经压到极限，唯一有效的降体积手段是**减少前缀
粒度**（合并相邻同国家的小网段）。

用法：
  # 1. 评估：对比不同粒度与完整库的判定差异
  python3 scripts/geoip-lite.py --source <完整.mmdb> --analyze

  # 2. 导出：把所有前缀按给定最小粒度导出成国家码表
  python3 scripts/geoip-lite.py --source <完整.mmdb> --export pipl.txt.gz
"""
import argparse
import gzip
import struct
import sys

MARKER = b"\xab\xcd\xefMaxMind.com"


class MMDB:
    """只读 MaxMind DB 的最小实现：解元数据 + 遍历搜索树。"""

    def __init__(self, path):
        self.data = open(path, "rb").read()
        i = self.data.rfind(MARKER)
        if i < 0:
            raise SystemExit("不是 MMDB：找不到元数据标记")
        self.data_start = 0          # 解析元数据时指针尚无意义，先占位
        meta, _ = self._decode(i + len(MARKER))
        if not isinstance(meta, dict):
            raise SystemExit("元数据不是 map")
        self.meta = meta
        self.node_count = meta.get("node_count")
        self.record_size = meta.get("record_size")
        self.build_epoch = meta.get("build_epoch") or 0
        if not self.node_count or not self.record_size:
            raise SystemExit("元数据缺 node_count / record_size")
        self.tree_size = self.node_count * (self.record_size // 4)
        self.data_start = self.tree_size + 16
        # IPv4 树的起点：沿 96 个 0 位走下去（MMDB 用 128 位树表示 IPv4）
        node = 0
        for _ in range(96):
            if node >= self.node_count:
                break
            node = self._record(node, False)
        self.ipv4_start = node

    @property
    def database_type(self):
        return self.meta.get("database_type", "")

    # ---------- 搜索树 ----------

    def _record(self, node, right):
        rs = self.record_size
        if rs == 24:
            off = node * 6
            if right:
                return int.from_bytes(self.data[off + 3:off + 6], "big")
            return int.from_bytes(self.data[off:off + 3], "big")
        if rs == 28:
            b = self.data[node * 7:node * 7 + 7]
            left = int.from_bytes(b[0:3], "big") | ((b[3] & 0xF0) << 20)
            rightv = int.from_bytes(b[3:7], "big") & 0x0FFFFFFF
            return rightv if right else left
        off = node * 8
        return int.from_bytes(self.data[off + 4:off + 8] if right else
                              self.data[off:off + 4], "big")

    # ---------- 数据解码 ----------

    def _decode(self, off):
        """返回 (值, 下一个偏移)。严格按 MMDB 规范实现。

        类型号容易记错，这里是权威表（type 1 是 **pointer**，不是字符串）：
          1 pointer · 2 utf8_string · 3 double · 4 bytes · 5 uint16
          6 uint32 · 7 map · 8 int32 · 9 uint64 · 11 array
          14 boolean（size 即值）· 15 float
        控制字节高 3 位为 0 时是扩展类型：真实类型 = 7 + 下一字节。
        """
        d = self.data
        ctrl = d[off]
        raw_type = ctrl >> 5
        p = off + 1

        # pointer 是特例：不遵循常规 size 语义，且它指向的偏移相对数据段起点。
        if raw_type == 1:
            selector = (ctrl >> 3) & 0x3
            if selector == 0:
                value = (ctrl & 0x7) << 8 | d[p]; p += 1
            elif selector == 1:
                value = ((ctrl & 0x7) << 16 | d[p] << 8 | d[p + 1]) + 2048; p += 2
            elif selector == 2:
                value = ((ctrl & 0x7) << 24 | d[p] << 16 | d[p + 1] << 8
                         | d[p + 2]) + 526336; p += 3
            else:
                value = int.from_bytes(d[p:p + 4], "big"); p += 4
            v, _ = self._decode(self.data_start + value)
            return v, p

        typ = raw_type
        if typ == 0:
            typ = 7 + d[p]; p += 1
        size = ctrl & 0x1F
        if size == 29:
            size = 29 + d[p]; p += 1
        elif size == 30:
            size = 285 + (d[p] << 8 | d[p + 1]); p += 2
        elif size == 31:
            size = 65821 + (d[p] << 16 | d[p + 1] << 8 | d[p + 2]); p += 3

        if typ == 2:                      # utf8_string
            return d[p:p + size].decode("utf-8", "replace"), p + size
        if typ == 7:                      # map
            out = {}
            for _ in range(size):
                k, p = self._decode(p)
                v, p = self._decode(p)
                if isinstance(k, str):
                    out[k] = v
            return out, p
        if typ == 11:                     # array
            arr = []
            for _ in range(size):
                v, p = self._decode(p)
                arr.append(v)
            return arr, p
        if typ in (5, 6, 9):              # uint16 / uint32 / uint64
            return int.from_bytes(d[p:p + size], "big"), p + size
        if typ == 8:                      # int32
            return int.from_bytes(d[p:p + size], "big", signed=True), p + size
        if typ == 14:                     # boolean：size 即值
            return bool(size), p
        if typ == 3:                      # double
            return None, p + 8
        if typ == 15:                     # float
            return None, p + 4
        if typ == 4:                      # bytes
            return None, p + size
        return None, p + size

    def value_at(self, node):
        """数据段指针 → 解码后的 map。"""
        off = self.tree_size + (node - self.node_count)
        v, _ = self._decode(off)
        return v if isinstance(v, dict) else None

    def countryCode_py(self, ip):
        """按 32 位 IPv4 整数查国家码。"""
        node = self.ipv4_start
        for shift in range(31, -1, -1):
            if node >= self.node_count:
                break
            node = self._record(node, bool((ip >> shift) & 1))
        if node <= self.node_count:
            return None
        return self.country_of(node)

    def country_of(self, node):
        rec = self.value_at(node)
        if not rec:
            return None
        country = rec.get("country") or {}
        code = country.get("iso_code")
        return code if isinstance(code, str) and code else None


def enumerate_prefixes(db):
    """遍历 IPv4 搜索树，产出 (前缀整数, 前缀长度, 国家码)。

    MMDB 的树是 **DAG**：同一内部节点会被多个前缀共享（相邻小网段折叠成
    同一节点）。所以不能只靠递归下行——必须记住「节点 + 当前深度」，
    否则共享节点会被按不同前缀重复展开，条目数爆炸。

    用显式栈而非递归：树深可达 32 层、分支多，Python 默认递归上限不够。
    """
    out = []
    # (节点, 前缀, 已消耗位数)
    stack = [(db.ipv4_start, 0, 0)]
    # 同一 (节点, 深度) 只展开一次；记录它是从哪个前缀到达的，
    # 用于还原前缀地址。
    seen = {}

    while stack:
        node, prefix, bits = stack.pop()
        key = (node, bits)
        if key in seen:
            continue
        seen[key] = prefix

        if node >= db.node_count:
            if node > db.node_count:
                code = db.country_of(node)
                if code:
                    out.append((prefix, bits, code))
            continue
        if bits >= 32:
            continue
        # 左子树（位 0）保持前缀；右子树（位 1）置位。
        stack.append((db._record(node, False), prefix, bits + 1))
        stack.append((db._record(node, True), prefix | (1 << (31 - bits)), bits + 1))

    return out


# 精度评估：对同一批探针 IP，比较「截断到某粒度」与「完整库」的国家码是否一致。
def evaluate(db, entries, limit, probes=200000):
    """返回 (一致率, 不一致数, 样本)。探针在真实网段内均匀采样。"""
    import random
    rnd = random.Random(20261118)
    # 按粒度截断后建表：前缀 → 国家码（细条目合并到 limit）
    buckets = {}
    for prefix, bits, code in entries:
        if bits > limit:
            bits = limit
            prefix &= (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
        buckets.setdefault((prefix, bits), {})
        buckets[(prefix, bits)][code] = buckets[(prefix, bits)].get(code, 0) + 1
    table = {}
    for (prefix, bits), counter in buckets.items():
        table[(prefix, bits)] = max(counter.items(), key=lambda kv: kv[1])[0]
    # 按长度分组，便于最长前缀匹配
    by_len = {}
    for (prefix, bits), code in table.items():
        by_len.setdefault(bits, []).append((prefix, code))
    for v in by_len.values():
        v.sort()

    import bisect
    def guess(ip):
        for bits in sorted(by_len, reverse=True):
            mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
            base = ip & mask
            arr = by_len[bits]
            keys = [x[0] for x in arr]
            i = bisect.bisect_left(keys, base)
            if i < len(arr) and arr[i][0] == base:
                return arr[i][1]
        return None

    # 探针：从每个真实前缀里取样
    total = mismatch = unknown = 0
    samples = []
    for prefix, bits, code in entries:
        span = 1 << (32 - bits)
        n = max(1, min(4, probes // max(1, len(entries))))
        for _ in range(n):
            ip = (prefix + rnd.randrange(span)) & 0xFFFFFFFF
            got = guess(ip)
            total += 1
            if got is None:
                unknown += 1
                if len(samples) < 6:
                    samples.append((f"{ip>>24&255}.{ip>>16&255}.{ip>>8&255}.{ip&255}",
                                    code, got))
            elif got != code:
                mismatch += 1
                if len(samples) < 6:
                    samples.append((f"{ip>>24&255}.{ip>>16&255}.{ip>>8&255}.{ip&255}",
                                    code, got))
    acc = (total - mismatch - unknown) / total * 100 if total else 0
    return acc, mismatch, unknown, total, samples


def compare(truth_db, target_db, probes=200000):
    """以 truth_db 为真值，评估 target_db 的国家码一致率。"""
    truth = enumerate_prefixes(truth_db)
    import random
    rnd = random.Random(20261118)
    total = ok = wrong = unknown = 0
    samples = []
    for prefix, bits, code in truth:
        span = 1 << (32 - bits)
        for _ in range(max(1, min(4, probes // max(1, len(truth))))):
            ip = (prefix + rnd.randrange(span)) & 0xFFFFFFFF
            got = target_db.countryCode_py(ip)
            total += 1
            if got is None:
                unknown += 1
            elif got == code:
                ok += 1
            else:
                wrong += 1
                if len(samples) < 8:
                    samples.append((f"{ip>>24&255}.{ip>>16&255}.{ip>>8&255}.{ip&255}",
                                    code, got))
    return ok, wrong, unknown, total, samples


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True, help="完整 Country MMDB 路径")
    ap.add_argument("--analyze", action="store_true", help="评估不同粒度的精度损失")
    ap.add_argument("--export", help="导出精简国家码表（.txt 或 .txt.gz）")
    ap.add_argument("--min-prefix", type=int, default=20,
                    help="导出时使用的最长前缀（更细的一律截断到该长度）")
    ap.add_argument("--compare", help="把该库当作真值，评估另一库的精度")
    args = ap.parse_args()

    db = MMDB(args.source)
    entries = enumerate_prefixes(db)
    print(f"源库: {args.source}")
    print(f"  build_epoch={db.build_epoch}  node_count={db.node_count:,}  "
          f"record_size={db.record_size}  体积={len(db.data):,}")
    print(f"  IPv4 前缀条目: {len(entries):,}")
    codes = sorted({c for _, _, c in entries})
    print(f"  国家/地区码: {len(codes)}")

    if args.analyze:
        print("\n各粒度的条目数与实测精度（探针取自真实网段）：")
        print(f"  {'粒度':<6} {'条目数':>8} {'一致':>8} {'不一致':>8} {'未命中':>8}")
        for limit in (16, 18, 20, 22, 24, 28, 32):
            keep = [e for e in entries if e[1] <= limit]
            acc, mis, unk, total, _ = evaluate(db, entries, limit)
            print(f"  ≤/{limit:<5} {len(keep):>8,} {acc:>7.2f}% {mis:>8,} {unk:>8,}")

    if args.compare:
        other = MMDB(args.compare)
        ok, wrong, unknown, total, samples = compare(db, other)
        print(f"\n以源库为真值，评估 {args.compare}：")
        print(f"  条目={total:,}  一致={ok:,} ({ok/total*100:.2f}%)  "
              f"错判={wrong:,} ({wrong/total*100:.2f}%)  未命中={unknown:,}")
        print(f"  对方: node_count={other.node_count:,} "
              f"build_epoch={other.build_epoch} 体积={len(other.data):,}")
        for ip, want, got in samples:
            print(f"    样本 {ip}: 真值={want} 对方={got}")

    if args.export:
        # 粒度过细的条目合并到 --min-prefix：同前缀下按国家码去重，
        # 一个前缀若被多个国家占据则取条目数最多的那个（保守）。
        buckets = {}
        for prefix, bits, code in entries:
            if bits > args.min_prefix:
                bits = args.min_prefix
                prefix = prefix & (0xFFFFFFFF << (32 - bits) & 0xFFFFFFFF)
            key = (prefix, bits)
            buckets.setdefault(key, {})
            buckets[key][code] = buckets[key].get(code, 0) + (1 << (32 - bits) if False else 1)

        lines = []
        for (prefix, bits), counter in sorted(buckets.items()):
            best = max(counter.items(), key=lambda kv: kv[1])[0]
            octets = [(prefix >> 24) & 255, (prefix >> 16) & 255,
                      (prefix >> 8) & 255, prefix & 255]
            lines.append(f"{octets[0]}.{octets[1]}.{octets[2]}.{octets[3]}/{bits}\t{best}")

        payload = ("\n".join(lines) + "\n").encode()
        if args.export.endswith(".gz"):
            with gzip.open(args.export, "wb", compresslevel=9) as f:
                f.write(payload)
        else:
            open(args.export, "wb").write(payload)
        print(f"\n已导出 {len(lines):,} 条 → {args.export} "
              f"（{len(payload):,} 字节，压缩后见文件大小）")


if __name__ == "__main__":
    main()
