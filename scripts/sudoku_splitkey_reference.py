#!/usr/bin/env python3
"""Sudoku 64 字节拆分私钥的独立参考实现（edwards25519）。

仅用于自检：生成拆分私钥/公钥向量，或为 mihomo 服务端生成一对密钥。
不参与 App 运行时。

    python3 scripts/sudoku_splitkey_reference.py vectors
        每行输出 "split_hex public_hex"（随机与边界向量）。

    python3 scripts/sudoku_splitkey_reference.py keypair
        输出一行 JSON：{"split": "...", "public": "..."}。
"""
import json
import secrets
import sys

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
B = (BX, BY)
IDENTITY = (0, 1)


def inv(x):
    return pow(x, P - 2, P)


def point_add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    t = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * inv(1 + t) % P
    y3 = (y1 * y2 + x1 * x2) * inv(1 - t) % P
    return (x3, y3)


def scalar_mult(k, point):
    result = IDENTITY
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def encode(point):
    x, y = point
    out = bytearray(y.to_bytes(32, "little"))
    out[31] |= (x & 1) << 7
    return bytes(out)


def le32(value):
    return value.to_bytes(32, "little")


def public_from_split(split):
    r = int.from_bytes(split[0:32], "little")
    k = int.from_bytes(split[32:64], "little")
    assert r < L and k < L, "split halves must be canonical scalars"
    return encode(scalar_mult((r + k) % L, B))


def make_split(master):
    r = secrets.randbelow(L)
    k = (master - r) % L
    return le32(r) + le32(k)


def random_master():
    return secrets.randbelow(L - 1) + 1


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "vectors"
    if mode == "vectors":
        vectors = []
        # 边界
        vectors.append((0, 0))
        vectors.append((1, 0))
        vectors.append((L - 1, 1))       # sum = 0
        vectors.append((L - 1, L - 1))   # sum = L-2
        vectors.append((L - 1, 2))       # sum = 1
        vectors.append((L // 2, L // 2))
        for _ in range(12):
            vectors.append((secrets.randbelow(L), secrets.randbelow(L)))
        for r, k in vectors:
            split = le32(r) + le32(k)
            print(split.hex(), public_from_split(split).hex())
        return
    if mode == "keypair":
        master = random_master()
        split = make_split(master)
        public = encode(scalar_mult(master, B))
        assert public_from_split(split) == public
        print(json.dumps({"split": split.hex(), "public": public.hex()}))
        return
    raise SystemExit("usage: sudoku_splitkey_reference.py [vectors|keypair]")


if __name__ == "__main__":
    main()
