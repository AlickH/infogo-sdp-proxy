#!/usr/bin/env python3
"""把 restls_record_tap.py 落盘的两方向 Restls 数据流还原成 Snell v4 明文帧。

用于「记录级对比」：tap 给出等价于服务端/客户端记录层看到的 data 字节流，
本脚本再用 Snell 的 AEAD 把它解成帧（salt、帧头、payload），从而回答
「服务端到底写了什么/读到哪一步」而不是靠猜。

用法：
  restls_tap_analyze.py --psk SNELL_PSK --dir DIR [--conn N]
"""

import argparse
import os
import subprocess
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def snell_key2(psk: bytes, salt: bytes) -> bytes:
    # salt 是随机二进制，必须按 bytes 传参（str 会经 UTF-8 编码而破坏字节）。
    out = subprocess.run(
        [b"argon2", salt, b"-id", b"-t", b"3", b"-m", b"3",
         b"-p", b"1", b"-l", b"32", b"-r"],
        input=psk, capture_output=True)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.decode())
    return bytes.fromhex(out.stdout.decode().strip())[:16]


def nonce_bytes(counter: int) -> bytes:
    return counter.to_bytes(12, "little")


def swap_padding(padding: bytearray, payload: bytearray) -> None:
    limit = min(len(padding), len(payload))
    for i in range(0, limit, 2):
        padding[i], payload[i] = payload[i], padding[i]


def decode_stream(name: str, buf: bytes, psk: bytes) -> None:
    print("== %s：%d 字节 Restls data" % (name, len(buf)))
    if len(buf) < 16:
        print("   （不足 salt）")
        return
    salt = buf[:16]
    key = snell_key2(psk, salt)
    aead = AESGCM(key)
    nonce = 0
    off = 16
    print("   salt=%s key=%s" % (salt.hex(), key.hex()))
    frames = 0
    while off + 23 <= len(buf):
        header_cipher = buf[off:off + 23]
        off += 23
        try:
            header = aead.decrypt(nonce_bytes(nonce), header_cipher, None)
        except Exception as err:
            print("   [%d] 帧头解密失败（剩余 %d 字节）：%s" % (frames, len(buf) - off + 23, err))
            print("        剩余 hex: %s" % buf[off - 23:off - 23 + min(64, len(buf))].hex())
            return
        nonce += 1
        if len(header) != 7 or header[0] != 4:
            print("   [%d] 帧头非法：%s" % (frames, header.hex()))
            return
        padding = (header[3] << 8) | header[4]
        length = (header[5] << 8) | header[6]
        if length == 0:
            if padding != 0:
                print("   [%d] 零帧带 padding=%d" % (frames, padding))
                return
            print("   [%d] 零长度帧（finish/zero chunk）" % frames)
            return
        need = padding + length + 16
        if off + need > len(buf):
            print("   [%d] 数据不完整：需要 %d，剩余 %d（padding=%d len=%d）"
                  % (frames, need, len(buf) - off, padding, length))
            print("        帧头 hex=%s" % header.hex())
            return
        body = bytearray(buf[off:off + need])
        off += need
        if padding:
            pad = body[:padding]
            payload_cipher = body[padding:]
            swap_padding(pad, payload_cipher)
            body = payload_cipher
        try:
            payload = aead.decrypt(nonce_bytes(nonce), bytes(body), None)
        except Exception as err:
            print("   [%d] 载荷解密失败（padding=%d len=%d）：%s"
                  % (frames, padding, length, err))
            return
        nonce += 1
        preview = payload[:48]
        printable = "".join(chr(c) if 32 <= c < 127 else "." for c in preview)
        print("   [%d] padding=%d len=%d payload[:48]=%s |%s|"
              % (frames, padding, length, preview.hex(), printable))
        frames += 1
    if off != len(buf):
        print("   尾部剩余 %d 字节：%s" % (len(buf) - off, buf[off:off + 64].hex()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--psk", required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--conn", type=int, default=None)
    args = ap.parse_args()
    psk = args.psk.encode()
    conns = sorted({int(n.split("-")[1]) for n in os.listdir(args.dir)
                    if n.startswith("conn-")})
    for cid in conns:
        if args.conn is not None and cid != args.conn:
            continue
        print("#" * 24, "conn", cid)
        for direction in ("c2s", "s2c"):
            path = os.path.join(args.dir, "conn-%d-%s.bin" % (cid, direction))
            if not os.path.exists(path):
                print("== %s: 无数据" % direction)
                continue
            decode_stream(direction, open(path, "rb").read(), psk)
        print()


if __name__ == "__main__":
    sys.exit(main())
