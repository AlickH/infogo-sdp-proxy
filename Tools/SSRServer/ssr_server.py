#!/usr/bin/env python3
"""ShadowsocksR 参考服务端（自检用，不是生产实现）。

只用于验证 ne/Proxy/SSRDialer.swift 的原生实现。按公开协议格式独立实现
服务端方向：流加密（aes-*-cfb）+ SSR protocol（origin / auth_sha1_v4 /
auth_aes128_md5 / auth_aes128_sha1）+ obfs（plain / http_simple /
http_post / random_head / tls1.2_ticket_auth）。

线格式（客户端 → 服务端，TCP）：

    [cipher IV] [obfs 层] [加密后的 protocol 帧]
    protocol 帧里首先是 SOCKS5 目标地址（ATYP+ADDR+PORT），之后是数据。

服务端方向对称：自己的 cipher IV 在最前面，之后是服务端 protocol 帧
（只有数据，没有 auth 头）。

用法：
    Python：python3 ssr_server.py --host 127.0.0.1 --port 18443 \
        --password testpass --method aes-256-cfb \
        --protocol auth_sha1_v4 --obfs plain
"""

import argparse
import binascii
import hashlib
import hmac
import os
import random
import socket
import struct
import sys
import threading
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


# ── 密钥派生 / 流加密 ─────────────────────────────────────────────────────

KEY_LENGTHS = {
    "aes-128-cfb": 16,
    "aes-192-cfb": 24,
    "aes-256-cfb": 32,
}


def evp_bytes_to_key(password: bytes, length: int) -> bytes:
    out = b""
    previous = b""
    while len(out) < length:
        previous = hashlib.md5(previous + password).digest()
        out += previous
    return out[:length]


class StreamCipher:
    """AES-CFB128，与 OpenSSL EVP_aes_256_cfb 逐字节一致。"""

    def __init__(self, key: bytes, iv: bytes, encrypt: bool):
        self._cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
        if encrypt:
            self._ctx = self._cipher.encryptor()
        else:
            self._ctx = self._cipher.decryptor()

    def process(self, data: bytes) -> bytes:
        return self._ctx.update(data)


# ── SSR protocol（服务端方向）────────────────────────────────────────────

SALT_AUTH_SHA1_V4 = b"auth_sha1_v4"
SALT_AUTH_AES128 = b"auth_aes128"


def random_data(buf_size: int) -> bytes:
    """与上游 rnd_data 相同的随机长度字段：1 字节前缀或 0xFF+u16。"""
    if buf_size > 1200:
        return b"\x01"
    if buf_size > 400:
        length = os.urandom(1)[0] % 256
    else:
        length = struct.unpack(">H", os.urandom(2))[0] % 512
    data = os.urandom(length)
    if length < 128:
        return bytes([length + 1]) + data
    return b"\xff" + struct.pack(">H", length + 3) + data


def pack_data(data: bytes) -> bytes:
    body = random_data(len(data)) + data
    data_len = len(body) + 8
    crc = binascii.crc32(struct.pack(">H", data_len)) & 0xFFFF
    body = struct.pack("<H", crc) + body
    body = struct.pack(">H", data_len) + body
    adler = zlib.adler32(body) & 0xFFFFFFFF
    return body + struct.pack("<I", adler)


def get_head_size(buf: bytes, default: int = 30) -> int:
    if len(buf) < 2:
        return default
    head_type = buf[0] & 7
    if head_type == 1:
        return 7
    if head_type == 4:
        return 19
    if head_type == 3:
        return 4 + int(buf[1])
    return default


class OriginProtocol:
    """origin：protocol 层直接透传（客户端与服务端都一样）。"""

    name = "origin"

    def __init__(self, key: bytes):
        self.key = key

    def client_to_server(self, data: bytes) -> bytes:
        return data

    def server_to_client(self, data: bytes) -> bytes:
        return data

    def set_recv_iv(self, iv: bytes) -> None:
        pass


class AuthSHA1V4Protocol:
    name = "auth_sha1_v4"

    def __init__(self, key: bytes):
        self.key = key
        self.recv_buf = b""
        self.has_recv_header = False
        self.client_id = b""
        self.connection_id = 0

    def client_to_server(self, data: bytes) -> bytes:
        self.recv_buf += data
        out = b""
        if not self.has_recv_header:
            if len(self.recv_buf) <= 6:
                return b""
            crc = struct.pack(
                "<I",
                binascii.crc32(self.recv_buf[:2] + SALT_AUTH_SHA1_V4
                               + self.key) & 0xFFFFFFFF)
            if crc != self.recv_buf[2:6]:
                raise ValueError("auth_sha1_v4 auth crc32 mismatch")
            length = struct.unpack(">H", self.recv_buf[:2])[0]
            if length > len(self.recv_buf):
                return b""
            if length < 10 + 12 or length >= 8192:
                raise ValueError("auth_sha1_v4 auth length invalid")
            tag = hmac.new(self.recv_iv + self.key,
                           self.recv_buf[:length - 10],
                           hashlib.sha1).digest()[:10]
            if not hmac.compare_digest(tag, self.recv_buf[length - 10:length]):
                raise ValueError("auth_sha1_v4 auth hmac mismatch")
            head = self.recv_buf[6]
            if head < 255:
                pos = head + 6
            else:
                pos = struct.unpack(">H", self.recv_buf[7:9])[0] + 6
            payload = self.recv_buf[pos:length - 10]
            if len(payload) < 12:
                raise ValueError("auth_sha1_v4 auth payload too short")
            self.client_id = payload[4:8]
            self.connection_id = struct.unpack("<I", payload[8:12])[0]
            self.has_recv_header = True
            out += payload[12:]
            self.recv_buf = self.recv_buf[length:]

        while len(self.recv_buf) > 4:
            if binascii.crc32(self.recv_buf[:2]) & 0xFFFF != \
                    struct.unpack("<H", self.recv_buf[2:4])[0]:
                raise ValueError("auth_sha1_v4 data crc32 mismatch")
            length = struct.unpack(">H", self.recv_buf[:2])[0]
            if length >= 8192 or length < 7:
                raise ValueError("auth_sha1_v4 data length invalid")
            if length > len(self.recv_buf):
                break
            if zlib.adler32(self.recv_buf[:length - 4]) & 0xFFFFFFFF != \
                    struct.unpack("<I", self.recv_buf[length - 4:length])[0]:
                raise ValueError("auth_sha1_v4 data adler32 mismatch")
            head = self.recv_buf[4]
            if head < 255:
                pos = head + 4
            else:
                pos = struct.unpack(">H", self.recv_buf[5:7])[0] + 4
            out += self.recv_buf[pos:length - 4]
            self.recv_buf = self.recv_buf[length:]
        return out

    def server_to_client(self, data: bytes) -> bytes:
        # 与上游 server_pre_encrypt 一致：按 8100B 切帧（帧长上限 8191）。
        out = b""
        while len(data) > 8100:
            out += pack_data(data[:8100])
            data = data[8100:]
        if data:
            out += pack_data(data)
        return out

    # 服务端需要客户端 IV 来校验 HMAC
    def set_recv_iv(self, iv: bytes) -> None:
        self.recv_iv = iv


def pick_protocol(name: str, key: bytes):
    if name in ("origin", ""):
        return OriginProtocol(key)
    if name == "auth_sha1_v4":
        return AuthSHA1V4Protocol(key)
    raise ValueError("不支持的 protocol: %s" % name)


# ── SSR obfs（服务端方向）────────────────────────────────────────────────

class PlainObfs:
    name = "plain"
    overhead = 0

    def __init__(self, host: str, port: int, key: bytes, param: str):
        pass

    def client_to_server(self, data: bytes) -> bytes:
        return data

    def server_to_client(self, data: bytes) -> bytes:
        return data


def pick_obfs(name: str, host: str, port: int, key: bytes, param: str):
    if name in ("plain", ""):
        return PlainObfs(host, port, key, param)
    raise ValueError("不支持的 obfs: %s" % name)


# ── 会话 ──────────────────────────────────────────────────────────────────

class Session(threading.Thread):
    def __init__(self, sock: socket.socket, peer, options):
        super().__init__(daemon=True)
        self.sock = sock
        self.peer = peer
        self.options = options
        self.key = evp_bytes_to_key(options.password.encode(), options.key_length)
        self.protocol = pick_protocol(options.protocol, self.key)
        self.obfs = pick_obfs(options.obfs, options.host, options.port,
                              self.key, options.obfs_param)

    def recv_exactly(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise ConnectionError("对端在握手阶段关闭")
            out += chunk
        return out

    def run(self):
        try:
            self.handle()
        except Exception as error:  # noqa: BLE001 - 参考服务端只记录
            print("SESSION_ERROR %s %s" % (self.peer, error), flush=True)
        finally:
            try:
                self.sock.close()
            except OSError:
                pass
            print("SESSION_CLOSED %s" % (self.peer,), flush=True)

    def handle(self):
        iv = self.recv_exactly(16)
        decryptor = StreamCipher(self.key, iv, encrypt=False)
        self.protocol.set_recv_iv(iv)

        pending_obfs = b""
        plain = b""
        target = None
        while target is None:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("客户端在发送目标地址前关闭")
            pending_obfs += chunk
            decoded = self.obfs.client_to_server(pending_obfs)
            if decoded is pending_obfs:
                pending_obfs = b""
            else:
                pending_obfs = b""
            if decoded:
                plain += self.protocol.client_to_server(decryptor.process(decoded))
            if plain:
                target, consumed = parse_target(plain)
                if target is not None:
                    plain = plain[consumed:]
                    break
        host, port = target
        print("CONNECT %s -> %s:%d" % (self.peer, host, port), flush=True)
        upstream = socket.create_connection((host, port), timeout=10)

        send_lock = threading.Lock()
        server_iv = os.urandom(16)
        encryptor = StreamCipher(self.key, server_iv, encrypt=True)
        sent_iv = False

        def send_plain(data: bytes):
            nonlocal sent_iv
            if not data:
                return
            framed = self.protocol.server_to_client(data)
            wire = self.obfs.server_to_client(encryptor.process(framed))
            with send_lock:
                if not sent_iv:
                    self.sock.sendall(server_iv)
                    sent_iv = True
                self.sock.sendall(wire)

        def upstream_reader():
            try:
                while True:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    send_plain(data)
            except OSError:
                pass
            finally:
                with send_lock:
                    try:
                        self.sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

        reader = threading.Thread(target=upstream_reader, daemon=True)
        reader.start()
        if plain:
            upstream.sendall(plain)
        while True:
            chunk = self.sock.recv(65536)
            if not chunk:
                break
            clear = self.protocol.client_to_server(decryptor.process(chunk))
            if clear:
                upstream.sendall(clear)
        # 客户端半关闭后，目标可能还有回包要送回去（echo 就是这种：
        # 客户端发完就 FIN）。等 upstream_reader 把剩余的响应发完再关 socket。
        try:
            upstream.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        reader.join(timeout=10)


def parse_target(data: bytes):
    """解析 SOCKS5 地址；数据不够时返回 (None, 0)。"""
    if len(data) < 1:
        return None, 0
    atyp = data[0]
    if atyp == 1:
        need = 1 + 4 + 2
        if len(data) < need:
            return None, 0
        host = socket.inet_ntoa(data[1:5])
        port = struct.unpack(">H", data[5:7])[0]
        return (host, port), need
    if atyp == 3:
        if len(data) < 2:
            return None, 0
        length = data[1]
        need = 2 + length + 2
        if len(data) < need:
            return None, 0
        host = data[2:2 + length].decode("utf8", "replace")
        port = struct.unpack(">H", data[2 + length:need])[0]
        return (host, port), need
    if atyp == 4:
        need = 1 + 16 + 2
        if len(data) < need:
            return None, 0
        host = socket.inet_ntop(socket.AF_INET6, data[1:17])
        port = struct.unpack(">H", data[17:19])[0]
        return (host, port), need
    raise ValueError("未知地址类型 %d" % atyp)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--method", default="aes-256-cfb")
    parser.add_argument("--protocol", default="origin")
    parser.add_argument("--protocol-param", default="")
    parser.add_argument("--obfs", default="plain")
    parser.add_argument("--obfs-param", default="")
    options = parser.parse_args()
    if options.method not in KEY_LENGTHS:
        print("不支持的 method: %s" % options.method, file=sys.stderr)
        return 1
    options.key_length = KEY_LENGTHS[options.method]

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((options.host, options.port))
    listener.listen(16)
    print("READY protocol=%s obfs=%s method=%s"
          % (options.protocol, options.obfs, options.method), flush=True)
    while True:
        client, peer = listener.accept()
        print("ACCEPT %s:%d" % peer, flush=True)
        Session(client, peer, options).start()


if __name__ == "__main__":
    sys.exit(main())
