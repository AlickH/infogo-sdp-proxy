#!/usr/bin/env python3
"""Shadowsocks 2022 + SIP023 EIH 参考服务端（自检用，独立按规范实现）。

只做一件事：验证客户端的多用户身份头链、解出请求地址，然后把收到的
载荷原样回显。支持 2022-blake3-chacha20-poly1305 / aes-128-gcm /
aes-256-gcm，用来验证「ChaCha 方式的多用户 EIH」——sing-box / mihomo
的服务器不实现 ChaCha 多用户，所以只能按 SIP022/023 自写参考端。

用法：
    ss2022_eih_reference_server.py <port> <method> <psk1>:<psk2>:...

PSK 是 base64（32 或 16 字节），最后一个是用户 PSK，前面的是身份 PSK。
"""

import base64
import socket
import struct
import sys
import time

import blake3
from Crypto.Cipher import AES, ChaCha20_Poly1305

SESSION_CONTEXT = "shadowsocks 2022 session subkey"
IDENTITY_CONTEXT = "shadowsocks 2022 identity subkey"


def derive(context, material, length):
    return blake3.blake3(material, derive_key_context=context).digest(length=length)


class Method:
    def __init__(self, name):
        self.name = name
        if name == "2022-blake3-aes-128-gcm":
            self.key_length = 16
            self.aead = "aes"
        elif name == "2022-blake3-aes-256-gcm":
            self.key_length = 32
            self.aead = "aes"
        elif name == "2022-blake3-chacha20-poly1305":
            self.key_length = 32
            self.aead = "chacha"
        else:
            raise SystemExit("不支持的 method: " + name)


def nonce_bytes(counter):
    return counter.to_bytes(12, "little")


def seal(method, key, counter, plaintext):
    nonce = nonce_bytes(counter)
    if method.aead == "chacha":
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        return ciphertext + tag
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return ciphertext + tag


def open_sealed(method, key, counter, sealed):
    nonce = nonce_bytes(counter)
    body, tag = sealed[:-16], sealed[-16:]
    if method.aead == "chacha":
        return ChaCha20_Poly1305.new(key=key, nonce=nonce).decrypt_and_verify(body, tag)
    return AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(body, tag)


def read_exactly(conn, n):
    out = b""
    while len(out) < n:
        chunk = conn.recv(n - len(out))
        if not chunk:
            raise EOFError
        out += chunk
    return out


def decode_address(data):
    atyp = data[0]
    if atyp == 0x01:
        return socket.inet_ntoa(data[1:5]), struct.unpack("!H", data[5:7])[0], 7
    if atyp == 0x02:
        return socket.inet_ntop(socket.AF_INET6, data[1:17]), struct.unpack("!H", data[17:19])[0], 19
    if atyp == 0x00:
        length = data[1]
        host = data[2:2 + length].decode()
        port = struct.unpack("!H", data[2 + length:4 + length])[0]
        return host, port, 4 + length
    raise ValueError("ATYP %d" % atyp)


def handle(conn, method, psks):
    # 1. 请求 salt
    salt = read_exactly(conn, method.key_length)

    # 2. 身份头链：每层 AES-ECB(identity_subkey, hash(下一层 PSK)[:16])
    for index in range(len(psks) - 1):
        block = read_exactly(conn, 16)
        subkey = derive(IDENTITY_CONTEXT, psks[index] + salt, method.key_length)
        plaintext = AES.new(subkey, AES.MODE_ECB).decrypt(block)
        expected = blake3.blake3(psks[index + 1]).digest(length=16)
        if plaintext != expected:
            raise ValueError("身份头 %d 不匹配" % index)

    user_psk = psks[-1]
    request_key = derive(SESSION_CONTEXT, user_psk + salt, method.key_length)

    # 3. 固定头：AEAD(1B type | 8B 时间戳 | 2B 变长头长度)
    fixed = open_sealed(method, request_key, 0, read_exactly(conn, 11 + 16))
    if fixed[0] != 0:
        raise ValueError("不是客户端请求流")
    timestamp = struct.unpack("!Q", fixed[1:9])[0]
    if abs(time.time() - timestamp) > 30:
        raise ValueError("时间戳偏差过大")
    variable_length = struct.unpack("!H", fixed[9:11])[0]

    # 4. 变长头：AEAD(地址 | 2B padding 长度 | padding)
    variable = open_sealed(method, request_key, 1, read_exactly(conn, variable_length + 16))
    host, port, consumed = decode_address(variable)
    padding_length = struct.unpack("!H", variable[consumed:consumed + 2])[0]
    if len(variable) != consumed + 2 + padding_length:
        raise ValueError("padding 长度不一致")
    print("请求地址 %s:%d（padding %d）" % (host, port, padding_length), flush=True)

    # 5. 请求载荷：AEAD(2B 长度) + AEAD(载荷)，nonce 依次递增
    request_counter = [2]
    payload = read_payload(method, conn, request_key, request_counter)
    if payload is None or payload == b"":
        return

    # 6. 响应：salt + AEAD(响应头，内含首块载荷长度) + AEAD(载荷)
    response_salt = bytes(range(method.key_length))
    response_key = derive(SESSION_CONTEXT, user_psk + response_salt, method.key_length)
    header = bytes([1]) + struct.pack("!Q", int(time.time())) + salt \
        + struct.pack("!H", len(payload))
    out = response_salt + seal(method, response_key, 0, header) \
        + seal(method, response_key, 1, payload)
    conn.sendall(out)

    response_counter = [2]
    # 7. 后续载荷逐块回显
    while True:
        payload = read_payload(method, conn, request_key, request_counter)
        if payload is None or payload == b"":
            break
        frame = seal(method, response_key, response_counter[0], struct.pack("!H", len(payload)))
        response_counter[0] += 1
        frame += seal(method, response_key, response_counter[0], payload)
        response_counter[0] += 1
        conn.sendall(frame)


def read_payload(method, conn, key, counter):
    try:
        length_sealed = read_exactly(conn, 2 + 16)
    except EOFError:
        return None
    length = struct.unpack("!H", open_sealed(method, key, counter[0], length_sealed))[0]
    counter[0] += 1
    if length == 0:
        return b""
    payload = open_sealed(method, key, counter[0], read_exactly(conn, length + 16))
    counter[0] += 1
    return payload


def main():
    port = int(sys.argv[1])
    method = Method(sys.argv[2])
    psks = [base64.b64decode(item) for item in sys.argv[3].split(":")]
    for psk in psks:
        if len(psk) != method.key_length:
            raise SystemExit("PSK 长度必须是 %d 字节" % method.key_length)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(8)
    print("ready", flush=True)
    while True:
        conn, _ = server.accept()
        try:
            handle(conn, method, psks)
        except Exception as error:  # 参考端只跑自检，出错直接打印
            print("FAIL", error, flush=True)
        finally:
            conn.close()


if __name__ == "__main__":
    main()
