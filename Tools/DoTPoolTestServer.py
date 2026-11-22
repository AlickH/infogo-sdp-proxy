#!/usr/bin/env python3
"""本地 DoT 服务端，用于 DnsProxy 连接池 E2E 自检。

只做自检需要的事：TLS 853 上按 RFC 7858 收发「2 字节长度 + DNS 报文」，
用自签证书；按查询名字制造延迟/乱序、丢包、错误 question，并统计
TCP 连接数。DNS 报文手写解析/构造，不引第三方库。

查询名的约定（自检控制器用）：
  q<N>.dot.test        应答 A 10.9.<N>>8>.<N&255>，延迟 (MAX-N)*STEP 毫秒
  same.dot.test        应答 A 203.0.113.7
  drop-*.dot.test      收到后永不应答（测查询超时）
  mismatch-*.dot.test  应答的 question 改成 other.test（测 question 校验）
  close-after-*.dot.test  应答后关闭本连接

控制端口（明文 TCP，一行命令一行回复）：
  STATS      -> {"connections":..,"active":..,"queries":..,"responses":..,
                 "handshake_failures":..,"server_closes":..}
  RESET      -> 关闭所有连接并清零计数，回复 OK
  CLOSE      -> 关闭所有连接（计数保留），回复 OK
  SHUTDOWN   -> 退出，回复 OK

用法：
  python3 Tools/DoTPoolTestServer.py --cert cert.pem --key key.pem
启动后 stdout 打印（并 flush）：
  READY dot=<port> control=<port>
"""

import argparse
import json
import random
import socket
import ssl
import struct
import sys
import threading
import time

MAX_INDEX = 10
DELAY_STEP_MS = 18
JITTER_MS = 6


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.connections = 0
        self.active = 0
        self.queries = 0
        self.responses = 0
        self.handshake_failures = 0
        self.server_closes = 0


STATS = Stats()
CONNECTIONS = set()
CONNECTIONS_LOCK = threading.Lock()
STOP = threading.Event()


def log(msg):
    print(f"[dot-server] {msg}", flush=True)


def snapshot():
    with STATS.lock:
        return {
            "connections": STATS.connections,
            "active": STATS.active,
            "queries": STATS.queries,
            "responses": STATS.responses,
            "handshake_failures": STATS.handshake_failures,
            "server_closes": STATS.server_closes,
        }


def read_exact(conn, n):
    buf = b""
    while len(buf) < n:
        try:
            chunk = conn.recv(n - len(buf))
        except (ssl.SSLError, OSError):
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def parse_question(msg):
    """返回 (name, qtype, qclass, question_end_offset)。只接受单问题、无压缩。"""
    if len(msg) < 12:
        raise ValueError("short header")
    if struct.unpack(">H", msg[4:6])[0] != 1:
        raise ValueError("qdcount != 1")
    off = 12
    labels = []
    while True:
        if off >= len(msg):
            raise ValueError("truncated qname")
        length = msg[off]
        off += 1
        if length == 0:
            break
        if length & 0xC0:
            raise ValueError("compressed question")
        if off + length > len(msg):
            raise ValueError("truncated label")
        labels.append(msg[off:off + length].decode("ascii", "replace"))
        off += length
    if off + 4 > len(msg):
        raise ValueError("truncated qtype")
    qtype, qclass = struct.unpack(">HH", msg[off:off + 4])
    return ".".join(labels).lower(), qtype, qclass, off + 4


def encode_qname(name):
    out = b""
    for label in name.split("."):
        raw = label.encode("ascii")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


ANSWER_IP = "203.0.113.7"


def ip_for(name):
    """查询名 → 应答 A 记录。q<N> 的地址编码 N，方便逐查询校验正确性。"""
    if name.startswith("q") and ".dot.test" in name:
        head = name.split(".", 1)[0]
        digits = head[1:].split("-")[0]
        if digits.isdigit() and int(digits) < 256 * 256:
            idx = int(digits)
            return "10.9.%d.%d" % (idx >> 8, idx & 0xFF)
    if ".dot.test" in name and name.endswith(".dot.test"):
        return ANSWER_IP
    return ANSWER_IP


def delay_for(name):
    """保证 q<MAX-1> 最快、q0 最慢，从而用同一连接上的响应必然乱序。"""
    if name.startswith("q") and ".dot.test" in name:
        head = name.split(".", 1)[0]
        digits = head[1:].split("-")[0]
        if digits.isdigit() and int(digits) < MAX_INDEX:
            idx = int(digits)
            return ((MAX_INDEX - 1 - idx) * DELAY_STEP_MS
                    + random.randint(0, JITTER_MS)) / 1000.0
    return random.randint(0, JITTER_MS) / 1000.0


def build_response(query, name, qtype, qclass, question_end, override_name=None):
    qsection = query[12:question_end]
    if override_name is not None:
        qsection = encode_qname(override_name) + struct.pack(">HH", qtype, qclass)
    ip = ip_for(name)
    header = bytearray(query[:12])
    header[2] = (header[2] | 0x80) & 0xFB   # QR=1，清 TC
    header[3] = 0x80                        # RA=1，RCODE=NOERROR
    header[6:8] = struct.pack(">H", 1)       # ANCOUNT=1
    header[8:12] = b"\x00\x00\x00\x00"
    answer = (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4)
              + bytes(int(x) for x in ip.split(".")))
    return bytes(header) + qsection + answer


def send_frame(conn, body):
    conn.sendall(struct.pack(">H", len(body)) + body)


def close_all_connections():
    with CONNECTIONS_LOCK:
        conns = list(CONNECTIONS)
    for conn in conns:
        try:
            conn.close()
        except OSError:
            pass


def respond(conn, send_lock, query, name, qtype, qclass, qend):
    """单条查询的应答线程：先按查询名延迟，再发；同连接多个应答真正乱序。"""
    time.sleep(delay_for(name))
    override = "other.test" if name.startswith("mismatch-") else None
    response = build_response(query, name, qtype, qclass, qend, override)
    try:
        with send_lock:
            send_frame(conn, response)
        with STATS.lock:
            STATS.responses += 1
    except (ssl.SSLError, OSError) as exc:
        log(f"发送失败 {name}: {exc}")
        return
    if name.startswith("close-after-"):
        with STATS.lock:
            STATS.server_closes += 1
        log(f"按查询约定关闭连接")
        try:
            conn.close()
        except OSError:
            pass


def serve_connection(raw, tls_context, peer):
    try:
        conn = tls_context.wrap_socket(raw, server_side=True)
    except (ssl.SSLError, OSError) as exc:
        with STATS.lock:
            STATS.handshake_failures += 1
        log(f"TLS 握手失败 {peer}: {exc}")
        try:
            raw.close()
        except OSError:
            pass
        return

    send_lock = threading.Lock()
    with CONNECTIONS_LOCK:
        CONNECTIONS.add(conn)
    with STATS.lock:
        STATS.connections += 1
        STATS.active += 1
        total = STATS.connections
    log(f"连接 #{total} 建立 {peer}")

    try:
        while not STOP.is_set():
            head = read_exact(conn, 2)
            if head is None:
                break
            length = struct.unpack(">H", head)[0]
            if length < 12 or length > 65535:
                log(f"非法帧长度 {length}，关闭连接")
                break
            body = read_exact(conn, length)
            if body is None:
                break
            try:
                name, qtype, qclass, qend = parse_question(body)
            except ValueError as exc:
                log(f"查询报文无法解析: {exc}，忽略")
                continue
            with STATS.lock:
                STATS.queries += 1
            log(f"查询 {name} type={qtype} len={length}")
            if name.startswith("drop-"):
                continue
            threading.Thread(target=respond,
                             args=(conn, send_lock, body, name, qtype, qclass, qend),
                             daemon=True).start()
    except (ssl.SSLError, OSError) as exc:
        log(f"连接异常 {peer}: {exc}")
    finally:
        with CONNECTIONS_LOCK:
            CONNECTIONS.discard(conn)
        with STATS.lock:
            STATS.active -= 1
        try:
            conn.close()
        except OSError:
            pass
        log(f"连接关闭 {peer}")


def handle_control(client):
    try:
        f = client.makefile("rwb")
        while True:
            line = f.readline()
            if not line:
                return
            cmd = line.decode("ascii", "replace").strip().upper()
            if cmd == "STATS":
                f.write((json.dumps(snapshot()) + "\n").encode())
            elif cmd == "RESET":
                close_all_connections()
                with STATS.lock:
                    STATS.connections = 0
                    STATS.queries = 0
                    STATS.responses = 0
                    STATS.handshake_failures = 0
                    STATS.server_closes = 0
                f.write(b"OK\n")
            elif cmd == "CLOSE":
                close_all_connections()
                f.write(b"OK\n")
            elif cmd == "SHUTDOWN":
                f.write(b"OK\n")
                f.flush()
                STOP.set()
                return
            else:
                f.write(b"ERR unknown\n")
            f.flush()
    except OSError:
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def control_loop(sock):
    while not STOP.is_set():
        try:
            client, peer = sock.accept()
        except OSError:
            return
        threading.Thread(target=handle_control, args=(client,),
                         daemon=True).start()


def accept_loop(sock, tls_context):
    while not STOP.is_set():
        try:
            raw, peer = sock.accept()
        except OSError:
            return
        threading.Thread(target=serve_connection,
                         args=(raw, tls_context, peer),
                         daemon=True).start()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--answer-ip", default="203.0.113.7")
    args = parser.parse_args()
    global ANSWER_IP
    ANSWER_IP = args.answer_ip

    cert_dir = __import__("os").path.dirname(args.cert) or "."
    if not __import__("os").path.isdir(cert_dir):
        __import__("os").makedirs(cert_dir, exist_ok=True)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=args.cert, keyfile=args.key)

    dot_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dot_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    dot_sock.bind((args.bind, 0))
    dot_sock.listen(64)

    control_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    control_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    control_sock.bind(("127.0.0.1", 0))
    control_sock.listen(8)

    print(f"READY dot={dot_sock.getsockname()[1]} "
          f"control={control_sock.getsockname()[1]}", flush=True)
    log(f"DoT 服务端监听 {dot_sock.getsockname()}，控制端口 "
        f"{control_sock.getsockname()}")

    threading.Thread(target=accept_loop, args=(dot_sock, context),
                     daemon=True).start()
    threading.Thread(target=control_loop, args=(control_sock,),
                     daemon=True).start()

    while not STOP.wait(0.2):
        pass
    log("收到 SHUTDOWN，退出")
    close_all_connections()
    try:
        dot_sock.close()
        control_sock.close()
    except OSError:
        pass


if __name__ == "__main__":
    main()
