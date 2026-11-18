#!/usr/bin/env python3
"""稳定性自检的本机回显服务端（TCP）。

三种模式，按 `--mode` 选择：

  echo       普通回显：收到什么回什么，对端 EOF 后关闭。
  halfclose  客户端先半关闭（finishSend）场景：回显收到的数据；读到 EOF 后
             再补发一段 ``HALF-CLOSE-TAIL`` 然后关闭写侧。用来证明服务端
             确实读到了 EOF、且 EOF 之前发的数据没有丢。
  greet      服务端先半关闭场景：连接建立后立即发 ``SERVER-HALF-CLOSE-GREETING``
             并 shutdown(SHUT_WR)，然后继续读客户端在半关闭之后发的数据，
             把每次收到的数据写进日志。用来证明客户端收到 EOF 后仍能写。

统计（SIGTERM 时写到 ``--stats`` JSON）：
  total_accepts  累计 accept 的连接数
  peak_active    同时在线的峰值连接数（证明并发测试真的并发）
  active         SIGTERM 时仍在线连接数（泄漏检查，期望 0）
  received        greet 模式下按连接记录的客户端数据（UTF-8 文本）

用法：stability_echo_server.py --port N --mode echo --log PATH --stats PATH
"""
import argparse
import json
import signal
import socket
import sys
import threading
import time

TAIL = b"HALF-CLOSE-TAIL"
GREETING = b"SERVER-HALF-CLOSE-GREETING"

lock = threading.Lock()
total_accepts = 0
active = 0
peak_active = 0
received = []


def note(msg):
    with lock:
        print(msg, flush=True)


def make_handler(mode, log_path):
    log = open(log_path, "a", buffering=1)

    def handle(conn):
        global active, peak_active
        with lock:
            active += 1
            if active > peak_active:
                peak_active = active
        try:
            conn.settimeout(30)
            if mode == "greet":
                conn.sendall(GREETING)
                conn.shutdown(socket.SHUT_WR)
                chunks = []
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
                payload = b"".join(chunks)
                with lock:
                    received.append(payload.decode("utf-8", "replace"))
                log.write("RECEIVED %r\n" % payload)
            else:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    conn.sendall(data)
                if mode == "halfclose":
                    conn.sendall(TAIL)
                    try:
                        conn.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
        except (OSError, TimeoutError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            with lock:
                active -= 1

    return handle


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--mode", choices=["echo", "halfclose", "greet"],
                        default="echo")
    parser.add_argument("--log", required=True)
    parser.add_argument("--stats", required=True)
    args = parser.parse_args()

    handler = make_handler(args.mode, args.log)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port))
    srv.listen(512)
    print("READY", flush=True)

    def on_term(signum, frame):
        with lock:
            snapshot = {
                "mode": args.mode,
                "total_accepts": total_accepts,
                "peak_active": peak_active,
                "active": active,
                "received": list(received),
            }
        with open(args.stats, "w", encoding="utf-8") as f:
            json.dump(snapshot, f)
        sys.exit(0)

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)

    while True:
        conn, _ = srv.accept()
        global total_accepts
        with lock:
            total_accepts += 1
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
