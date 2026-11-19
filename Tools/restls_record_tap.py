#!/usr/bin/env python3
"""Restls 记录级抓包 relay（根因定位用，不是生产代码）。

在客户端与 mihomo（restls listener）之间做透明 TCP 中继，把两个方向的字节流
按 TLS 记录切分，并对握手后的 0x17 记录用 Restls 算法做**记录级解码**：

  - 客户端→服务端：第一条 0x17 是 client Finished（原文要参与第一条 Restls
    记录的 MAC），之后每条 0x17 用 toServer 计数器验证 MAC / 解出
    (dataLen, command, paddingLen)。
  - 服务端→客户端：client Finished 之后到达的 0x17 记录按 toClient 计数器
    尝试解码；MAC 不过的是伪装目标站点记录（foreign），也要占一个计数器。

解码算法逐字节照抄 restls-client-go 的 restlsAuthHeaderHash /
write0x17AuthHeader / extractRestlsAppData，用于「我方客户端 vs Go 参考客户端」
在同服务端、同脚本下的逐记录对比。

用法：
  restls_record_tap.py --listen PORT --target HOST:PORT --password PW \
      --log trace.jsonl

日志：JSONL，每行一条事件（record / hs / ccs / chunk / conn）。
"""

import argparse
import json
import os
import socket
import struct
import sys
import threading
import time

import blake3

AUTH_HEADER = 12
MAC_LEN = 8
MASK_LEN = 4
SAMPLE_LEN = 32


def derive_secret(password: str) -> bytes:
    return blake3.blake3(
        password.encode("utf-8"), derive_key_context="restls-traffic-key"
    ).digest()


class Restls:
    def __init__(self, secret: bytes):
        self.secret = secret

    def prefix(self, server_random: bytes, to_client: bool, counter: int) -> bytes:
        direction = b"server-to-client" if to_client else b"client-to-server"
        return server_random + direction + counter.to_bytes(8, "big")

    def decode(self, record: bytes, server_random: bytes, to_client: bool,
               counter: int, client_finished: bytes | None):
        """返回 (ok, data_len, command, padding_len, detail)"""
        if len(record) < 5 + AUTH_HEADER or record[0] != 0x17 \
                or record[1] != 0x03 or record[2] != 0x03:
            return (False, 0, None, 0, "not-appdata")
        header = record[:5]
        payload = record[5:]
        prefix = self.prefix(server_random, to_client, counter)
        h = blake3.blake3(key=self.secret)
        h.update(prefix)
        if client_finished:
            h.update(client_finished)
        h.update(header)
        h.update(payload[MAC_LEN:])
        exp = h.digest()[:MAC_LEN]
        if exp != payload[:MAC_LEN]:
            return (False, 0, None, 0,
                    "mac-mismatch exp=%s got=%s" % (exp.hex(), payload[:MAC_LEN].hex()))
        hm = blake3.blake3(key=self.secret)
        hm.update(prefix)
        sample = payload[AUTH_HEADER:AUTH_HEADER + SAMPLE_LEN]
        hm.update(sample)
        mask = hm.digest()[:MASK_LEN]
        lb = bytes(payload[MAC_LEN + i] ^ mask[i] for i in range(MASK_LEN))
        data_len = (lb[0] << 8) | lb[1]
        cmd_first, cmd_second = lb[2], lb[3]
        if cmd_first == 0:
            command = "noop"
        elif cmd_first == 1:
            command = "respond(%d)" % cmd_second
        else:
            return (False, 0, None, 0, "bad-command %d" % cmd_first)
        payload_len = len(payload)
        if data_len > payload_len - AUTH_HEADER:
            return (False, 0, None, 0, "dataLen %d > payload %d" % (data_len, payload_len))
        padding_len = payload_len - AUTH_HEADER - data_len
        return (True, data_len, command, padding_len, "")


class Tap:
    def __init__(self, args):
        self.args = args
        self.restls = Restls(derive_secret(args.password))
        self.log_lock = threading.Lock()
        self.log = open(args.log, "w", buffering=1)
        self.conn_id = 0
        self.data_sinks = {}
        if getattr(args, "data_dir", None):
            os.makedirs(args.data_dir, exist_ok=True)

    def data_sink(self, cid, direction):
        if not getattr(self.args, "data_dir", None):
            return None
        key = (cid, direction)
        if key not in self.data_sinks:
            path = os.path.join(self.args.data_dir, "conn-%d-%s.bin" % (cid, direction))
            self.data_sinks[key] = open(path, "wb")
        return self.data_sinks[key]

    def emit(self, **event):
        event["t"] = round(time.time(), 6)
        line = json.dumps(event, ensure_ascii=False, sort_keys=True)
        with self.log_lock:
            self.log.write(line + "\n")

    def handle(self, client_sock, addr):
        self.conn_id += 1
        cid = self.conn_id
        try:
            server_sock = socket.create_connection(
                (self.args.target_host, self.args.target_port), timeout=10)
        except OSError as err:
            self.emit(kind="conn", conn=cid, event="target-connect-failed",
                      error=str(err))
            client_sock.close()
            return
        state = {
            "server_random": None,
            "client_finished": None,
            "c2s_counter": 0,
            "s2c_counter": 0,
            "c2s_first_restls_seen": False,
            "handshake_ccs_c2s": False,
            "s2c_post_handshake": False,
            "c2s_seq": 0,
            "s2c_seq": 0,
        }
        self.emit(kind="conn", conn=cid, event="open")
        lock = threading.Lock()

        def pump(src, dst, direction):
            buf = b""
            src.settimeout(None)
            while True:
                try:
                    chunk = src.recv(65536)
                except OSError as err:
                    self.emit(kind="conn", conn=cid, event="recv-error",
                              dir=direction, error=str(err))
                    break
                if not chunk:
                    break
                self.emit(kind="chunk", conn=cid, dir=direction, n=len(chunk))
                buf += chunk
                try:
                    dst.sendall(chunk)
                except OSError as err:
                    self.emit(kind="conn", conn=cid, event="send-error",
                              dir=direction, error=str(err))
                    break
                # 解析已收全的记录（半条留在 buf 里）
                while len(buf) >= 5:
                    rtype = buf[0]
                    length = (buf[3] << 8) | buf[4]
                    if len(buf) < 5 + length:
                        break
                    record = buf[:5 + length]
                    buf = buf[5 + length:]
                    with lock:
                        self.on_record(cid, state, direction, rtype, record)
        t1 = threading.Thread(target=pump, args=(client_sock, server_sock, "c2s"))
        t2 = threading.Thread(target=pump, args=(server_sock, client_sock, "s2c"))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        for s in (client_sock, server_sock):
            try:
                s.close()
            except OSError:
                pass
        for (sink_cid, _), sink in list(self.data_sinks.items()):
            if sink_cid == cid:
                sink.close()
                del self.data_sinks[(sink_cid, _)]
        self.emit(kind="conn", conn=cid, event="close")

    def on_record(self, cid, state, direction, rtype, record):
        seq_key = "c2s_seq" if direction == "c2s" else "s2c_seq"
        state[seq_key] += 1
        seq = state[seq_key]
        if rtype == 0x16:
            # 握手记录：ServerHello 里取 server random（type=2）。
            hs_type = record[5] if len(record) > 5 else None
            extra = {}
            if direction == "s2c" and hs_type == 2 and len(record) >= 5 + 4 + 2 + 32:
                state["server_random"] = bytes(record[5 + 4 + 2:5 + 4 + 2 + 32])
                extra["server_random"] = state["server_random"].hex()
            self.emit(kind="hs", conn=cid, dir=direction, seq=seq,
                      wire=len(record), hs_type=hs_type, **extra)
            return
        if rtype == 0x14:
            self.emit(kind="ccs", conn=cid, dir=direction, seq=seq,
                      wire=len(record))
            return
        if rtype == 0x15:
            self.emit(kind="alert", conn=cid, dir=direction, seq=seq,
                      wire=len(record))
            return
        if rtype != 0x17:
            self.emit(kind="other", conn=cid, dir=direction, seq=seq,
                      wire=len(record), rtype=rtype)
            return
        if direction == "c2s":
            if state["client_finished"] is None:
                # 第一条客户端 0x17 记录 = client Finished（原文参与首条 Restls MAC）
                state["client_finished"] = record
                self.emit(kind="finished", conn=cid, dir=direction, seq=seq,
                          wire=len(record))
                return
            sr = state["server_random"]
            if sr is None:
                self.emit(kind="record", conn=cid, dir=direction, seq=seq,
                          wire=len(record), error="no-server-random")
                return
            first = not state["c2s_first_restls_seen"]
            ok, dlen, cmd, pad, detail = self.restls.decode(
                record, sr, False, state["c2s_counter"],
                state["client_finished"] if first else None)
            if not ok:
                self.emit(kind="record", conn=cid, dir=direction, seq=seq,
                          wire=len(record), kind2="bad", counter=state["c2s_counter"],
                          error=detail)
                return
            sink = self.data_sink(cid, direction)
            if sink is not None and 0 <= dlen <= len(record) - 5 - AUTH_HEADER:
                sink.write(record[5 + AUTH_HEADER:5 + AUTH_HEADER + dlen])
            state["c2s_first_restls_seen"] = True
            self.emit(kind="record", conn=cid, dir=direction, seq=seq,
                      wire=len(record), kind2="restls",
                      counter=state["c2s_counter"], data=dlen, command=cmd,
                      padding=pad, first=first)
            state["c2s_counter"] += 1
            return
        # s2c: 只有 client Finished 之后的服务端 0x17 记录才进入 Restls 记录层；
        # 之前的是 TLS 1.3 握手 flight（被客户端握手消费，不计数）。
        if state["client_finished"] is None:
            self.emit(kind="hs-encrypted", conn=cid, dir=direction, seq=seq,
                      wire=len(record))
            return
        sr = state["server_random"]
        if sr is None:
            self.emit(kind="record", conn=cid, dir=direction, seq=seq,
                      wire=len(record), error="no-server-random")
            return
        ok, dlen, cmd, pad, detail = self.restls.decode(
            record, sr, True, state["s2c_counter"], None)
        if not ok:
            self.emit(kind="record", conn=cid, dir=direction, seq=seq,
                      wire=len(record), kind2="foreign",
                      counter=state["s2c_counter"], error=detail)
            state["s2c_counter"] += 1
            return
        sink = self.data_sink(cid, direction)
        if sink is not None and 0 <= dlen <= len(record) - 5 - AUTH_HEADER:
            sink.write(record[5 + AUTH_HEADER:5 + AUTH_HEADER + dlen])
        self.emit(kind="record", conn=cid, dir=direction, seq=seq,
                  wire=len(record), kind2="restls",
                  counter=state["s2c_counter"], data=dlen, command=cmd,
                  padding=pad)
        state["s2c_counter"] += 1

    def serve(self):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", self.args.listen))
        srv.listen(64)
        print("READY", flush=True)
        while True:
            sock, addr = srv.accept()
            threading.Thread(target=self.handle, args=(sock, addr),
                             daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--data-dir", default=None)
    args = ap.parse_args()
    host, port = args.target.rsplit(":", 1)
    args.target_host = host
    args.target_port = int(port)
    Tap(args).serve()


if __name__ == "__main__":
    main()
