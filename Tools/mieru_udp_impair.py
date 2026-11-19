#!/usr/bin/env python3
"""UDP 丢包/延迟/乱序代理，用于 mieru UDP 传输（PacketUnderlay）的故障注入自检。

客户端连本代理，代理把数据报转发给 mihomo 的 mieru UDP inbound；反向同理。
按 `--loss` 概率丢包，按 `--delay-every` 每 N 个包延迟 `--delay-ms` 毫秒，
从而在本机构造丢包与乱序。
"""
import argparse
import heapq
import json
import random
import select
import signal
import socket
import sys
import time


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--server-port", type=int, required=True)
    parser.add_argument("--loss", type=float, default=0.0)
    parser.add_argument("--delay-ms", type=int, default=0)
    parser.add_argument("--delay-every", type=int, default=0)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--stats-file", default="")
    args = parser.parse_args()

    listen = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listen.bind((args.host, args.listen_port))
    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    upstream.connect((args.host, args.server_port))

    client = {"addr": None}
    counters = {"dropped": 0, "delayed": 0, "forwarded": 0, "up": 0, "down": 0}
    pending = []  # (due, socket, data, direction)
    counter = 0

    def write_stats() -> None:
        if not args.stats_file:
            return
        try:
            with open(args.stats_file, "w", encoding="utf-8") as handle:
                json.dump(counters, handle)
        except OSError:
            pass

    def handle_signal(signum, frame):  # noqa: ANN001
        write_stats()
        sys.exit(0)

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    def impaired(data: bytes, sock: socket.socket, direction: str) -> None:
        nonlocal counter
        if args.loss > 0 and random.random() < args.loss:
            counters["dropped"] += 1
            return
        counters["forwarded"] += 1
        counter += 1
        if args.delay_ms > 0 and args.delay_every > 0 and counter % args.delay_every == 0:
            counters["delayed"] += 1
            heapq.heappush(pending, (time.monotonic() + args.delay_ms / 1000.0,
                                     sock, data, direction))
            return
        deliver(sock, data, direction)

    def deliver(sock: socket.socket, data: bytes, direction: str) -> None:
        if direction == "up":
            sock.send(data)
            counters["up"] += 1
        else:
            addr = client["addr"]
            if addr is None:
                return
            sock.sendto(data, addr)
            counters["down"] += 1

    def flush_pending() -> float:
        now = time.monotonic()
        while pending and pending[0][0] <= now:
            _, sock, data, direction = heapq.heappop(pending)
            deliver(sock, data, direction)
        if pending:
            return max(0.0, pending[0][0] - now)
        return 0.5

    print("ready", flush=True)
    while True:
        sockets = [listen, upstream]
        timeout = flush_pending() if pending else 0.5
        readable, _, _ = select.select(sockets, [], [], timeout)
        for sock in readable:
            data, addr = sock.recvfrom(65535)
            if sock is listen:
                client["addr"] = addr
                impaired(data, upstream, "up")
            else:
                impaired(data, listen, "down")


if __name__ == "__main__":
    sys.exit(main())
