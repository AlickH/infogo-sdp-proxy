#!/usr/bin/env python3
"""单向/双向 UDP 丢包代理，用于 kcptun 的丢包对比测试。

只做一件事：把 `--listen` 收到的每个数据报按 `--loss` 概率丢掉，否则转发到
`--target`；反方向同样处理。多个客户端按源地址分别映射，互不干扰。
"""

import argparse
import random
import select
import socket
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", type=int, required=True)
    parser.add_argument("--target", required=True, help="host:port")
    parser.add_argument("--loss", type=float, default=0.1)
    args = parser.parse_args()

    host, port = args.target.rsplit(":", 1)
    target = (host, int(port))
    loss = max(0.0, min(1.0, args.loss))

    front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    front.bind(("127.0.0.1", args.listen))
    front.setblocking(False)

    upstreams = {}   # upstream socket -> client address
    by_client = {}   # client address -> upstream socket
    dropped = 0
    forwarded = 0

    print("ready loss=%.2f -> %s" % (loss, args.target), flush=True)

    while True:
        sockets = [front] + list(upstreams)
        readable, _, _ = select.select(sockets, [], [], 1.0)
        for sock in readable:
            try:
                data, peer = sock.recvfrom(65535)
            except OSError:
                continue
            if random.random() < loss:
                dropped += 1
                continue
            forwarded += 1
            if sock is front:
                up = by_client.get(peer)
                if up is None:
                    up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    up.connect(target)
                    up.setblocking(False)
                    upstreams[up] = peer
                    by_client[peer] = up
                up.send(data)
            else:
                front.sendto(data, upstreams[sock])


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
