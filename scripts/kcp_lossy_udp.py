#!/usr/bin/env python3
"""UDP 丢包 + 抖动代理（KCP 代理验收用）。

客户端连 --listen，代理把数据报转发到 --server；两个方向各按 --drop 的
概率丢包，并叠加 [0, --jitter] 毫秒的随机延迟（--delay 为固定延迟）。
只用于本机验收，不保证 RFC 级精度。
"""

import argparse
import asyncio
import random


class Link(asyncio.DatagramProtocol):
    def __init__(self, args, name, connected=False):
        self.args = args
        self.name = name
        self.connected = connected
        self.transport = None
        self.peer = None
        self.other = None
        self.dropped = 0
        self.forwarded = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if self.name == "client":
            self.peer = addr
        if self.other is None:
            return
        if self.args.warmup > 0:
            import time as _time
            if _time.monotonic() - self.args.started_at < self.args.warmup:
                self.forwarded += 1
                if self.other.connected:
                    self.other.transport.sendto(data)
                else:
                    self.other.transport.sendto(data, self.other.peer)
                return
        if random.random() < self.args.drop:
            self.dropped += 1
            return
        self.forwarded += 1
        delay = self.args.delay / 1000.0
        if self.args.jitter > 0:
            delay += random.random() * self.args.jitter / 1000.0
        loop = asyncio.get_running_loop()

        def push():
            if self.other.connected:
                self.other.transport.sendto(data)
            else:
                self.other.transport.sendto(data, self.other.peer)

        loop.call_later(delay, push)


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", required=True)
    parser.add_argument("--server", required=True)
    parser.add_argument("--drop", type=float, default=0.05)
    parser.add_argument("--delay", type=float, default=0.0)
    parser.add_argument("--jitter", type=float, default=0.0)
    parser.add_argument("--warmup", type=float, default=0.0,
                        help="前 N 秒不丢包（让 peer 链路完成握手）")
    args = parser.parse_args()
    import time
    args.started_at = time.monotonic()

    loop = asyncio.get_running_loop()
    listen_host, listen_port = args.listen.rsplit(":", 1)
    server_host, server_port = args.server.rsplit(":", 1)

    client_side = Link(args, "client")
    server_side = Link(args, "server", connected=True)
    await loop.create_datagram_endpoint(
        lambda: client_side, local_addr=(listen_host, int(listen_port)))
    await loop.create_datagram_endpoint(
        lambda: server_side, remote_addr=(server_host, int(server_port)))
    client_side.other = server_side
    server_side.other = client_side
    print("READY", flush=True)

    try:
        while True:
            await asyncio.sleep(1)
            print(
                f"forwarded={client_side.forwarded + server_side.forwarded} "
                f"dropped={client_side.dropped + server_side.dropped}",
                flush=True,
            )
    finally:
        print(
            f"forwarded={client_side.forwarded + server_side.forwarded} "
            f"dropped={client_side.dropped + server_side.dropped}",
            flush=True,
        )


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
