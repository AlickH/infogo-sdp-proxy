#!/usr/bin/env python3
"""UDP 丢包/延迟注入代理，用于验证 SwiftQUIC 的丢包恢复。

客户端连 --listen，代理把数据报转发到 --server。两个方向各按 --drop 的
概率丢包，可选加 --delay 毫秒延迟。QUIC 自己会重传，丢包不影响正确性。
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
        if random.random() < self.args.drop:
            self.dropped += 1
            return
        self.forwarded += 1
        loop = asyncio.get_running_loop()
        if self.other.connected:
            loop.call_later(self.args.delay / 1000.0,
                            self.other.transport.sendto, data)
        else:
            loop.call_later(self.args.delay / 1000.0,
                            self.other.transport.sendto, data, self.other.peer)


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", required=True)
    parser.add_argument("--server", required=True)
    parser.add_argument("--drop", type=float, default=0.05)
    parser.add_argument("--delay", type=float, default=0.0)
    args = parser.parse_args()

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
            await asyncio.sleep(3600)
    finally:
        print(f"forwarded={client_side.forwarded + server_side.forwarded} "
              f"dropped={client_side.dropped + server_side.dropped}", flush=True)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
