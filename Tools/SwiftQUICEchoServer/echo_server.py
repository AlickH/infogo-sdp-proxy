#!/usr/bin/env python3
"""SwiftQUIC 自检用的 aioquic 回显服务端。

只做一件事：每条 QUIC 双向流上把收到的字节原样写回，收到 FIN 后关闭写侧。
不依赖 HTTP/3，ALPN 默认 "echo"，避免把 QUIC 传输层和 h3 混在一起验证。

用法：
    python3 Tools/SwiftQUICEchoServer/echo_server.py \
        --host 127.0.0.1 --port 14520 --cert cert.pem --key key.pem
启动后 stdout 打印 READY，供脚本等待。
"""

import argparse
import asyncio
import json
import signal
import sys

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic import events
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.logger import QuicLogger


VERBOSE = False


class EchoProtocol(QuicConnectionProtocol):
    """在 aioquic 默认协议上加 DATAGRAM 回显。

    RFC 9221 的 DATAGRAM 与流互不影响：服务端把收到的每个 DATAGRAM 原样
    发回，同时保留 stream_handler 的流回显。
    """

    def quic_event_received(self, event) -> None:
        if isinstance(event, events.DatagramFrameReceived):
            if VERBOSE:
                print(f"echo datagram {len(event.data)}", file=sys.stderr, flush=True)
            self._quic.send_datagram_frame(event.data)
            self.transmit()
            return
        super().quic_event_received(event)


async def echo_stream(reader: asyncio.StreamReader,
                      writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(64 * 1024)
            if VERBOSE:
                print(f"echo read {len(data)}", file=sys.stderr, flush=True)
            if not data:
                break
            writer.write(data)
            await writer.drain()
            if VERBOSE:
                print(f"echo wrote {len(data)}", file=sys.stderr, flush=True)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def stream_handler(reader: asyncio.StreamReader,
                   writer: asyncio.StreamWriter) -> None:
    asyncio.create_task(echo_stream(reader, writer))


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--alpn", default="echo")
    parser.add_argument("--retry", action="store_true")
    parser.add_argument("--max-data", type=int, default=16 * 1024 * 1024)
    parser.add_argument("--max-stream-data", type=int, default=4 * 1024 * 1024)
    parser.add_argument("--idle-timeout", type=float, default=30.0)
    parser.add_argument("--qlog")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    global VERBOSE
    VERBOSE = args.verbose

    logger = QuicLogger() if args.qlog else None
    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=[args.alpn],
        max_data=args.max_data,
        max_stream_data=args.max_stream_data,
        idle_timeout=args.idle_timeout,
        max_datagram_frame_size=65535,
        quic_logger=logger,
    )
    configuration.load_cert_chain(args.cert, args.key)

    await serve(
        args.host,
        args.port,
        configuration=configuration,
        retry=args.retry,
        create_protocol=EchoProtocol,
        stream_handler=stream_handler,
    )
    print("READY", flush=True)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    if logger is not None and args.qlog:
        with open(args.qlog, "w") as handle:
            json.dump(logger.to_dict(), handle)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        pass
