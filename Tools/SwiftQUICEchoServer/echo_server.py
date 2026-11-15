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
from dataclasses import replace

import aioquic.tls as aioquic_tls

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic import events
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.logger import QuicLogger


VERBOSE = False

# 记录 ClientHello 的 SNI（aioquic 只把它解析进 ClientHello，不暴露给协议层）。
# 自检用 host=127.0.0.1 + 不同 SNI 连接，服务端日志出现 SNI 才证明客户端
# 真的发送了 Configuration.serverName。
_pull_server_name = aioquic_tls.pull_server_name


def _pull_server_name_logged(buf):
    name = _pull_server_name(buf)
    print(f"SNI {name}", flush=True)
    return name


aioquic_tls.pull_server_name = _pull_server_name_logged
TICKETS = {}
REJECT_EARLY_DATA = False
KEY_UPDATE_AFTER_BYTES = 0


class EchoProtocol(QuicConnectionProtocol):
    """在 aioquic 默认协议上加 DATAGRAM 回显与 Key Update 触发。

    RFC 9221 的 DATAGRAM 与流互不影响：服务端把收到的每个 DATAGRAM 原样
    发回，同时保留 stream_handler 的流回显。
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._echoed_bytes = 0
        self._key_update_done = False
        self._addresses = set()

    def datagram_received(self, data, addr) -> None:
        if addr not in self._addresses:
            self._addresses.add(addr)
            if len(self._addresses) > 1:
                print(f"MIGRATION new client path {addr}", flush=True)
        super().datagram_received(data, addr)

    def quic_event_received(self, event) -> None:
        if isinstance(event, events.DatagramFrameReceived):
            if VERBOSE:
                print(f"echo datagram {len(event.data)}", file=sys.stderr, flush=True)
            self._quic.send_datagram_frame(event.data)
            self.transmit()
            return
        if isinstance(event, events.StreamDataReceived):
            self._echoed_bytes += len(event.data)
            if (KEY_UPDATE_AFTER_BYTES > 0 and not self._key_update_done
                    and self._echoed_bytes >= KEY_UPDATE_AFTER_BYTES):
                self._key_update_done = True
                self._quic.request_key_update()
                self.transmit()
                print(f"KEYUPDATE requested after {self._echoed_bytes} bytes",
                      flush=True)
        super().quic_event_received(event)


def ticket_handler(ticket) -> None:
    TICKETS[ticket.ticket] = ticket
    print(f"TICKET stored bytes={len(ticket.ticket)} "
          f"max_early_data={ticket.max_early_data_size}", flush=True)


def ticket_fetcher(ticket_bytes: bytes):
    ticket = TICKETS.get(ticket_bytes)
    if ticket is None:
        print("TICKET miss", flush=True)
        return None
    print(f"TICKET hit bytes={len(ticket_bytes)}", flush=True)
    if REJECT_EARLY_DATA:
        # 仍然恢复会话，但把 0-RTT 能力去掉：客户端会收到 early data reject。
        return replace(ticket, max_early_data_size=None)
    return ticket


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
    parser.add_argument("--reject-early-data", action="store_true",
                        help="恢复会话但拒绝 0-RTT")
    parser.add_argument("--key-update-after-bytes", type=int, default=0,
                        help="回显这么多字节后由服务端发起 Key Update")
    parser.add_argument("--disable-migration", action="store_true",
                        help="在 transport parameters 里设置 disable_active_migration")
    parser.add_argument("--max-data", type=int, default=16 * 1024 * 1024)
    parser.add_argument("--max-stream-data", type=int, default=4 * 1024 * 1024)
    parser.add_argument("--idle-timeout", type=float, default=30.0)
    parser.add_argument("--qlog")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    global VERBOSE, REJECT_EARLY_DATA, KEY_UPDATE_AFTER_BYTES
    VERBOSE = args.verbose
    REJECT_EARLY_DATA = args.reject_early_data
    KEY_UPDATE_AFTER_BYTES = args.key_update_after_bytes
    if args.disable_migration:
        # aioquic 的 QuicConfiguration 没有暴露这个参数，直接在序列化结果
        # 末尾补上 0x0c 00（参数顺序无关）。
        original = QuicConnection._serialize_transport_parameters

        def _with_disable_migration(connection):
            return original(connection) + b"\x0c\x00"

        QuicConnection._serialize_transport_parameters = _with_disable_migration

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
        session_ticket_fetcher=ticket_fetcher,
        session_ticket_handler=ticket_handler,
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
