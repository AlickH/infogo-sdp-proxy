#!/usr/bin/env python3
"""MASQUE 本地自检服务端（aioquic）。

只用于验证 ne/Proxy/MASQUEC.mm 的原生 HTTP/3 客户端，不是生产服务端：

  - TLS 1.3 + ALPN h3，EC P-256 自签证书；可选要求客户端证书并校验其公钥。
  - HTTP/3 CONNECT（L4）：`:method=CONNECT` + `:authority=host:port`，
    2xx 后请求流就是裸 TCP 字节管道（mihomo network=h3-l4proxy 的形态）。
  - CONNECT-UDP（RFC 9298）：`:protocol=connect-udp`，路径
    `/.well-known/masque/udp/<host>/<port>/`，响应带 `capsule-protocol: ?1`；
    客户端用 DATAGRAM capsule（type 0）或 H3 datagram 发来的载荷都能处理，
    回包沿用客户端刚用过的承载方式。
  - 内置 TCP / UDP 回显服务。

依赖：pip install aioquic（本仓库自检脚本用 venv，不污染系统 Python）。
"""

import argparse
import asyncio
import base64
import datetime
import ssl
import sys
from dataclasses import dataclass, field

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, DatagramReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def make_server_certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def capsule(frame_type: int, payload: bytes) -> bytes:
    return varint(frame_type) + varint(len(payload)) + payload


# 自检用的 IPv6 分配地址与路由区间（真实 WARP 也同时下发 v4/v6）。
IPV6_ASSIGNED = bytes.fromhex("2606470047000000" "0000000000000002")
V6_ROUTE_START = bytes.fromhex("20010db801000000" "0000000000000000")
V6_ROUTE_END = bytes.fromhex("20010db801000000" "000000000000ffff")


def varint(value: int) -> bytes:
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return bytes([0x40 | (value >> 8), value & 0xFF])
    if value < 0x40000000:
        return bytes([0x80 | (value >> 24), (value >> 16) & 0xFF,
                      (value >> 8) & 0xFF, value & 0xFF])
    return bytes(
        [0xC0 | ((value >> 56) & 0x3F), (value >> 48) & 0xFF,
         (value >> 40) & 0xFF, (value >> 32) & 0xFF,
         (value >> 24) & 0xFF, (value >> 16) & 0xFF,
         (value >> 8) & 0xFF, value & 0xFF]
    )


def read_varint(data: bytes, pos: int):
    if pos >= len(data):
        return None
    n = 1 << (data[pos] >> 6)
    if pos + n > len(data):
        return None
    value = data[pos] & 0x3F
    for i in range(1, n):
        value = (value << 8) | data[pos + i]
    return value, pos + n


# CONNECT-IP 自检里「隧道对端的 DNS 服务器」返回的固定 A 记录。
DNS_ANSWER_IP = bytes([198, 51, 100, 7])


def dns_a_response(query: bytes):
    """给一个标准 DNS A 查询构造应答，返回 (响应报文, 查询域名)。"""
    if len(query) < 12 or int.from_bytes(query[4:6], "big") != 1:
        return None
    pos = 12
    labels = []
    while pos < len(query):
        length = query[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0:
            return None
        pos += 1
        if pos + length > len(query):
            return None
        labels.append(query[pos:pos + length].decode("ascii", "replace"))
        pos += length
    else:
        return None
    if pos + 4 > len(query) or int.from_bytes(query[pos:pos + 2], "big") != 1:
        return None
    question = query[12:pos + 4]
    name = ".".join(labels)
    header = (query[:2] + bytes([0x81, 0x80])
              + bytes([0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]))
    answer = (b"\xc0\x0c" + bytes([0x00, 0x01, 0x00, 0x01])
              + int(60).to_bytes(4, "big") + bytes([0x00, 0x04]) + DNS_ANSWER_IP)
    return header + question + answer, name


def ipv4_checksum(header: bytes) -> int:
    total = 0
    for i in range(0, len(header), 2):
        total += int.from_bytes(header[i:i + 2], "big")
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_udp_reply(packet: bytes):
    """把 IPv4/UDP DNS 查询改成服务端应答包（交换地址与端口，重算校验和）。"""
    ihl = (packet[0] & 0x0F) * 4
    if len(packet) < ihl + 8 or packet[9] != 17:
        return None
    udp = packet[ihl:]
    src_port = int.from_bytes(udp[0:2], "big")
    dst_port = int.from_bytes(udp[2:4], "big")
    if dst_port != 53:
        return None
    result = dns_a_response(udp[8:])
    if result is None:
        return None
    response, name = result
    udp_reply = (dst_port.to_bytes(2, "big") + src_port.to_bytes(2, "big")
                 + (8 + len(response)).to_bytes(2, "big")
                 + bytes([0x00, 0x00]) + response)  # IPv4 UDP 校验和可为 0
    header = bytearray(packet[:ihl])
    header[2:4] = (ihl + len(udp_reply)).to_bytes(2, "big")
    header[8] = 64
    header[12:16], header[16:20] = packet[16:20], packet[12:16]
    header[10:12] = b"\x00\x00"
    header[10:12] = ipv4_checksum(bytes(header)).to_bytes(2, "big")
    return bytes(header) + udp_reply, name


@dataclass
class Flow:
    stream_id: int
    kind: str  # "tcp" | "udp"
    target_host: str
    target_port: int
    mode: str = "capsule"  # udp: capsule | datagram
    tcp_writer: asyncio.StreamWriter | None = None
    udp_socket = None
    capsule_buffer: bytes = b""
    pending_modes: list = field(default_factory=list)
    client_finished: bool = False
    closed: bool = False


class MasqueServerProtocol(QuicConnectionProtocol):
    def __init__(self, *args, expected_client_key=None, enable_datagram=True,
                 **kwargs):
        super().__init__(*args, **kwargs)
        # aioquic 只在 enable_webtransport 时宣告 H3_DATAGRAM。
        self._http = H3Connection(self._quic, enable_webtransport=enable_datagram)
        self._flows: dict[int, Flow] = {}
        self._expected_client_key = expected_client_key
        self._peer_key_ok = expected_client_key is None

    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted):
            peer = event.peer_certificates
            print(f"HANDSHAKE alpn={event.alpn_protocol!r} peer_certs={len(peer)}", flush=True)
            if peer:
                key_der = peer[0].public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                print(f"CLIENT_PUBKEY {base64.b64encode(key_der).decode()}", flush=True)
                if self._expected_client_key is not None:
                    self._peer_key_ok = key_der == self._expected_client_key
                    print(f"CLIENT_KEY {'OK' if self._peer_key_ok else 'MISMATCH'}",
                          flush=True)
                    if not self._peer_key_ok:
                        self._quic.close(
                            error_code=0x100,
                            reason_phrase="client public key mismatch",
                        )
                        self.transmit()
                        return
            else:
                print("CLIENT_KEY MISSING", flush=True)
                if self._expected_client_key is not None:
                    self._quic.close(error_code=0x100,
                                     reason_phrase="client certificate required")
                    self.transmit()
                    return

        for http_event in self._http.handle_event(event):
            self.http_event_received(http_event)

    def http_event_received(self, event):
        if isinstance(event, HeadersReceived):
            self._headers_received(event)
        elif isinstance(event, DataReceived):
            self._data_received(event)
        elif isinstance(event, DatagramReceived):
            self._datagram_received(event)

    # ── 请求 ─────────────────────────────────────────────────────────────

    def _headers_received(self, event: HeadersReceived):
        headers: dict[bytes, bytes] = {}
        for k, v in event.headers:
            headers.setdefault(k.lower(), v)
        method = headers.get(b":method", b"").decode()
        protocol = headers.get(b":protocol", b"").decode()
        authority = headers.get(b":authority", b"").decode()
        path = headers.get(b":path", b"").decode()
        print(f"REQUEST method={method} protocol={protocol!r} authority={authority} "
              f"path={path}", flush=True)

        if method != "CONNECT":
            self._respond(event.stream_id, 405)
            return

        if protocol == "connect-udp":
            self._open_udp_flow(event.stream_id, path)
            return
        if protocol == "connect-ip":
            self._open_ip_flow(event.stream_id)
            return
        if protocol:
            self._respond(event.stream_id, 501)
            return
        self._open_tcp_flow(event.stream_id, authority)

    def _respond(self, stream_id: int, status: int, extra=None):
        headers = [(b":status", str(status).encode())]
        if extra:
            headers.extend(extra)
        self._http.send_headers(stream_id, headers)
        stream = self._http._stream.get(stream_id)
        print(f"RESPOND {status} stream={stream_id} state="
              f"{stream.headers_send_state if stream else None}", flush=True)
        self.transmit()

    def _open_tcp_flow(self, stream_id: int, authority: str):
        try:
            host, port = parse_authority(authority)
        except ValueError:
            self._respond(stream_id, 400)
            return
        flow = Flow(stream_id, "tcp", host, port)
        self._flows[stream_id] = flow
        asyncio.ensure_future(self._connect_tcp(flow))

    async def _connect_tcp(self, flow: Flow):
        try:
            reader, writer = await asyncio.open_connection(flow.target_host,
                                                           flow.target_port)
        except OSError as exc:
            print(f"TCP_CONNECT_FAIL {flow.target_host}:{flow.target_port} {exc}",
                  flush=True)
            self._respond(flow.stream_id, 502)
            return
        flow.tcp_writer = writer
        print(f"TCP_CONNECTED {flow.target_host}:{flow.target_port}", flush=True)
        self._respond(flow.stream_id, 200)
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                self._http.send_data(flow.stream_id, data, end_stream=False)
                self.transmit()
        except (ConnectionError, OSError) as exc:
            print(f"TCP_READ_FAIL {exc}", flush=True)
        finally:
            if not flow.closed:
                self._http.send_data(flow.stream_id, b"", end_stream=True)
                self.transmit()
                flow.closed = True
            writer.close()

    def _open_udp_flow(self, stream_id: int, path: str):
        prefix = "/.well-known/masque/udp/"
        if not path.startswith(prefix):
            self._respond(stream_id, 404)
            return
        rest = path[len(prefix):].rstrip("/")
        parts = rest.split("/")
        if len(parts) != 2:
            self._respond(stream_id, 404)
            return
        host = parts[0]
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        try:
            port = int(parts[1])
        except ValueError:
            self._respond(stream_id, 400)
            return
        flow = Flow(stream_id, "udp", host, port)
        self._flows[stream_id] = flow
        try:
            sock = self._open_udp_socket(flow)
        except OSError as exc:
            print(f"UDP_CONNECT_FAIL {host}:{port} {exc}", flush=True)
            self._respond(stream_id, 502)
            return
        flow.udp_socket = sock
        print(f"UDP_CONNECTED {host}:{port}", flush=True)
        self._respond(stream_id, 200, [(b"capsule-protocol", b"?1")])

    def _open_ip_flow(self, stream_id: int):
        """CONNECT-IP (RFC 9484)：分配 v4+v6 地址，宣告 IPv4/IPv6 路由。"""
        flow = Flow(stream_id, "ip", "172.16.0.2", 32)
        self._flows[stream_id] = flow
        print("IP_CONNECTED assigned=172.16.0.2/32,2606:4700:4700::2/128",
              flush=True)
        self._respond(stream_id, 200, [(b"capsule-protocol", b"?1")])
        # ADDRESS_ASSIGN: RequestID=0,
        #   IPv4 172.16.0.2/32，IPv6 2606:4700:4700::2/128
        address_assign = (varint(0) + bytes([4]) + bytes([172, 16, 0, 2])
                          + bytes([32])
                          + varint(0) + bytes([6]) + IPV6_ASSIGNED + bytes([128]))
        # ROUTE_ADVERTISEMENT:
        #   IPv4 0.0.0.0-255.255.255.255，
        #   IPv6 ::-ffff:...:ffff，
        #   IPv6 2001:db8:100::-2001:db8:100::ffff（应展开成 /112）
        route = (bytes([4]) + bytes(4) + bytes([255, 255, 255, 255]) + bytes([0])
                 + bytes([6]) + bytes(16) + bytes([0xFF] * 16) + bytes([0])
                 + bytes([6]) + V6_ROUTE_START + V6_ROUTE_END + bytes([0]))
        self._http.send_data(stream_id, capsule(0x01, address_assign)
                             + capsule(0x03, route), end_stream=False)
        self.transmit()

    def _open_udp_socket(self, flow: Flow):
        import socket
        family = socket.AF_INET6 if ":" in flow.target_host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.connect((flow.target_host, flow.target_port))
        sock.setblocking(False)
        loop = asyncio.get_running_loop()

        def on_readable():
            try:
                data = sock.recv(65536)
            except OSError:
                return
            if flow.closed:
                return
            stream = self._http._stream.get(flow.stream_id)
            print(f"UDP_REPLY {len(data)}B flow_mode={flow.mode} "
                  f"h3_state={stream.headers_send_state if stream else None}",
                  flush=True)
            mode = flow.pending_modes.pop(0) if flow.pending_modes else flow.mode
            self._udp_reply(flow, data, mode)

        loop.add_reader(sock.fileno(), on_readable)
        return sock

    def _data_received(self, event: DataReceived):
        flow = self._flows.get(event.stream_id)
        if flow is None:
            return
        if flow.kind == "tcp":
            if flow.tcp_writer is not None and event.data:
                flow.tcp_writer.write(event.data)
            if event.stream_ended:
                self._client_finish(flow)
            return
        if flow.kind == "ip":
            flow.capsule_buffer += event.data
            while True:
                first = read_varint(flow.capsule_buffer, 0)
                if first is None:
                    break
                frame_type, pos = first
                second = read_varint(flow.capsule_buffer, pos)
                if second is None:
                    break
                length, pos = second
                if len(flow.capsule_buffer) - pos < length:
                    break
                payload = flow.capsule_buffer[pos:pos + length]
                flow.capsule_buffer = flow.capsule_buffer[pos + length:]
                print(f"CLIENT_CAPSULE type={frame_type} len={len(payload)}",
                      flush=True)
                if frame_type == 0x03:
                    print(f"CLIENT_ROUTE_ADVERTISEMENT {payload.hex()}", flush=True)
            if event.stream_ended:
                self._close_flow(flow)
            return

        flow.capsule_buffer += event.data
        while True:
            first = read_varint(flow.capsule_buffer, 0)
            if first is None:
                break
            frame_type, pos = first
            second = read_varint(flow.capsule_buffer, pos)
            if second is None:
                break
            length, pos = second
            if len(flow.capsule_buffer) - pos < length:
                break
            payload = flow.capsule_buffer[pos:pos + length]
            flow.capsule_buffer = flow.capsule_buffer[pos + length:]
            if frame_type == 0x00:
                flow.mode = "capsule"
                self._udp_send(flow, payload, "capsule")
        if event.stream_ended:
            self._close_flow(flow)

    def _datagram_received(self, event: DatagramReceived):
        flow = self._flows.get(event.stream_id)
        if flow is None:
            return
        if flow.kind == "ip":
            context = read_varint(event.data, 0)
            if context is None:
                return
            context_id, pos = context
            if context_id != 0:
                print(f"IP_CONTEXT_UNKNOWN {context_id}", flush=True)
                return
            packet = event.data[pos:]
            if len(packet) < 20:
                return
            version = packet[0] >> 4
            if version == 4:
                src = ".".join(str(b) for b in packet[12:16])
                dst = ".".join(str(b) for b in packet[16:20])
                proto = packet[9]
            elif version == 6:
                src = "v6"
                dst = "v6"
                proto = packet[6]
            else:
                return
            print(f"IP_PACKET {len(packet)}B v{version} {src} -> {dst} proto={proto}",
                  flush=True)
            # CONNECT-IP 内的 DNS 查询：模拟「隧道对端 DNS 服务器」应答，
            # 证明 DNS query 真的经 CONNECT-IP 隧道到达服务端。
            if version == 4:
                reply = self._answer_ip_dns(packet)
                if reply is not None:
                    self._http.send_datagram(event.stream_id, varint(0) + reply)
                    self.transmit()
                    return
            # 其余包按最小 CONNECT-IP 服务端语义原包回显
            self._http.send_datagram(event.stream_id, varint(0) + packet)
            self.transmit()
            return
        if flow.kind != "udp":
            return
        flow.mode = "datagram"
        self._udp_send(flow, event.data, "datagram")

    def _answer_ip_dns(self, packet: bytes):
        """CONNECT-IP 隧道内的 DNS 查询：由本端「DNS 服务器」应答。

        返回应答 IP 包；不是 DNS 查询时返回 None（调用方按普通包回显）。
        """
        result = ipv4_udp_reply(packet)
        if result is None:
            return None
        reply, name = result
        src = ".".join(str(b) for b in packet[12:16])
        dst = ".".join(str(b) for b in packet[16:20])
        src_port = int.from_bytes(packet[(packet[0] & 0x0F) * 4:
                                         (packet[0] & 0x0F) * 4 + 2], "big")
        print(f"IP_DNS_QUERY name={name} from={src}:{src_port} to={dst}:53",
              flush=True)
        print(f"IP_DNS_REPLY name={name} A={'.'.join(str(b) for b in DNS_ANSWER_IP)}"
              f" {len(reply)}B to={src}:{src_port}", flush=True)
        return reply

    def _udp_send(self, flow: Flow, payload: bytes, mode: str):
        flow.pending_modes.append(mode)
        print(f"UDP_PAYLOAD {len(payload)}B mode={mode}", flush=True)
        try:
            flow.udp_socket.send(payload)
        except OSError as exc:
            # macOS 的 UDP maxdgram 约 9216；20000B 的载荷本身无法再通过
            # 回显 socket 发出，但客户端的 capsule 编码/服务端解析已经发生。
            # 回一个固定小包，让自检能确认 4 字节 varint 的往返。
            print(f"UDP_SEND_FAIL {exc}", flush=True)
            self._udp_reply(flow, b"MASQUE-BIG-ACK", mode)

    def _udp_reply(self, flow: Flow, data: bytes, mode: str):
        try:
            if mode == "datagram":
                self._http.send_datagram(flow.stream_id, data)
            else:
                self._http.send_data(flow.stream_id,
                                     capsule(0x00, data), end_stream=False)
        except Exception as exc:  # 自检服务端：记录而不是静默丢包
            print(f"UDP_REPLY_FAIL {exc}", flush=True)
        self.transmit()

    def _client_finish(self, flow: Flow):
        """客户端半关闭：TCP 只关写侧，回显数据还要继续送回（直到 TCP EOF）。"""
        if flow.kind == "tcp":
            if flow.client_finished:
                return
            flow.client_finished = True
            if flow.tcp_writer is not None:
                try:
                    flow.tcp_writer.write_eof()
                except OSError:
                    pass
            print(f"CLIENT_FIN {flow.stream_id}", flush=True)
            return
        self._close_flow(flow)

    def _close_flow(self, flow: Flow):
        if flow.closed:
            return
        flow.closed = True
        if flow.kind == "ip":
            print(f"FLOW_CLOSED ip {flow.stream_id}", flush=True)
            return
        if flow.tcp_writer is not None:
            try:
                flow.tcp_writer.write_eof()
            except OSError:
                pass
        if flow.udp_socket is not None:
            try:
                loop = asyncio.get_running_loop()
                loop.remove_reader(flow.udp_socket.fileno())
                flow.udp_socket.close()
            except OSError:
                pass
        print(f"FLOW_CLOSED {flow.kind} {flow.stream_id}", flush=True)


def parse_authority(authority: str):
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0 or len(authority) < end + 2 or authority[end + 1] != ":":
            raise ValueError(authority)
        return authority[1:end], int(authority[end + 2:])
    host, _, port = authority.rpartition(":")
    if not host or not port:
        raise ValueError(authority)
    return host, int(port)


async def tcp_echo(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            writer.write_eof()
        except OSError:
            pass
        writer.close()


class UDPEchoProtocol(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--tcp-echo-port", type=int, required=True)
    parser.add_argument("--udp-echo-port", type=int, required=True)
    parser.add_argument("--client-public-key", default="",
                        help="base64 PKIX DER；非空时要求客户端证书公钥匹配")
    parser.add_argument("--no-datagram", action="store_true",
                        help="不宣告 H3_DATAGRAM，强制客户端走 capsule")
    args = parser.parse_args()

    tcp_server = await asyncio.start_server(tcp_echo, "127.0.0.1",
                                            args.tcp_echo_port)
    loop = asyncio.get_running_loop()
    udp_transport, _ = await loop.create_datagram_endpoint(
        UDPEchoProtocol, local_addr=("127.0.0.1", args.udp_echo_port))

    key, cert = make_server_certificate()
    expected_client_key = (base64.b64decode(args.client_public_key)
                           if args.client_public_key else None)

    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=["h3"],
        max_datagram_frame_size=None if args.no_datagram else 65536,
        verify_mode=ssl.CERT_OPTIONAL if expected_client_key is not None
        else ssl.CERT_NONE,
    )
    configuration.certificate = cert
    configuration.private_key = key
    configuration.certificate_chain = []

    def protocol_factory(*proto_args, **proto_kwargs):
        return MasqueServerProtocol(*proto_args,
                                    expected_client_key=expected_client_key,
                                    enable_datagram=not args.no_datagram,
                                    **proto_kwargs)

    # aioquic 没有公开的“请求客户端证书”开关，只有 TLS 对象上的测试用
    # 私有标志；TLS Context 在第一个包到达时才创建，所以在 _initialize
    # 之后把标志打开，才能让服务端发 CertificateRequest。
    from aioquic.quic.connection import QuicConnection
    original_initialize = QuicConnection._initialize

    def initialize_with_client_cert(self, peer_cid):
        original_initialize(self, peer_cid)
        if (expected_client_key is not None
                and self._configuration.verify_mode not in (None, ssl.CERT_NONE)):
            self.tls._request_client_certificate = True

    QuicConnection._initialize = initialize_with_client_cert

    server = await serve(
        args.host,
        args.port,
        configuration=configuration,
        create_protocol=protocol_factory,
    )

    server_key = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    print(f"READY quic={args.host}:{args.port} "
          f"tcp_echo={args.tcp_echo_port} udp_echo={args.udp_echo_port} "
          f"datagram={not args.no_datagram}", flush=True)
    print(f"SERVER_PUBKEY {base64.b64encode(server_key).decode()}", flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        server.close()
        tcp_server.close()
        udp_transport.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
