#!/usr/bin/env python3
"""MASQUE HTTP/2 本地自检服务端（hyper-h2）。

只用于验证 ne/Proxy/MASQUEC.mm 的 `network=h2` 传输，不是生产服务端：

  - TLS 1.2+ + ALPN h2，EC P-256 自签证书（打印 SERVER_PUBKEY，客户端 pin）；
  - SETTINGS 里开 ENABLE_CONNECT_PROTOCOL（RFC 8441）；
  - CONNECT-IP：接受 `CONNECT` + `cf-connect-proto: cf-connect-ip`
    （Cloudflare WARP 的 HTTP/2 CONNECT-IP 形态），2xx 之后请求流就是
    双向胶囊管道；发 ADDRESS_ASSIGN(172.16.0.2/32) 与
    ROUTE_ADVERTISEMENT(0/0, ::/0)；DATA 里的 capsule type 0 = 完整 IP 包，
    原包回显。
  - CONNECT-UDP：接受扩展 CONNECT（`:protocol=connect-udp`）+
    `:path=/.well-known/masque/udp/<host>/<port>/`，按路径连到目标 UDP
    端口做真实中继，capsule type 0 双向承载 UDP 载荷。

依赖：pip install h2。启动后打印 READY，然后等待客户端。
"""

import argparse
import re
import socket
import ssl
import struct
import sys
import threading

import h2.config
import h2.connection
import h2.events
import h2.settings


def varint(value: int) -> bytes:
    """QUIC varint（RFC 9000 §16），capsule 的 type / length 用它。"""
    if value < 1 << 6:
        return bytes([value])
    if value < 1 << 14:
        return struct.pack("!H", value | 0x4000)
    if value < 1 << 30:
        return struct.pack("!I", value | 0x80000000)
    return struct.pack("!Q", value | 0xC000000000000000)


def read_varint(buf: bytes, pos: int):
    if pos >= len(buf):
        return None
    first = buf[pos]
    length = 1 << (first >> 6)
    if pos + length > len(buf):
        return None
    if length == 1:
        return first & 0x3F, pos + 1
    if length == 2:
        return struct.unpack("!H", buf[pos:pos + 2])[0] & 0x3FFF, pos + 2
    if length == 4:
        return struct.unpack("!I", buf[pos:pos + 4])[0] & 0x3FFFFFFF, pos + 4
    return struct.unpack("!Q", buf[pos:pos + 8])[0] & 0x3FFFFFFFFFFFFFFF, pos + 8


def capsule(frame_type: int, payload: bytes) -> bytes:
    return varint(frame_type) + varint(len(payload)) + payload


# ADDRESS_ASSIGN: RequestID=0, IPv4 172.16.0.2/32, IPv6 2606:4700:4700::2/128
IPV6_ASSIGNED = bytes.fromhex("2606470047000000" "0000000000000002")
ADDRESS_ASSIGN = capsule(
    0x01,
    varint(0) + bytes([4]) + bytes([172, 16, 0, 2]) + bytes([32])
    + varint(0) + bytes([6]) + IPV6_ASSIGNED + bytes([128]))
# ROUTE_ADVERTISEMENT: IPv4 0/0 - 255.255.255.255, IPv6 :: - ffff:...,
#                      IPv6 2001:db8:100:: - 2001:db8:100::ffff, proto 0
V6_ROUTE_START = bytes.fromhex("20010db801000000" "0000000000000000")
V6_ROUTE_END = bytes.fromhex("20010db801000000" "000000000000ffff")
ROUTE_ADVERTISEMENT = capsule(
    0x03,
    bytes([4]) + bytes(4) + bytes([255, 255, 255, 255]) + bytes([0])
    + bytes([6]) + bytes(16) + bytes([0xFF] * 16) + bytes([0])
    + bytes([6]) + V6_ROUTE_START + V6_ROUTE_END + bytes([0]))


UDP_PATH = re.compile(r"^/\.well-known/masque/udp/(.+)/([0-9]+)/$")


class H2Connection:
    def __init__(self, raw: socket.socket, peer: str, extended_connect: bool):
        self.raw = raw
        self.peer = peer
        self.extended_connect = extended_connect
        self.conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(
                client_side=False, header_encoding="utf-8"))
        self.lock = threading.Lock()
        self.capsule_buffers: dict[int, bytes] = {}
        self.ip_streams: set[int] = set()
        self.udp_streams: dict[int, socket.socket] = {}

    def transmit(self):
        self.raw.sendall(self.conn.data_to_send())

    def run(self):
        with self.lock:
            # RFC 8441：服务端在**初始 SETTINGS** 里声明扩展 CONNECT。
            # hyper-h2 的 local_settings 赋值是「待发送的更新」，要进初始
            # SETTINGS 只能构造一个带 initial_values 的 Settings 对象。
            if self.extended_connect:
                self.conn.local_settings = h2.settings.Settings(
                    client=False,
                    initial_values={
                        h2.settings.SettingCodes.ENABLE_CONNECT_PROTOCOL: 1,
                    })
            self.conn.initiate_connection()
            self.transmit()
        while True:
            data = self.raw.recv(65536)
            if not data:
                return
            with self.lock:
                events = self.conn.receive_data(data)
                for event in events:
                    self.handle(event)
                self.transmit()

    def handle(self, event):
        if isinstance(event, h2.events.RequestReceived):
            self.handle_request(event)
        elif isinstance(event, h2.events.DataReceived):
            self.conn.acknowledge_received_data(
                event.flow_controlled_length, event.stream_id)
            if event.stream_id in self.ip_streams:
                self.handle_capsules(event.stream_id, event.data)
            elif event.stream_id in self.udp_streams:
                self.handle_capsules(event.stream_id, event.data)
            if event.stream_ended:
                self.close_stream(event.stream_id)
        elif isinstance(event, h2.events.StreamEnded):
            print(f"STREAM_ENDED stream={event.stream_id}", flush=True)

    def handle_request(self, event):
        headers = dict(event.headers)
        method = headers.get(":method", "")
        proto = headers.get("cf-connect-proto", "")
        protocol = headers.get(":protocol", "")
        path = headers.get(":path", "")
        print(f"CONNECT_HEADERS method={method} authority={headers.get(':authority', '')} "
              f"path={path} proto={proto} protocol={protocol} "
              f"has_protocol={':protocol' in headers}", flush=True)
        if method == "CONNECT" and proto == "cf-connect-ip":
            self.conn.send_headers(event.stream_id, [(":status", "200")])
            self.conn.send_data(
                event.stream_id, ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT,
                end_stream=False)
            self.capsule_buffers[event.stream_id] = b""
            self.ip_streams.add(event.stream_id)
            print(f"IP_CONNECTED stream={event.stream_id}", flush=True)
            return
        if method == "CONNECT" and protocol == "connect-udp":
            match = UDP_PATH.match(path)
            if not match:
                self.reject(event.stream_id, "bad connect-udp path")
                return
            host = match.group(1)
            port = int(match.group(2))
            if host.startswith("[") and host.endswith("]"):
                host = host[1:-1]
            try:
                upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                upstream.connect((host, port))
            except OSError as error:
                self.reject(event.stream_id, f"udp target {host}:{port} {error}")
                return
            self.conn.send_headers(
                event.stream_id,
                [(":status", "200"), ("capsule-protocol", "?1")])
            self.capsule_buffers[event.stream_id] = b""
            self.udp_streams[event.stream_id] = upstream
            threading.Thread(target=self.pump_udp_replies,
                             args=(event.stream_id, upstream),
                             daemon=True).start()
            print(f"UDP_CONNECTED stream={event.stream_id} target={host}:{port}",
                  flush=True)
            return
        self.reject(event.stream_id, "unsupported CONNECT form")

    def reject(self, stream_id: int, reason: str):
        self.conn.send_headers(
            stream_id,
            [(":status", "400"), ("content-length", "0")],
            end_stream=True)
        print(f"CONNECT_REJECTED stream={stream_id} {reason}", flush=True)

    def close_stream(self, stream_id: int):
        upstream = self.udp_streams.pop(stream_id, None)
        if upstream is not None:
            upstream.close()
        if stream_id in self.ip_streams:
            print(f"IP_FLOW_CLOSED stream={stream_id}", flush=True)

    def pump_udp_replies(self, stream_id: int, upstream: socket.socket):
        """把目标 UDP 端口的回包写成 DATAGRAM capsule 发回请求流。"""
        while True:
            try:
                payload = upstream.recv(65536)
            except OSError:
                return
            if not payload:
                return
            try:
                with self.lock:
                    if stream_id not in self.udp_streams:
                        return
                    self.conn.send_data(stream_id, capsule(0x00, payload),
                                        end_stream=False)
                    self.transmit()
            except OSError:
                return
            print(f"UDP_REPLY {len(payload)}B", flush=True)

    def handle_capsules(self, stream_id: int, data: bytes):
        buf = self.capsule_buffers.get(stream_id, b"") + data
        while True:
            first = read_varint(buf, 0)
            if first is None:
                break
            frame_type, pos = first
            second = read_varint(buf, pos)
            if second is None:
                break
            length, pos = second
            if len(buf) - pos < length:
                break
            payload = buf[pos:pos + length]
            buf = buf[pos + length:]
            if frame_type == 0x00:
                upstream = self.udp_streams.get(stream_id)
                if upstream is not None:
                    upstream.send(payload)
                    print(f"UDP_PAYLOAD {len(payload)}B", flush=True)
                elif stream_id in self.ip_streams:
                    print(f"IP_PACKET {len(payload)}B", flush=True)
                    reply = ipv4_udp_dns_reply(payload)
                    self.conn.send_data(stream_id,
                                        capsule(0x00, reply or payload),
                                        end_stream=False)
                else:
                    print(f"CAPSULE_NO_TARGET stream={stream_id}", flush=True)
            else:
                print(f"CLIENT_CAPSULE type={frame_type} {len(payload)}B",
                      flush=True)
        self.capsule_buffers[stream_id] = buf


# CONNECT-IP 自检里「隧道对端的 DNS 服务器」返回的固定 A 记录。
DNS_ANSWER_IP = bytes([198, 51, 100, 7])


def dns_a_response(query):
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


def ipv4_checksum(header):
    total = 0
    for i in range(0, len(header), 2):
        total += int.from_bytes(header[i:i + 2], "big")
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_udp_dns_reply(packet):
    """把 IPv4/UDP DNS 查询改成服务端应答包；不是 DNS 查询时返回 None。"""
    if len(packet) < 20 or (packet[0] >> 4) != 4 or packet[9] != 17:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if len(packet) < ihl + 8:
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
                 + bytes([0x00, 0x00]) + response)
    header = bytearray(packet[:ihl])
    header[2:4] = (ihl + len(udp_reply)).to_bytes(2, "big")
    header[8] = 64
    header[12:16], header[16:20] = packet[16:20], packet[12:16]
    header[10:12] = b"\x00\x00"
    header[10:12] = ipv4_checksum(bytes(header)).to_bytes(2, "big")
    src = ".".join(str(b) for b in packet[12:16])
    dst = ".".join(str(b) for b in packet[16:20])
    print(f"IP_DNS_QUERY name={name} from={src}:{src_port} to={dst}:53",
          flush=True)
    print(f"IP_DNS_REPLY name={name} A={'.'.join(str(b) for b in DNS_ANSWER_IP)}"
          f" {len(header) + len(udp_reply)}B to={src}:{src_port}", flush=True)
    return bytes(header) + udp_reply


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--no-extended-connect", action="store_true",
                        help="不发 SETTINGS_ENABLE_CONNECT_PROTOCOL，"
                             "用于验证客户端按 RFC 8441 明确拒绝")
    args = parser.parse_args()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    context.set_alpn_protocols(["h2"])
    # 客户端证书是自签的（WARP 做法：服务端只取证书里的公钥），无法走
    # 标准链校验；这里只要求「出示了证书」，并在日志里记下来。
    # 客户端证书是 C 层从 private-key 现生成的自签证书（CN=masque），
    # 没有 CA 能为它背书；Python 的 SSL 又不能自定义 verify 回调，所以这里
    # 不要求客户端证书——h2 传输的正确性不依赖它（H3 自检覆盖该路径）。
    context.verify_mode = ssl.CERT_NONE

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.host, args.port))
    listener.listen(8)

    print("READY", flush=True)

    while True:
        raw, address = listener.accept()
        peer = f"{address[0]}:{address[1]}"
        try:
            tls = context.wrap_socket(raw, server_side=True)
        except ssl.SSLError as error:
            print(f"TLS_ERROR {peer} {error}", flush=True)
            raw.close()
            continue
        presented = tls.getpeercert()
        print(f"CLIENT_CERT {'yes' if presented else 'no'} from {peer}", flush=True)
        protocol = tls.selected_alpn_protocol()
        print(f"ALPN {protocol} from {peer}", flush=True)
        if protocol != "h2":
            tls.close()
            continue

        def serve(connection=H2Connection(tls, peer,
                                          not args.no_extended_connect)):
            try:
                connection.run()
            except Exception as error:  # noqa: BLE001 - 自检服务端只记录
                print(f"CONNECTION_ERROR {error}", flush=True)
            finally:
                try:
                    tls.close()
                except OSError:
                    pass

        threading.Thread(target=serve, daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
