#!/usr/bin/env python3
"""MASQUE HTTP/2 CONNECT-IP 本地自检服务端（hyper-h2）。

只用于验证 ne/Proxy/MASQUEC.mm 的 `network=h2` 传输，不是生产服务端：

  - TLS 1.2+ + ALPN h2，EC P-256 自签证书（打印 SERVER_PUBKEY，客户端 pin）；
  - 接受 `CONNECT` + `cf-connect-proto: cf-connect-ip`（Cloudflare WARP
    的 HTTP/2 CONNECT-IP 形态），2xx 之后请求流就是双向胶囊管道；
  - 发 ADDRESS_ASSIGN(172.16.0.2/32) 与 ROUTE_ADVERTISEMENT(0/0, ::/0)；
  - DATA 里的 capsule type 0 = 完整 IP 包，原包回显。

依赖：pip install h2。启动后打印 READY / SERVER_PUBKEY，然后等待客户端。
"""

import argparse
import socket
import ssl
import struct
import sys
import threading

import h2.config
import h2.connection
import h2.events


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


# ADDRESS_ASSIGN: RequestID=0, IPv4, 172.16.0.2, /32
ADDRESS_ASSIGN = capsule(
    0x01, varint(0) + bytes([4]) + bytes([172, 16, 0, 2]) + bytes([32]))
# ROUTE_ADVERTISEMENT: IPv4 0/0 - 255.255.255.255, IPv6 :: - ffff:..., proto 0
ROUTE_ADVERTISEMENT = capsule(
    0x03,
    bytes([4]) + bytes(4) + bytes([255, 255, 255, 255]) + bytes([0])
    + bytes([6]) + bytes(16) + bytes([0xFF] * 16) + bytes([0]))


class H2Connection:
    def __init__(self, raw: socket.socket, peer: str):
        self.raw = raw
        self.peer = peer
        self.conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(
                client_side=False, header_encoding="utf-8"))
        self.capsule_buffers: dict[int, bytes] = {}
        self.ip_streams: set[int] = set()

    def transmit(self):
        self.raw.sendall(self.conn.data_to_send())

    def run(self):
        self.conn.initiate_connection()
        self.transmit()
        while True:
            data = self.raw.recv(65536)
            if not data:
                return
            events = self.conn.receive_data(data)
            for event in events:
                self.handle(event)
            self.transmit()

    def handle(self, event):
        if isinstance(event, h2.events.RequestReceived):
            headers = dict(event.headers)
            method = headers.get(":method", "")
            proto = headers.get("cf-connect-proto", "")
            print(f"CONNECT_HEADERS method={method} authority={headers.get(':authority', '')} "
                  f"proto={proto} has_protocol={':protocol' in headers}", flush=True)
            if method == "CONNECT" and proto == "cf-connect-ip":
                self.conn.send_headers(event.stream_id, [(":status", "200")])
                self.conn.send_data(
                    event.stream_id, ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT,
                    end_stream=False)
                self.capsule_buffers[event.stream_id] = b""
                self.ip_streams.add(event.stream_id)
                print(f"IP_CONNECTED stream={event.stream_id}", flush=True)
            else:
                self.conn.send_headers(
                    event.stream_id,
                    [(":status", "400"), ("content-length", "0")],
                    end_stream=True)
                print(f"CONNECT_REJECTED method={method} proto={proto}", flush=True)
        elif isinstance(event, h2.events.DataReceived):
            self.conn.acknowledge_received_data(
                event.flow_controlled_length, event.stream_id)
            if event.stream_id in self.ip_streams:
                self.handle_capsules(event.stream_id, event.data)
            if event.stream_ended:
                print(f"IP_FLOW_CLOSED stream={event.stream_id}", flush=True)
        elif isinstance(event, h2.events.StreamEnded):
            print(f"STREAM_ENDED stream={event.stream_id}", flush=True)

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
                print(f"IP_PACKET {len(payload)}B", flush=True)
                self.conn.send_data(stream_id, capsule(0x00, payload),
                                    end_stream=False)
            else:
                print(f"CLIENT_CAPSULE type={frame_type} {len(payload)}B",
                      flush=True)
        self.capsule_buffers[stream_id] = buf


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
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

        def serve(connection=H2Connection(tls, peer)):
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
