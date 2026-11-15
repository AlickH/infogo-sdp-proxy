#!/usr/bin/env python3
"""端口跳跃自检用的 UDP NAT。

hysteria 的端口跳跃要求服务端在一段端口上都收到包（生产环境用防火墙
DNAT 重定向）。自检时不想动系统防火墙，所以用这个进程模拟：

  - 在一段本地端口上监听；
  - 所有收到的包转发到 hysteria 服务端的真实端口；
  - 服务端回包再送回对应的客户端端点。

默认所有监听端口共用一个上游 socket，服务端看到的客户端地址不变；
`--per-port-upstream` 让每个监听端口用自己的上游 socket，服务端会看到
源地址随跳跃变化（即真实的 QUIC 连接迁移）。

只适用于单条 QUIC 连接（自检用法），不做通用的 NAT 表。
"""

import argparse
import socket
import threading


def parse_ports(text: str) -> list[int]:
    ports: list[int] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return ports


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen-ports", required=True, help="例如 20000-20002")
    parser.add_argument("--target", required=True, help="hysteria 服务端 host:port")
    parser.add_argument("--per-port-upstream", action="store_true",
                        help="每个监听端口用自己的上游 socket（服务端可见迁移）")
    args = parser.parse_args()

    target_host, target_port = args.target.rsplit(":", 1)
    target = (target_host, int(target_port))
    listeners: list[socket.socket] = []
    upstreams: list[socket.socket] = []

    if args.per_port_upstream:
        def serve_per_port(listener: socket.socket, upstream: socket.socket):
            lock = threading.Lock()
            state = {"client": None}

            def replies():
                while True:
                    try:
                        data, _ = upstream.recvfrom(65536)
                    except OSError:
                        return
                    with lock:
                        client = state["client"]
                    if client is not None:
                        listener.sendto(data, client)

            threading.Thread(target=replies, daemon=True).start()
            while True:
                try:
                    data, address = listener.recvfrom(65536)
                except OSError:
                    return
                with lock:
                    state["client"] = address
                upstream.sendto(data, target)
    else:
        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        upstream.bind(("127.0.0.1", 0))
        upstreams.append(upstream)
        lock = threading.Lock()
        state = {"client": None, "listener": None}

        def serve(listener: socket.socket):
            while True:
                try:
                    data, address = listener.recvfrom(65536)
                except OSError:
                    return
                with lock:
                    state["client"] = address
                    state["listener"] = listener
                upstream.sendto(data, target)

        def replies():
            while True:
                try:
                    data, _ = upstream.recvfrom(65536)
                except OSError:
                    return
                with lock:
                    client, listener = state["client"], state["listener"]
                if client is not None and listener is not None:
                    listener.sendto(data, client)

        threading.Thread(target=replies, daemon=True).start()

    for port in parse_ports(args.listen_ports):
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        listener.bind(("127.0.0.1", port))
        listeners.append(listener)
        if args.per_port_upstream:
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.bind(("127.0.0.1", 0))
            upstreams.append(upstream)
            threading.Thread(target=serve_per_port,
                             args=(listener, upstream), daemon=True).start()
        else:
            threading.Thread(target=serve, args=(listener,), daemon=True).start()

    print("READY", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        for listener in listeners:
            listener.close()
        for upstream in upstreams:
            upstream.close()


if __name__ == "__main__":
    main()
