#!/usr/bin/env python3
"""端口跳跃自检用的 UDP NAT。

hysteria2 的端口跳跃要求服务端在一段端口上都收到包（生产环境用防火墙
DNAT 重定向）。自检时不想动系统防火墙，所以用这个进程模拟：

  - 在一段本地端口上监听；
  - 所有收到的包从一个固定的上游 socket 转发到 hysteria2 服务端的真实端口；
  - 服务端回包再按「最近一次客户端端点」送回对应监听端口。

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
    parser.add_argument("--target", required=True, help="hysteria2 服务端 host:port")
    args = parser.parse_args()

    target_host, target_port = args.target.rsplit(":", 1)
    target = (target_host, int(target_port))
    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    upstream.bind(("127.0.0.1", 0))

    lock = threading.Lock()
    state = {"client": None, "listener": None}
    listeners: list[socket.socket] = []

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

    for port in parse_ports(args.listen_ports):
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        listener.bind(("127.0.0.1", port))
        listeners.append(listener)
        threading.Thread(target=serve, args=(listener,), daemon=True).start()

    print("READY", flush=True)
    try:
        while True:
            data, _ = upstream.recvfrom(65536)
            with lock:
                client, listener = state["client"], state["listener"]
            if client is not None:
                listener.sendto(data, client)
    except KeyboardInterrupt:
        pass
    finally:
        for listener in listeners:
            listener.close()
        upstream.close()


if __name__ == "__main__":
    main()
