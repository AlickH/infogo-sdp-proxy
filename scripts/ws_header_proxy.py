#!/usr/bin/env python3
"""ws headers / early data 自检用的校验型 WebSocket 代理。

客户端（自检探针）把 `network: ws` 的连接拨到这里，代理做三件事：

1. 校验 Upgrade 请求头：必须带 `X-Required: yes`；Host 必须是
   `--expect-host`；把看到的 request-line / headers 写进日志。
2. 还原老 V2Ray 的 early data 形态：`/path<base64url>`（没有分隔符）。
   解出 base64 后改写成 `Sec-WebSocket-Protocol: <base64>` 并把 path 还原成
   `--base-path`——mihomo 服务端只认 header 形态，这一步让它也能吃到
   path 形态的 early data，从而端到端验证客户端编码正确。
3. 把字节流转发给 mihomo 的 ws inbound（`--backend host:port`）。

缺 `X-Required` 时回 400 并记 `REJECT`，用来做负向用例。

日志每行一个事件：
  READY
  REQUEST path=... host=... required=... test=... ua=... early_header_len=N early_path_len=N
  REJECT missing=x-required
"""
import argparse
import base64
import socket
import sys
import threading

LOG_LOCK = threading.Lock()


def log(path, line):
    with LOG_LOCK:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()


def read_head(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            return None, b""
        data += chunk
        if len(data) > 64 * 1024:
            return None, b""
    head, _, leftover = data.partition(b"\r\n\r\n")
    return head + b"\r\n\r\n", leftover


def parse_head(head):
    try:
        text = head.decode("iso-8859-1")
    except UnicodeDecodeError:
        return None, {}
    lines = text.split("\r\n")
    if not lines:
        return None, {}
    request_line = lines[0]
    headers = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        name, _, value = line.partition(":")
        headers[name.strip()] = value.strip()
    return request_line, headers


def base64url_decode(text):
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode())
    except Exception:
        return None


def try_path_early(path, base_path):
    """`/base<base64url>` → (base_path, decoded) ；不是该形态返回 (path, None)。"""
    if not path.startswith(base_path):
        return path, None
    suffix = path[len(base_path):]
    if not suffix:
        return path, None
    # 真实 path 形态是直接拼接，不带分隔符。
    if "/" in suffix or "?" in suffix:
        return path, None
    decoded = base64url_decode(suffix)
    if not decoded:
        return path, None
    return base_path, decoded


def serve(listen, backend, base_paths, expect_host, log_path):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(listen)
    server.listen(64)
    log(log_path, "READY %s:%d" % listen)
    while True:
        client, _ = server.accept()
        threading.Thread(target=handle, args=(client, backend, base_paths,
                                              expect_host, log_path),
                         daemon=True).start()


def handle(client, backend, base_paths, expect_host, log_path):
    try:
        head, leftover = read_head(client)
        if head is None:
            client.close()
            return
        request_line, headers = parse_head(head)
        if request_line is None:
            client.close()
            return
        parts = request_line.split(" ")
        if len(parts) < 3:
            client.close()
            return
        method, path, version = parts[0], parts[1], parts[2]

        rewrite_path = path
        early_path = b""
        for base_path in base_paths:
            rewritten, decoded = try_path_early(path, base_path)
            if decoded is not None:
                rewrite_path = rewritten
                early_path = decoded
                headers["Sec-WebSocket-Protocol"] = base64.urlsafe_b64encode(
                    decoded).decode().rstrip("=")
                break

        required = headers.get("X-Required", "")
        host = headers.get("Host", "")
        test = headers.get("X-Test-Header", "")
        ua = headers.get("User-Agent", "")
        early_header = headers.get("Sec-WebSocket-Protocol", "")
        early_header_len = len(base64url_decode(early_header) or b"") \
            if early_header else 0
        fields = [
            "REQUEST path=%s" % path,
            "rewrite_path=%s" % rewrite_path,
            "host=%s" % host,
            "required=%s" % required,
            "test=%s" % test,
            "ua=%s" % ua,
            "early_header_len=%d" % early_header_len,
            "early_path_len=%d" % len(early_path),
        ]
        if expect_host and host != expect_host:
            log(log_path, "REJECT host_mismatch=%s" % host)
            client.sendall(b"HTTP/1.1 400 Bad Request\r\n"
                           b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            client.close()
            return
        if required != "yes":
            log(log_path, "REJECT missing=x-required " + " ".join(fields))
            client.sendall(b"HTTP/1.1 400 Bad Request\r\n"
                           b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            client.close()
            return
        log(log_path, " ".join(fields))

        upstream = socket.create_connection(backend, timeout=10)
        # 重写 request-line（path 形态的 early data 已经搬到 header）。
        rewritten_line = "%s %s %s" % (method, rewrite_path, version)
        # 用客户端发来的头重发（Host 保持用户配置的覆盖值）；path 形态的
        # early data 已经作为 Sec-WebSocket-Protocol 加进 headers，必须一起
        # 序列化进请求，否则 mihomo 会把它当普通 ws 连接读到一堆无效字节。
        header_lines = [rewritten_line]
        for name, value in headers.items():
            header_lines.append("%s: %s" % (name, value))
        new_head = "\r\n".join(header_lines) + "\r\n\r\n"
        upstream.sendall(new_head.encode("iso-8859-1") + leftover)

        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
        pump(upstream, client)
    except OSError as error:
        log(log_path, "ERROR %s" % error)
    finally:
        try:
            client.close()
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", required=True, help="host:port")
    parser.add_argument("--backend", required=True, help="mihomo ws inbound host:port")
    parser.add_argument("--base-path", action="append", default=[],
                        help="可重复；path 形态 early data 的基路径")
    parser.add_argument("--expect-host", default="", help="期望的 Host 头")
    parser.add_argument("--log", required=True)
    args = parser.parse_args()

    host, _, port = args.listen.rpartition(":")
    backend_host, _, backend_port = args.backend.rpartition(":")
    serve((host, int(port)),
          (backend_host, int(backend_port)),
          args.base_path, args.expect_host, args.log)


if __name__ == "__main__":
    main()
