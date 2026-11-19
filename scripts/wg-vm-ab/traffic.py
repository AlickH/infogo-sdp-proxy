#!/usr/bin/env python3
"""按固定速率向 WG 隧道内的 echo 端口发 UDP，统计收发。

payload = 8 字节大端 seq + 填充；用 seq 匹配回显，得到 sent/recv/重复。
用于给 NE 制造可复现的包量，配合 ps 的 CPU 时间做 µs/包 的 A/B。
"""
import json
import socket
import sys
import time

def main():
    dst = sys.argv[1] if len(sys.argv) > 1 else "10.66.0.7"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 51889
    pps = int(sys.argv[3]) if len(sys.argv) > 3 else 5000
    secs = float(sys.argv[4]) if len(sys.argv) > 4 else 5.0
    size = max(16, int(sys.argv[5]) if len(sys.argv) > 5 else 1200)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    sent = 0
    recv = 0
    # seq → 发送时刻（秒）。回包时算 RTT，用于 P99（吞吐相同时延迟先坏）。
    sent_at = {}
    rtts = []
    start = time.time()
    batch = max(1, pps // 100)
    interval = batch / float(pps)
    next_at = start
    while time.time() - start < secs:
        for seq in range(batch):
            n = sent
            payload = n.to_bytes(8, "big") + b"\x5a" * (size - 8)
            try:
                sock.sendto(payload, (dst, port))
                sent_at[n] = time.time()
            except OSError:
                pass
            sent += 1
        while True:
            try:
                data, _ = sock.recvfrom(65535)
            except BlockingIOError:
                break
            except OSError:
                break
            if len(data) >= 8:
                seq = int.from_bytes(data[:8], "big")
                if seq in sent_at:
                    rtts.append((time.time() - sent_at.pop(seq)) * 1000.0)
                    recv += 1
        next_at += interval
        delay = next_at - time.time()
        if delay > 0:
            time.sleep(delay)
    elapsed = time.time() - start
    rtts.sort()

    def pct(p):
        if not rtts:
            return -1.0
        idx = min(len(rtts) - 1, max(0, int((len(rtts) - 1) * p)))
        return round(rtts[idx], 1)

    print(json.dumps({"dst": dst, "port": port, "size": size,
                      "pps_target": pps, "seconds": secs,
                      "sent": sent, "recv": recv,
                      "pps_actual": round(sent / elapsed, 1),
                      "elapsed": round(elapsed, 3),
                      "rtt_p50_ms": pct(0.5), "rtt_p99_ms": pct(0.99)}))
    return 0 if recv > 0 else 1

if __name__ == "__main__":
    sys.exit(main())
