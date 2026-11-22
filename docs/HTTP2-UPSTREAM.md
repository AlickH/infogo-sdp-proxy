# MITM 上游 HTTP/2（进行中）

> 2026-11-23。MITM 上游已经能协商 h2 并走 h1↔h2 适配（Round 18），
> 但仍是**每条请求一条 h2 连接**（连接池未做），也还没有 TLS+h2 的
> MITM 数据面 E2E。h1 站点与原来完全一致。

## 为什么

MITM 现在对每条客户端请求拆一条独立的 **HTTP/1.1** 上游连接
（`MITMInterceptor` 的上游工厂只声明 `alpn=["http/1.1"]`）。这带来：

- 上游支持 h2 的站点（大多数 CDN/大厂）也要为每条流重建 TCP+TLS，
  首字节延迟和握手开销都高；
- h2 的响应尾部（trailers）无法透传；
- 与 mihomo 的 `http2` 上游能力有差距。

## 已完成（Round 17）

- `HTTP2Client.openRequest(headers:endStream:)`：通用的非 CONNECT 请求流
  （调用方给 `:method/:scheme/:authority/:path` 与普通头；`endStream=false`
  时后续 `HTTP2Request.sendBody`/`finishSend`）。
- `Tools/h2-origin`：h2c 源站（GET/POST/非 200/trailers）。
- `Tools/H2ClientSelfTest.swift` + `scripts/run-h2-client-selftest.sh`：
  - `openRequest` 的 HEADERS 编码、响应 HEADERS/DATA/END_STREAM、
    非 200 状态、trailers 全部用真实帧往返验证，8 项 PASS。
  - 自检暴露过一个真实问题：读循环跑在 `HTTP2Client` 的串行队列上会
    阻塞 `openRequest`；已改为独立读队列，handler 再投回客户端队列。

## 已完成（Round 18）

- MITM 上游 `alpn` 改为 `["h2","http/1.1"]`；`BoringTLSStream.negotiatedALPN`
  为 h2 时，在同一份 TLS 字节流上跑 `HTTP2Client`，返回 `H2UpstreamStream`；
  否则走原来的 h1 路径（行为逐字节不变）。
- `ne/MITM/H2UpstreamStream.swift`：h1 请求头 → h2 伪头/普通头；
  content-length 转发、chunked 请求体解帧；h2 响应 → h1 头 +
  content-length/chunked body；trailers 透传到 chunked 尾部。
- 自检：`run-h2-client-selftest.sh` 先跑通用请求 8 项，再跑 h1→h2 适配
  10 项（GET/POST 8KB/chunked 请求/trailers），全部 PASS；MITM 数据面
  回归 77 项仍全绿。
- 修掉两个真实问题：读循环占用串行队列导致请求饿死；HEADERS 已带
  END_STREAM 后又发空 DATA，服务端回 RST_STREAM(5)。

## 下一步（未完成）

1. **连接池**：按（策略, origin）复用 `HTTP2Client`，引用计数关闭；
   这是「每条流一条连接」真正消失的地方。
2. **TLS + h2 的 MITM E2E**：现在只有 h2c 源站的适配自检，ALPN 分路
   还没有真实 TLS 源站的端到端验证。
3. HEAD/无 body 响应、101/GOAWAY、h2 流控窗口的边界用例。

风险：h2 流控/GOAWAY/重连比 h1 复杂；没有连接池时只减少了协议层差距，
延迟收益有限，因此第 3 步不能省。
