# MITM 上游 HTTP/2（进行中）

> 2026-11-23。**这不是已完成功能**：本轮只完成「通用 h2 请求」组件与其
> 帧/HPACK 自检；MITM 上游接线（ALPN 切换、h1↔h2 适配、连接池）还没做。
> `docs/COMPATIBILITY.md` 里上游仍是 h1。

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

## 下一步（未完成）

1. **ALPN 协商**：MITM 上游工厂把 `alpn` 改成 `["h2","http/1.1"]`，
   用 `BoringTLSStream.negotiatedALPN` 判断；h1 路径保持不变。
2. **h1↔h2 适配流**：`HTTP1Engine` 仍按 h1 收发，适配流把请求头映射成
   伪头 + 普通头，把 h2 响应按 `content-length` 或 chunked 序列化回 h1；
   请求侧 chunked 需要去帧。
3. **连接池**：按（策略, origin）复用 `HTTP2Client`，引用计数关闭；
   这是「每条流一条连接」真正消失的地方。
4. **trailers**：h1 chunked 尾部透传（客户端 h1 是否消费由客户端决定）。
5. 真实 h2 源站 + MITM 数据面 E2E（现有 MITM 自检只有 h1 源站）。

风险：h2 流控/GOAWAY/重连比 h1 复杂；没有连接池时只减少了协议层差距，
延迟收益有限，因此第 3 步不能省。
