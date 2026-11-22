# MITM 上游 HTTP/2（进行中）

> 2026-11-23。MITM 上游能协商 h2、走 h1↔h2 适配、按 origin 复用连接，
> 并用真实 TLS+h2 源站跑通了完整 MITM 数据面（Round 20）。h1 站点行为不变。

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

## 已完成（Round 19，连接池）

- `H2UpstreamPool`（actor）：key =（origin, 请求级出口覆盖, skipVerify,
  root CA 哈希），引用计数；归零后空闲 30s 关闭。命中池时**完全跳过
  TCP+TLS**，直接复用 `HTTP2Client`；并发下两个请求同时未命中时只保留
  先提交的连接，后建的关闭。
- `H2UpstreamStream` 在响应结束/取消/deinit 时归还池引用（只归还一次）；
  连接级失败通过 `onFailure` 把整条连接从池里摘掉。
- 自检：`run-h2-client-selftest.sh` 增加连接池 7 项（同 key 复用同一对象、
  只建一次、空闲后清空/重建、新对象与旧不同），全部 PASS；MITM 数据面
  回归 77 项仍全绿。

## 已完成（Round 20，TLS 全链路 E2E）

- `Tools/h2-origin` 增加 `-cert/-key` TLS 模式（ALPN 只开 h2），`/mitm-h2`
  回显 `proto/path/hdr/ua/remote`。
- MITM 数据面自检新增「上游 HTTP/2（TLS/ALPN）」场景：Python 客户端 →
  MITM（客户端 TLS）→ BoringTLS（ALPN h2）→ Go TLS h2 源站：
  - 响应体含 `proto=HTTP/2.0`（证明上游真的走了 h2）；
  - 请求头改写 `hdr=1` 透传；
  - 连续两条请求的 `remote=` 相同（**连接复用**，不是每条请求新建）。
- MITM 数据面总计 81 项全 PASS；h2c 客户端 8 + 适配 10 + 池 7 仍全 PASS。
- 修掉：h2 适配流 `H2UpstreamStream` 不能声明 `ByteStream`（MITM 测试不编
  译 `Streams.swift`），改成普通类 + 引擎 `HTTP1Engine.Stream` 包装。

## 已完成（Round 26，边界用例）

- HEAD / 204 / 304：只回 h1 头、不产生 body，收到 HEADERS 即结束。
- 1xx 临时响应：丢弃 Early Hints，只把最终 HEADERS 交给 h1 引擎
  （h1 引擎只吃一个响应头）。
- RST_STREAM：流级失败显式抛错，不挂死、不静默成功。
- h2c 适配自检从 10 项扩到 19 项；MITM TLS+h2 数据面 81 项仍全绿。

## 已完成（Round 27，池并发压测）

- 30 个并发请求同时 `acquire`/使用/释放，其中 1/3 立即取消：
  全部成功（取消路径不崩、不双释放），空闲后池清空。
- 说明：并发未命中时可能建出多条连接，`commit` 只保留先到的、关闭
  后到的；压测覆盖了这条竞态。

## 已完成（Round 28，body 长度 / GOAWAY）

- content-length 与实际 body 不一致：超长截断并记日志（不让多余字节
  污染下一条响应）；短 body 正常 EOF，不挂死。
- GOAWAY：按连接级失败处理——所有在途流失败，池通过 `onFailure` 摘除
  整条连接，后续请求重建；不尝试在关闭中的连接上继续发流。
- h2-origin 增加 `/short`（声明 100B 实际 10B）；适配自检 21 → 23 项。

## 下一步（未完成）

1. 真机/异常网络下的 h2 上游长稳（GOAWAY 重连风暴、流控窗口）。

风险：h2 流控/GOAWAY/重连比 h1 复杂；没有连接池时只减少了协议层差距，
延迟收益有限，因此第 3 步不能省。
