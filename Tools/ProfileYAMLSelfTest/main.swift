import Foundation

/// 配置解析的纯逻辑自检（不需要 NE、不需要签名）。
///
/// 订阅里的节点几乎全是**行内 map**（`- { name: x, reality-opts: { ... } }`），
/// 而 `reality-opts` / `ws-opts` / `grpc-opts` 又是嵌在里面的 map。切分这些
/// 行内 map 时只要少看一层嵌套，节点就会被悄悄解析错——REALITY 少了
/// short-id 就是一个实例：配置看着正常，握手却永远认证失败。
///
/// 所以这里盯住的是「嵌套结构原样还原」，而不是某个具体节点的字段。
func out(_ s: String) { FileHandle.standardError.write(Data((s + "\n").utf8)) }

var failures = 0

func check(_ label: String, _ condition: Bool, _ detail: @autoclosure () -> String = "") {
    if condition {
        out("PASS \(label)")
    } else {
        failures += 1
        let extra = detail()
        out("FAIL \(label)\(extra.isEmpty ? "" : "：\(extra)")")
    }
}

func node(_ yaml: String, _ name: String) -> Profile.Proxy? {
    ProfileYAML.parse(yaml).proxies.first { $0.name == name }
}

// MARK: - reality-opts 的 short-id（本 bug 的原始形态）

let reality = """
proxies:
  - { name: A, type: vless, server: 1.1.1.1, port: 443, reality-opts: { public-key: PU, short-id: 67af2e70 } }
  - { name: B, type: vless, server: 1.1.1.1, port: 443, reality-opts: { public-key: PU, short-id: null } }
"""
for name in ["A", "B"] {
    guard let n = node(reality, name) else { out("FAIL 解析不出节点 \(name)"); failures += 1; continue }
    let opts = n.maps["reality-opts"] ?? [:]
    check("\(name) reality-opts 含 public-key", opts["public-key"] == "PU", "\(opts)")
    check("\(name) reality-opts 含 short-id", opts["short-id"] != nil, "\(opts)")
    // short-id 必须留在 reality-opts 里，不能变成节点的顶层字段
    check("\(name) 顶层没有漏出的 short-id", n.fields["short-id"] == nil,
          "fields=\(n.fields["short-id"] ?? "")")
}
check("B 的 short-id 保留字面值 null",
      node(reality, "B")?.maps["reality-opts"]?["short-id"] == "null")

// MARK: - 三层嵌套：ws-opts.headers（扁平编码，maps 类型不变）

let ws = """
proxies:
  - name: W
    type: vless
    network: ws
    server: 1.1.1.1
    port: 443
    uuid: u
    ws-opts:
      path: /p?x=1
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
      headers:
        Host: a.example.com
        X-Foo: b, c
  - { name: W2, type: vmess, server: 1.1.1.1, port: 443, ws-opts: { path: /p, headers: { Host: h2.example.com, Authorization: 'Bearer x' } } }
"""
if let w = node(ws, "W") {
    let opts = w.maps["ws-opts"] ?? [:]
    check("ws-opts.path", opts["path"] == "/p?x=1", "\(opts)")
    check("ws-opts.max-early-data", opts["max-early-data"] == "2048", "\(opts)")
    check("ws-opts.early-data-header-name",
          opts["early-data-header-name"] == "Sec-WebSocket-Protocol", "\(opts)")
    check("ws-opts.headers.Host（块式第二层）", opts["headers.Host"] == "a.example.com",
          "\(opts)")
    check("ws-opts.headers.X-Foo（含逗号的值）", opts["headers.X-Foo"] == "b, c",
          "\(opts)")
    check("顶层没有漏出的 headers/path",
          w.fields["headers"] == nil && w.fields["path"] == nil,
          "fields=\(w.fields.filter { $0.key != "name" && $0.key != "type" })")
} else {
    out("FAIL 解析不出节点 W"); failures += 1
}
if let w2 = node(ws, "W2") {
    let opts = w2.maps["ws-opts"] ?? [:]
    check("行内 ws-opts.headers.Host", opts["headers.Host"] == "h2.example.com", "\(opts)")
    check("行内 ws-opts.headers.Authorization",
          opts["headers.Authorization"] == "Bearer x", "\(opts)")
} else {
    out("FAIL 解析不出节点 W2"); failures += 1
}

// MARK: - 序列化往返：嵌套 headers 不能丢、不能降级成字符串

let wsProfile = ProfileYAML.parse(ws)
let wsRoundTrip = ProfileYAML.parse(ProfileYAML.serialize(wsProfile))
check("ws headers 序列化往返后 proxies 完全相等",
      wsRoundTrip.proxies == wsProfile.proxies,
      "serialized=\n\(ProfileYAML.serialize(wsProfile))")
check("序列化输出里 headers 是嵌套 map",
      ProfileYAML.serialize(wsProfile).contains("headers: { "),
      "\n\(ProfileYAML.serialize(wsProfile))")

// 敏感值分离 / 合并：Authorization 头不能留在 profile.yaml，合并后要原样还原
let (cleanProfile, secrets) = wsProfile.splitSecrets()
let cleanText = ProfileYAML.serialize(cleanProfile)
check("ws headers 的 Authorization 被摘进 secrets",
      secrets.proxies["W2"]?.maps["ws-opts"]?["headers.Authorization"] == "Bearer x",
      "\(secrets.proxies["W2"]?.maps ?? [:])")
check("profile.yaml 里没有 Authorization 头", !cleanText.contains("Authorization"),
      "\n\(cleanText)")
let merged = ProfileYAML.parse(cleanText).mergingSecrets(secrets)
check("mergingSecrets 还原 ws headers",
      merged.proxies == wsProfile.proxies, "\(merged.proxies.map(\.maps))")

// http-opts.headers 同样按扁平编码保留
let httpOpts = """
proxies:
  - { name: H, type: vmess, server: 1.1.1.1, port: 80, http-opts: { method: GET, path: [/a], headers: { Host: h.example.com, X-Test: '1' } } }
"""
if let h = node(httpOpts, "H") {
    check("http-opts.headers.Host", h.maps["http-opts"]?["headers.Host"] == "h.example.com",
          "\(h.maps["http-opts"] ?? [:])")
} else {
    out("FAIL 解析不出节点 H"); failures += 1
}

// MARK: - ech-opts（块式与行内 map 都要进 maps，不能掉成顶层字段）

let ech = """
proxies:
  - name: E
    type: trojan
    server: 1.1.1.1
    port: 443
    ech-opts:
      enable: true
      config: AEX+DQBBxQAgACB0ZXN0
  - { name: E2, type: trojan, server: 1.1.1.1, port: 443, ech-opts: { enable: true, config: AEX+DQBB } }
"""
if let e = node(ech, "E") {
    check("块式 ech-opts.enable", e.maps["ech-opts"]?["enable"] == "true",
          "\(e.maps["ech-opts"] ?? [:])")
    check("块式 ech-opts.config", e.maps["ech-opts"]?["config"] == "AEX+DQBBxQAgACB0ZXN0",
          "\(e.maps["ech-opts"] ?? [:])")
    check("块式 ech-opts 没有漏到顶层", e.fields["enable"] == nil && e.fields["config"] == nil,
          "fields=\(e.fields.filter { $0.key != "name" && $0.key != "type" })")
} else {
    out("FAIL 解析不出节点 E"); failures += 1
}
if let e2 = node(ech, "E2") {
    check("行内 ech-opts.config 往返",
          ProfileYAML.parse(ProfileYAML.serialize(ProfileYAML.parse(ech)))
              .proxies.first(where: { $0.name == "E2" })?.maps["ech-opts"]?["config"]
              == "AEX+DQBB",
          "\(e2.maps["ech-opts"] ?? [:])")
} else {
    out("FAIL 解析不出节点 E2"); failures += 1
}

// MARK: - 引号内的逗号与冒号不能被当成分隔符

let quoted = """
proxies:
  - { name: '剩余流量：3.11 TB, 含逗号', type: ss, server: 1.1.1.1, port: 1 }
"""
check("引号里含逗号的名称完整保留",
      node(quoted, "剩余流量：3.11 TB, 含逗号") != nil,
      "\(ProfileYAML.parse(quoted).proxies.map(\.name))")

// MARK: - 同层多个标量不因嵌套判断而漏项

let flat = """
proxies:
  - { name: F, type: vless, server: 1.1.1.1, port: 443, uuid: u, flow: xtls-rprx-vision, udp: true }
"""
if let f = node(flat, "F") {
    check("同层字段都在", f.fields["uuid"] == "u" && f.fields["flow"] == "xtls-rprx-vision"
                          && f.fields["udp"] == "true", "\(f.fields)")
} else {
    out("FAIL 解析不出节点 F"); failures += 1
}

// MARK: - map 列表（wireguard 多 peer）

let peers = """
proxies:
  - name: WG
    type: wireguard
    peers: [{ public-key: A, endpoint: a:1 }, { public-key: B, endpoint: b:2 }]
"""
if let wg = node(peers, "WG") {
    let list = wg.mapLists["peers"] ?? []
    check("peers 解析出两项", list.count == 2, "\(list)")
    check("peers 第二项端点正确", list.last?["endpoint"] == "b:2", "\(list.last ?? [:])")
} else {
    out("FAIL 解析不出节点 WG"); failures += 1
}

// MARK: - 行内列表（alpn）

let alpn = """
proxies:
  - { name: L, type: anytls, server: 1.1.1.1, port: 443, alpn: [h2, http/1.1] }
"""
if let l = node(alpn, "L") {
    // 下游（ProxyTLS / trojan）按逗号切分 alpn，这里必须是干净的 "h2,http/1.1"。
    // 当成标量会变成 "[h2" 与 "http/1.1]"——两个不存在的协议标识。
    check("alpn 行内列表还原正确", l.fields["alpn"] == "h2,http/1.1",
          "实际=\(l.fields["alpn"] ?? "")")
} else {
    out("FAIL 解析不出节点 L"); failures += 1
}

// MARK: - 块式 reality-opts
let blockReality = """
proxies:
  - name: BR
    type: vless
    server: 1.1.1.1
    port: 443
    reality-opts:
      public-key: PU
      short-id: 67af2e70
"""
if let b = node(blockReality, "BR") {
    check("块式 reality-opts.public-key", b.maps["reality-opts"]?["public-key"] == "PU",
          "\(b.maps["reality-opts"] ?? [:])")
    check("块式 reality-opts.short-id", b.maps["reality-opts"]?["short-id"] == "67af2e70",
          "\(b.maps["reality-opts"] ?? [:])")
    check("块式 reality-opts 没有漏到顶层", b.fields["short-id"] == nil,
          "fields=\(b.fields["short-id"] ?? "")")
} else {
    out("FAIL 解析不出块式节点 BR"); failures += 1
}

// MARK: - 块式 TLS 修饰器 / 传输 opts（shadow-tls / restls / jls / mekya）
//
// 这些是「取代节点 TLS」的嵌套选项，块式写法（不是行内 map）曾经被解析器
// 平铺进节点 fields：restls-opts.password 会覆盖节点自己的 password，节点也
// 拿不到 maps["restls-opts"]，结果静默用默认参数。nestedMapKeys 必须覆盖它们。
let blockModifiers = """
proxies:
  - name: BM
    type: anytls
    server: 1.1.1.1
    port: 443
    password: node-pass
    restls-opts:
      password: restls-pass
      version-hint: tls13
  - name: BS
    type: trojan
    server: 1.1.1.1
    port: 443
    password: node-pass
    shadow-tls-opts:
      host: bing.com
      password: shtls-pass
      version: 3
  - name: BJ
    type: anytls
    server: 1.1.1.1
    port: 443
    password: node-pass
    jls-opts:
      password: jls-pass
  - name: BME
    type: vmess
    server: 1.1.1.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    network: mekya
    mekya-opts:
      url: https://1.1.1.1:443/mekya
      max-write-delay: 80
      kcp:
        mtu: 1350
"""
let mods = ProfileYAML.parse(blockModifiers).proxies
if let bm = mods.first(where: { $0.name == "BM" }) {
    check("块式 restls-opts.password", bm.maps["restls-opts"]?["password"] == "restls-pass",
          "\(bm.maps["restls-opts"] ?? [:])")
    check("块式 restls-opts.version-hint", bm.maps["restls-opts"]?["version-hint"] == "tls13",
          "\(bm.maps["restls-opts"] ?? [:])")
    check("块式 restls-opts 不覆盖节点 password", bm.fields["password"] == "node-pass",
          "实际=\(bm.fields["password"] ?? "")")
    check("块式 restls-opts 不漏到顶层", bm.fields["version-hint"] == nil,
          "实际=\(bm.fields["version-hint"] ?? "")")
} else { out("FAIL 解析不出块式节点 BM"); failures += 1 }
if let bs = mods.first(where: { $0.name == "BS" }) {
    check("块式 shadow-tls-opts.host", bs.maps["shadow-tls-opts"]?["host"] == "bing.com",
          "\(bs.maps["shadow-tls-opts"] ?? [:])")
    check("块式 shadow-tls-opts 不覆盖节点 password", bs.fields["password"] == "node-pass",
          "实际=\(bs.fields["password"] ?? "")")
} else { out("FAIL 解析不出块式节点 BS"); failures += 1 }
if let bj = mods.first(where: { $0.name == "BJ" }) {
    check("块式 jls-opts.password", bj.maps["jls-opts"]?["password"] == "jls-pass",
          "\(bj.maps["jls-opts"] ?? [:])")
} else { out("FAIL 解析不出块式节点 BJ"); failures += 1 }
if let bme = mods.first(where: { $0.name == "BME" }) {
    check("块式 mekya-opts.url", bme.maps["mekya-opts"]?["url"] == "https://1.1.1.1:443/mekya",
          "\(bme.maps["mekya-opts"] ?? [:])")
    check("块式 mekya-opts.max-write-delay",
          bme.maps["mekya-opts"]?["max-write-delay"] == "80",
          "\(bme.maps["mekya-opts"] ?? [:])")
    check("块式 mekya-opts 不漏 url 到顶层", bme.fields["url"] == nil,
          "实际=\(bme.fields["url"] ?? "")")
} else { out("FAIL 解析不出块式节点 BME"); failures += 1 }

// MARK: - Snell obfs-opts（restls/jls/shadow-tls 的嵌套配置）
//
// mihomo 的 Snell 客户端把 restls/jls/shadow-tls 的参数写在 obfs-opts 里
// （`obfs-opts.mode: restls` 等）。obfs-opts 不在 nestedMapKeys 时会被摊平成
// 节点字段（mode/host/password 落到 fields），mode: restls 会被当成 Snell 的
// v6 mode，订阅里的配置静默失效。
let snellObfs = """
proxies:
  - name: SO
    type: snell
    server: 1.1.1.1
    port: 44046
    psk: node-psk
    obfs-opts:
      mode: restls
      host: bing.com
      password: restls-pass
      version-hint: tls13
"""
if let so = ProfileYAML.parse(snellObfs).proxies.first(where: { $0.name == "SO" }) {
    check("块式 obfs-opts.mode", so.maps["obfs-opts"]?["mode"] == "restls",
          "\(so.maps["obfs-opts"] ?? [:])")
    check("块式 obfs-opts.password", so.maps["obfs-opts"]?["password"] == "restls-pass",
          "\(so.maps["obfs-opts"] ?? [:])")
    check("块式 obfs-opts 不漏到节点字段", so.fields["mode"] == nil && so.fields["version-hint"] == nil,
          "fields mode=\(so.fields["mode"] ?? "")")
    check("块式 obfs-opts 不覆盖节点 psk", so.fields["psk"] == "node-psk",
          "实际=\(so.fields["psk"] ?? "")")
} else { out("FAIL 解析不出块式节点 SO"); failures += 1 }

// MARK: - CRLF：订阅文本用 Windows 换行时不能把 \r 留在字段值里
let crlf = reality.replacingOccurrences(of: "\n", with: "\r\n")
let crlfProxies = ProfileYAML.parse(crlf).proxies
check("CRLF 节点数一致", crlfProxies.count == 2, "\(crlfProxies.count)")
if let a = crlfProxies.first(where: { $0.name == "A" }) {
    check("CRLF reality short-id 干净", a.maps["reality-opts"]?["short-id"] == "67af2e70",
          "\(a.maps["reality-opts"] ?? [:])")
} else {
    out("FAIL CRLF 解析不出节点 A"); failures += 1
}

// MARK: - proxy-providers 之后的 rules 仍是规则
let providerThenRules = """
proxies:
  - { name: P, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: x }
proxy-providers:
  foo:
    type: http
    url: "https://example.com/sub"
rules:
  - IP-CIDR,203.0.113.0/24,REJECT
  - MATCH,DIRECT
"""
let parsed = ProfileYAML.parse(providerThenRules)
check("provider 后 rules 规则数", parsed.rules.count == 2, "\(parsed.rules)")
check("provider 后 IP-CIDR 仍是规则", parsed.rules.first?.contains("203.0.113.0/24") == true,
      "\(parsed.rules)")
check("IP-CIDR 没被当成代理", parsed.proxies.count == 1,
      "\(parsed.proxies.map(\.name))")

// MARK: - 组级 dialer-proxy（本项目对 mihomo 组级配置的兼容扩展）

// mihomo 上游禁止组级 dialer-proxy；本项目按「组级前置代理」扩展，语义同
// 组级 underlying-proxy：成员自己配了则以成员为准。这里只验证解析/序列化
// 往返不丢字段。
let groupChain = """
proxy-groups:
  - name: Chain
    type: select
    proxies: [Exit]
    url: http://example.com/generate_204
    dialer-proxy: Front
    underlying-proxy: FrontLegacy
"""
let parsedGroups = ProfileYAML.parse(groupChain).proxyGroups
if let chain = parsedGroups.first {
    check("组级 dialer-proxy 解析", chain.dialerProxy == "Front", chain.dialerProxy)
    check("组级 dialer-proxy 不与 underlying-proxy 混淆",
          chain.underlyingProxy == "FrontLegacy", chain.underlyingProxy)
    let roundTripped = ProfileYAML.parse(ProfileYAML.serialize(Profile(
        proxies: [], proxyGroups: [chain]))).proxyGroups.first
    check("组级 dialer-proxy 序列化往返", roundTripped?.dialerProxy == "Front",
          roundTripped?.dialerProxy ?? "nil")
} else {
    out("FAIL 解析不出策略组 Chain"); failures += 1
}

// MARK: - 块式 mekya-opts（两层 opts map + kcp 子 map）

/// Mekya 的节点配置在订阅里是块式嵌套 map：
///   mekya-opts:
///     url: ...
///     kcp:
///       mtu: 1350
/// 解析器必须把 mekya-opts 收进 maps（而不是拍成 proxy 顶层字段），并把第三层
/// kcp 子 map 拍平成 `kcp.mtu` 这类键（Profile.Proxy.maps 只有两层）。
let mekya = """
proxies:
  - name: M
    type: vmess
    server: 1.2.3.4
    port: 443
    uuid: u
    network: mekya
    tls: true
    mekya-opts:
      url: https://1.2.3.4:443/mekya
      max-write-delay: 80
      polling-interval-initial: 200
      kcp:
        mtu: 1350
        tti: 15
        seed: s3cr3t
"""
if let mekyaNode = node(mekya, "M") {
    let opts = mekyaNode.maps["mekya-opts"] ?? [:]
    check("mekya-opts 块式解析出 url", opts["url"] == "https://1.2.3.4:443/mekya",
          "\(opts)")
    check("mekya-opts 块式解析出 max-write-delay", opts["max-write-delay"] == "80",
          "\(opts)")
    check("mekya-opts 块式解析出 polling-interval-initial",
          opts["polling-interval-initial"] == "200", "\(opts)")
    check("mekya-opts.kcp 拍平成 kcp.mtu", opts["kcp.mtu"] == "1350", "\(opts)")
    check("mekya-opts.kcp 拍平成 kcp.seed", opts["kcp.seed"] == "s3cr3t", "\(opts)")
    check("mekya-opts 字段没漏到 proxy 顶层",
          mekyaNode.fields["url"] == nil && mekyaNode.fields["mtu"] == nil,
          "fields=\(mekyaNode.fields)")
} else {
    out("FAIL 解析不出 mekya 节点 M"); failures += 1
}

// MARK: - 审计回归：缺失块级嵌套 map / 子 map 不写空父键 / flow 数组 / 0 缩进 / block peers / group interval

let auditYaml = """
proxies:
- name: ZeroIndentSmux
  type: vless
  server: 1.1.1.1
  port: 443
  smux:
    enabled: true
    protocol: smux
    brutal-opts:
      enabled: false
    max-connections: 4
  xhttp-opts:
    headers:
      Host: cdn.example.com
    path: /xhttp
    alpn: [h2, http/1.1]
- name: BlockWG
  type: wireguard
  private-key: PK
  peers:
    - server: 1.2.3.4
      port: 51820
      public-key: PUB1
      allowed-ips:
        - 0.0.0.0/0
        - ::/0
      reserved: [1, 2, 3]
    - server: 5.6.7.8
      port: 51820
      public-key: PUB2
  amnezia-wg-option:
    header-protection-key: HPK
- { name: FlowArrays, type: vmess, server: 1.1.1.1, port: 443, h2-opts: { host: [a.com, b.com], path: /h2 }, http-opts: { path: [/p1, /p2], headers: { Host: [h1.com, h2.com] } }, peers: [{ server: 9.9.9.9, allowed-ips: [10.0.0.0/8], reserved: [4, 5, 6] }] }
proxy-groups:
- name: AutoG
  type: url-test
  interval: 120
  timeout: 3
  proxies:
    - ZeroIndentSmux
rules:
- IP-CIDR6,2001:db8::/32,DIRECT
- MATCH,AutoG
"""
let auditProfile = ProfileYAML.parse(auditYaml)
if let z = auditProfile.proxies.first(where: { $0.name == "ZeroIndentSmux" }) {
    check("0 缩进 + 块式 smux 解析", z.maps["smux"]?["enabled"] == "true" && z.maps["smux"]?["max-connections"] == "4", "\(z.maps["smux"] ?? [:])")
    check("smux 子 map 不生成空父键", z.maps["smux"]?["brutal-opts"] == nil && z.maps["smux"]?["brutal-opts.enabled"] == "false", "\(z.maps["smux"] ?? [:])")
    check("xhttp-opts 子 map 后接同级字段不生成空父键", z.maps["xhttp-opts"]?["headers"] == nil && z.maps["xhttp-opts"]?["headers.Host"] == "cdn.example.com" && z.maps["xhttp-opts"]?["path"] == "/xhttp", "\(z.maps["xhttp-opts"] ?? [:])")
    check("块级嵌套 map 内行内列表剥离方括号", z.maps["xhttp-opts"]?["alpn"] == "h2,http/1.1", "\(z.maps["xhttp-opts"] ?? [:])")
} else {
    out("FAIL 0 缩进代理 ZeroIndentSmux 被丢弃"); failures += 1
}
if let wg = auditProfile.proxies.first(where: { $0.name == "BlockWG" }) {
    let list = wg.mapLists["peers"] ?? []
    check("块式 peers 解析出两项", list.count == 2, "\(list)")
    check("块式 peer 子列表 allowed-ips/reserved 保留", list.first?["allowed-ips"] == "0.0.0.0/0,::/0" && list.first?["reserved"] == "1,2,3", "\(list.first ?? [:])")
    check("块式 amnezia-wg-option 进 maps", wg.maps["amnezia-wg-option"]?["header-protection-key"] == "HPK", "\(wg.maps)")
} else {
    out("FAIL 解析不出 BlockWG"); failures += 1
}
if let fa = auditProfile.proxies.first(where: { $0.name == "FlowArrays" }) {
    check("flow h2-opts.host 数组保留", fa.maps["h2-opts"]?["host"] == "a.com,b.com", "\(fa.maps["h2-opts"] ?? [:])")
    check("flow http-opts.path/headers.Host 数组保留", fa.maps["http-opts"]?["path"] == "/p1,/p2" && fa.maps["http-opts"]?["headers.Host"] == "h1.com,h2.com", "\(fa.maps["http-opts"] ?? [:])")
    check("flow 代理 peers mapList 及子数组保留", fa.mapLists["peers"]?.first?["allowed-ips"] == "10.0.0.0/8" && fa.mapLists["peers"]?.first?["reserved"] == "4,5,6", "\(fa.mapLists)")
} else {
    out("FAIL 解析不出 FlowArrays"); failures += 1
}
if let ag = auditProfile.proxyGroups.first(where: { $0.name == "AutoG" }) {
    check("0 缩进 proxy-group interval/timeout 生效", ag.interval == 120 && ag.timeout == 3, "interval=\(ag.interval) timeout=\(ag.timeout)")
} else {
    out("FAIL 0 缩进策略组 AutoG 被丢弃"); failures += 1
}
check("0 缩进 IPv6 规则不截断 rules 段", auditProfile.rules.count == 2 && auditProfile.rules[0] == "IP-CIDR6,2001:db8::/32,DIRECT", "\(auditProfile.rules)")

// MARK: - 重复名：解析保留两项，但 Profile 显式报告
let dupText = """
proxies:
  - name: A
    type: ss
  - name: A
    type: ss
proxy-groups:
  - name: G
    type: select
    proxies: [A]
  - name: G
    type: select
    proxies: [A]
"""
let dup = ProfileYAML.parse(dupText)
check("重复代理名被识别", dup.duplicateProxyNames == ["A"], "\(dup.duplicateProxyNames)")
check("重复策略组名被识别", dup.duplicateGroupNames == ["G"], "\(dup.duplicateGroupNames)")

// MARK: - 结果

if failures > 0 {
    out("\n\(failures) 项失败")
    exit(1)
}
out("\n全部通过")
