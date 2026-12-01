import Foundation

/// Surge `.conf` 解析、序列化往返与 Clash YAML 自动探测自检。
@main
struct ProfileSurgeSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool,
                              _ detail: @autoclosure () -> String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }

    static func main() {
        print("ProfileSurgeSelfTest")

        let surgeConf = """
        # 示例 Surge 配置
        [General]
        dns-server = system, 223.5.5.5, https://dns.alidns.com/dns-query
        encrypted-dns-server = tls://1.1.1.1, https://1.1.1.1/dns-query
        skip-proxy = 127.0.0.1, 192.168.0.0/16, *.local

        [Proxy]
        DirectAlias = direct
        HK-SS = ss, hk.example.com, 8388, encrypt-method=aes-256-gcm, password=secret, udp-relay=true
        JP-VMess = vmess, jp.example.com, 443, username=11111111-2222-3333-4444-555555555555, tls=true, ws=true, ws-path=/ws, ws-headers="Host:cdn.example.com|X-Test:1"
        US-HTTP = http, us.example.com, 8080, alice, p@ss
        Office-WG = wireguard, section-name = WGOffice

        [WireGuard WGOffice]
        private-key = PRIVKEY_BASE64
        self-ip = 10.0.0.3/32
        dns-server = 10.0.0.1
        mtu = 1420
        peer = (public-key = PUBKEY_1, allowed-ips = "10.0.0.0/24", endpoint = 1.2.3.4:51820, keepalive = 25)

        [Proxy Group]
        Smart = smart, HK-SS, JP-VMess, policy-priority="HK:0.8;JP:1.1", prefer-asn=true, tolerance=50
        All = select, DIRECT, include-all-proxies=true
        Sub = url-test, policy-path=https://sub.example.com/list, update-interval=1800, policy-regex-filter="HK|JP"

        [Rule]
        DOMAIN-SUFFIX,google.com,Smart
        DEST-PORT,443,Smart
        AND,((DOMAIN-SUFFIX,example.org),(PROTOCOL,TCP)),All
        FINAL,Smart,dns-failed

        [Sub-Rule corp]
        DOMAIN-SUFFIX,corp.local,Office-WG

        [MITM]
        enable = true
        h2 = false
        skip-server-cert-verify = true
        auto-quic-block = true
        hostname = %APPEND% *.example.com, -api.example.com

        [URL Rewrite]
        ^https://a\\.com/old https://b.com/new 302
        ^https://ads\\.example\\.com/ _ reject
        """

        // 1. 自动格式探测
        check("识别 Surge .conf 格式", ProfileCodec.detectFormat(surgeConf) == .surge)
        check("识别 Clash YAML 格式", ProfileCodec.detectFormat("proxies:\n  - name: a\nrules:\n  - MATCH,DIRECT\n") == .yaml)

        // 2. [General]
        let p = ProfileCodec.parse(surgeConf)
        check("标记存在 [General]", p.general.hasGeneralSection)
        check("过滤 system 保留明文 DNS", p.general.dnsServers == ["223.5.5.5"], "\(p.general.dnsServers)")
        check("提取加密 DNS", p.general.encryptedDNSServers.contains("https://dns.alidns.com/dns-query")
              && p.general.encryptedDNSServers.contains("tls://1.1.1.1"))
        check("解析 skip-proxy", p.general.skipProxy == ["127.0.0.1", "192.168.0.0/16", "*.local"])

        // 2.1 全量新增 [General] 键、%APPEND%/%INSERT%、[Host] 解析与往返
        let fullGeneralAndHost = """
        [General]
        loglevel = WARNING
        dns-server = %APPEND% 114.114.114.114
        dns-server = %INSERT% 9.9.9.9, 223.5.5.5
        skip-proxy = %APPEND% 10.0.0.0/8
        skip-proxy = %INSERT% localhost, *.internal
        http-listen = 0.0.0.0:6152
        socks5-listen = 127.0.0.1:6153
        allow-wifi-access = true
        tun-excluded-routes = %APPEND% 192.168.0.0/16, 10.0.0.0/8
        tun-excluded-routes = %INSERT% 172.16.0.0/12
        proxy-test-url = http://cp.cloudflare.com/generate_204
        internet-test-url = http://connectivitycheck.platform.hicloud.com/generate_204
        test-timeout = 3
        geoip-maxmind-url = https://geoip.example.com/Country.mmdb
        read-etc-hosts = true
        exclude-simple-hostnames = false
        udp-policy-not-supported-behaviour = direct
        hijack-dns = *:53, 8.8.8.8:53
        wifi-assist = true
        all-hybrid = false
        compatibility-mode = 1
        hide-vpn-icon = true
        allow-hotspot-access = true
        dhcp-server = false
        ipv6 = true
        ipv6-vif = auto

        [Host]
        example.com = 1.2.3.4
        multi.test = 1.1.1.1, 2.2.2.2
        *.local.test = 10.0.0.2
        alias.com = server:223.5.5.5
        v6.example.com = 2001:db8::1

        [Proxy]
        HK = ss, 1.2.3.4, 8388, encrypt-method=aes-256-gcm, password=secret

        [Proxy Group]
        Auto = url-test, HK
        CustomTimeout = url-test, HK, timeout=8

        [Rule]
        FINAL,Auto
        """
        let full = ProfileCodec.parse(fullGeneralAndHost)
        check("loglevel 归一化为 warning", full.general.logLevel == "warning")
        check("dns-server %INSERT% 插入到列表头部",
              full.general.dnsServers == ["9.9.9.9", "223.5.5.5", "114.114.114.114"],
              "\(full.general.dnsServers)")
        check("skip-proxy %INSERT% 插入到列表头部",
              full.general.skipProxy == ["localhost", "*.internal", "10.0.0.0/8"],
              "\(full.general.skipProxy)")
        check("http-listen 与 socks5-listen 解析正确",
              full.general.httpListen == "0.0.0.0:6152" && full.general.socks5Listen == "127.0.0.1:6153")
        check("allow-wifi-access 解析正确", full.general.allowWiFiAccess == true)
        check("tun-excluded-routes 支持 %INSERT%/%APPEND%",
              full.general.tunExcludedRoutes == ["172.16.0.0/12", "192.168.0.0/16", "10.0.0.0/8"],
              "\(full.general.tunExcludedRoutes)")
        check("测速与 GeoIP URL 解析正确",
              full.general.proxyTestURL == "http://cp.cloudflare.com/generate_204"
              && full.general.internetTestURL == "http://connectivitycheck.platform.hicloud.com/generate_204"
              && full.general.testTimeout == 3
              && full.general.geoipMaxmindURL == "https://geoip.example.com/Country.mmdb")
        check("DNS/Hosts/分流选项解析正确",
              full.general.readEtcHosts == true
              && full.general.excludeSimpleHostnames == false
              && full.general.udpPolicyNotSupportedBehaviour == "DIRECT"
              && full.general.hijackDNS == ["*:53", "8.8.8.8:53"])
        check("[Host] 解析全部 5 条并保留顺序",
              full.hosts == [
                  Profile.HostEntry(host: "example.com", value: "1.2.3.4"),
                  Profile.HostEntry(host: "multi.test", value: "1.1.1.1, 2.2.2.2"),
                  Profile.HostEntry(host: "*.local.test", value: "10.0.0.2"),
                  Profile.HostEntry(host: "alias.com", value: "server:223.5.5.5"),
                  Profile.HostEntry(host: "v6.example.com", value: "2001:db8::1"),
              ], "\(full.hosts)")
        check("策略组显式 timeout 与缺省 timeout 区分正确",
              full.proxyGroups.first { $0.name == "Auto" }?.hasExplicitTimeout == false
              && full.proxyGroups.first { $0.name == "CustomTimeout" }?.hasExplicitTimeout == true
              && full.proxyGroups.first { $0.name == "CustomTimeout" }?.timeout == 8)

        let fullRoundTrip = ProfileCodec.parse(ProfileCodec.serialize(full, format: .surge))
        check("全量 [General] 与 [Host] 往返序列化无损",
              fullRoundTrip.general == full.general && fullRoundTrip.hosts == full.hosts)

        // 2.2 边界值：未声明键保持 nil/空，非法端口/CIDR/URL/枚举被安全过滤
        let boundaryConf = """
        [General]
        http-listen = 127.0.0.1:0
        socks5-listen = 127.0.0.1:70000
        allow-wifi-access = maybe
        tun-excluded-routes = 10.0.0.0/33, 999.1.1.1/24, not-a-cidr, fc00::/7, 10.10.0.0/16
        proxy-test-url = ftp://invalid.example.com
        internet-test-url = not_a_url
        test-timeout = 0
        geoip-maxmind-url = /local/path.mmdb
        udp-policy-not-supported-behaviour = DROP
        hijack-dns = bad:53, *:0, *:70000, 1.1.1.1:53
        loglevel = trace

        [Proxy]
        HK = ss, 1.2.3.4, 8388, encrypt-method=aes-256-gcm, password=secret

        [Rule]
        FINAL,DIRECT
        """
        let boundary = ProfileCodec.parse(boundaryConf)
        check("非法 http-listen / socks5-listen 保持 nil",
              boundary.general.httpListen == nil && boundary.general.socks5Listen == nil)
        check("非法 allow-wifi-access 保持 nil", boundary.general.allowWiFiAccess == nil)
        check("tun-excluded-routes 过滤非法 CIDR 仅留合法 IPv4 CIDR",
              boundary.general.tunExcludedRoutes == ["10.10.0.0/16"],
              "\(boundary.general.tunExcludedRoutes)")
        check("非法 URL 与非正 test-timeout 保持 nil",
              boundary.general.proxyTestURL == nil
              && boundary.general.internetTestURL == nil
              && boundary.general.testTimeout == nil
              && boundary.general.geoipMaxmindURL == nil)
        check("非法 udp-behaviour / loglevel 保持 nil 且过滤非法 hijack-dns",
              boundary.general.udpPolicyNotSupportedBehaviour == nil
              && boundary.general.logLevel == nil
              && boundary.general.hijackDNS == ["1.1.1.1:53"],
              "\(boundary.general.hijackDNS)")
        check("未声明的可选键不会覆盖成默认值",
              boundary.general.readEtcHosts == nil
              && boundary.general.excludeSimpleHostnames == nil
              && boundary.hosts.isEmpty)

        // 3. [Proxy] & [WireGuard]
        check("跳过 direct 内置别名，保留 4 个真实节点", p.proxies.count == 4, "\(p.proxies.map(\.name))")
        let ss = p.proxies.first { $0.name == "HK-SS" }
        check("SS 映射 encrypt-method → cipher & udp-relay → udp",
              ss?.type == "ss" && ss?.fields["server"] == "hk.example.com"
              && ss?.fields["port"] == "8388" && ss?.fields["cipher"] == "aes-256-gcm"
              && ss?.fields["udp"] == "true")
        let vmess = p.proxies.first { $0.name == "JP-VMess" }
        check("VMess 映射 username → uuid & ws-opts",
              vmess?.fields["uuid"] == "11111111-2222-3333-4444-555555555555"
              && vmess?.fields["network"] == "ws"
              && vmess?.maps["ws-opts"]?["headers.Host"] == "cdn.example.com")
        let http = p.proxies.first { $0.name == "US-HTTP" }
        check("HTTP 支持 5 段位置参数",
              http?.fields["username"] == "alice" && http?.fields["password"] == "p@ss")
        let wg = p.proxies.first { $0.name == "Office-WG" }
        check("WireGuard 关联段落合并成功",
              wg?.type == "wireguard"
              && wg?.fields["privateKey"] == "PRIVKEY_BASE64"
              && wg?.fields["address"] == "10.0.0.3/32"
              && wg?.fields["peerPublicKey"] == "PUBKEY_1"
              && wg?.fields["allowedIPs"] == "10.0.0.0/24"
              && wg?.fields["endpoint"] == "1.2.3.4:51820")

        // 4. [Proxy Group]
        let smart = p.proxyGroups.first { $0.name == "Smart" }
        check("Smart 组扩展字段完整解析",
              smart?.type == "smart" && smart?.proxies == ["HK-SS", "JP-VMess"]
              && smart?.policyPriority == "HK:0.8;JP:1.1"
              && smart?.preferASN == true && smart?.tolerance == 50)
        let all = p.proxyGroups.first { $0.name == "All" }
        check("include-all-proxies 自动展开全部节点",
              all?.proxies.contains("HK-SS") == true && all?.proxies.contains("Office-WG") == true)
        let sub = p.proxyGroups.first { $0.name == "Sub" }
        check("policy-path 生成 proxyProvider 并挂到 use",
              sub?.use.count == 1 && p.proxyProviders[sub?.use[0] ?? ""]?.url == "https://sub.example.com/list"
              && p.proxyProviders[sub?.use[0] ?? ""]?.interval == 1800)

        // 5. [Rule] & [Sub-Rule]
        // `FINAL` 归一成 `MATCH`，但策略之后的参数（这里是 `dns-failed`）
        // 必须保留：它决定回落时是否用 DNS 失败标记，丢了就是改行为。
        check("FINAL 归一为 MATCH 且保留后续参数",
              p.rules.last == "MATCH,Smart,dns-failed"
              && ProfileRule.parse("FINAL,Smart,dns-failed")?.kind == .match)
        check("DEST-PORT 归一为 PORT",
              ProfileRule.parse("DEST-PORT,443,Smart")?.kind == .port)
        check("Sub-Rule 解析正确", p.subRules["corp"] == ["DOMAIN-SUFFIX,corp.local,Office-WG"])

        // 6. [MITM] & [URL Rewrite]
        check("MITM 字段完整解析",
              p.mitm.hasMITMSection && p.mitm.enabled == true && p.mitm.h2 == false
              && p.mitm.skipServerCertVerify == true && p.mitm.autoQUICBlock == true
              && p.mitm.hostnames == ["*.example.com", "-api.example.com"])
        check("URL Rewrite 解析正确",
              p.urlRewrites.count == 2 && p.urlRewrites[0].mode == "302"
              && p.urlRewrites[1].mode == "reject")

        // 7. 序列化往返一致性
        let serialized = ProfileCodec.serialize(p, format: .surge)
        check("序列化输出识别为 Surge 格式", ProfileCodec.detectFormat(serialized) == .surge)
        let roundTrip = ProfileCodec.parse(serialized)
        check("往返后节点数一致", roundTrip.proxies.count == p.proxies.count)
        check("往返后 WireGuard 字段无损",
              roundTrip.proxies.first { $0.name == "Office-WG" }?.fields["peerPublicKey"] == "PUBKEY_1")
        check("往返后 Smart 组参数无损",
              roundTrip.proxyGroups.first { $0.name == "Smart" } == smart)
        check("往返后 MITM & General 无损",
              roundTrip.mitm == p.mitm && roundTrip.general == p.general
              && roundTrip.urlRewrites == p.urlRewrites)

        // MARK: 保真度回归
        //
        // 下面几项来自实测：拿一份真实 Surge 配置做 serialize(parse(x))，
        // 发现这些内容会静默丢失。丢失的多是证书与改写规则，用户很难自己
        // 发现，所以逐项钉住。
        let fidelity = """
        [Proxy Group]
        US = select, include-other-group="XSUS, VLESS"
        XSUS = smart, policy-path=https://a.example.com/sub

        [Rule]
        FINAL,HOME,dns-failed

        [Header Rewrite]
        http-request ^https?://.*\\.zhihu\\.com/ header-replace User-Agent "my-agent/1.0"

        [MITM]
        hostname = *.example.com
        hostname-disabled = *.skip.com
        tcp-connection = true
        ca-passphrase = PASS
        ca-p12 = MIIKPAIBAzCC
        """
        let f = ProfileSurge.parse(fidelity)
        let fr = ProfileSurge.parse(ProfileSurge.serialize(f))

        check("Header Rewrite 往返无损",
              fr.headerRewrites == f.headerRewrites && !f.headerRewrites.isEmpty,
              "headerRewrites=\(f.headerRewrites)")
        check("MITM 证书与排除名单往返无损",
              fr.mitm.caP12 == "MIIKPAIBAzCC" && fr.mitm.caPassphrase == "PASS"
              && fr.mitm.disabledHostnames == ["*.skip.com"]
              && fr.mitm.tcpConnection == true,
              "mitm=\(fr.mitm)")
        check("include-other-group 保留为组引用而非展开成 use",
              fr.proxyGroups.first { $0.name == "US" }?.includeOtherGroups == ["XSUS", "VLESS"]
              && fr.proxyGroups.first { $0.name == "US" }?.use.isEmpty == true,
              "US=\(String(describing: fr.proxyGroups.first { $0.name == "US" }))")
        check("FINAL 的 dns-failed 参数不被丢弃",
              fr.rules.contains("MATCH,HOME,dns-failed"), "rules=\(fr.rules)")
        var bareWG = Profile()
        bareWG.proxies = [Profile.Proxy(name: "WG", type: "wireguard", fields: [:])]
        check("WireGuard 无参数时不生成空段",
              !ProfileSurge.serialize(bareWG).contains("[WireGuard"),
              "输出里不该出现空的 [WireGuard] 段")

        // MARK: SUBSCRIBED-CONFIG
        //
        // 这一行是「远端订阅」的唯一标记：有它就该按周期拉取、且不允许手改；
        // 本地导入的配置没有它。参数沿用 Surge `#!MANAGED-CONFIG` 的写法，
        // 导入时两种标记都认，写出去只用我们自己的。
        let managedSrc = """
        #!SUBSCRIBED-CONFIG https://sub.example.com/a.conf interval=3600 strict=true

        [Proxy]
        HK = ss, 1.2.3.4, 8388, encrypt-method=aes-256-gcm, password=x

        [Rule]
        FINAL,DIRECT
        """
        let mp = ProfileSurge.parse(managedSrc)
        check("SUBSCRIBED-CONFIG 解析出地址/周期/strict",
              mp.managed?.url == "https://sub.example.com/a.conf"
              && mp.managed?.interval == 3600 && mp.managed?.strict == true,
              "managed=\(String(describing: mp.managed))")
        check("带订阅标记的文本判为 Surge 格式",
              ProfileCodec.detectFormat(managedSrc) == .surge)
        let mRound = ProfileSurge.parse(ProfileSurge.serialize(mp))
        check("SUBSCRIBED-CONFIG 往返一致", mRound.managed == mp.managed)
        check("本地配置不写订阅标记",
              !ProfileSurge.serialize(Profile()).contains("SUBSCRIBED-CONFIG")
              && !ProfileSurge.serialize(Profile()).contains("MANAGED-CONFIG"))
        // 机场给的 Surge 托管配置带旧标记，导入时要能认出来是订阅。
        let legacy = ProfileSurge.parse("""
        #!MANAGED-CONFIG https://legacy.example.com/a.conf interval=60
        [Rule]
        FINAL,DIRECT
        """)
        check("导入时兼容 Surge 的 MANAGED-CONFIG 标记",
              legacy.managed?.url == "https://legacy.example.com/a.conf"
              && legacy.managed?.interval == 60 && legacy.managed?.strict == false,
              "managed=\(String(describing: legacy.managed))")
        check("旧标记写出时归一为 SUBSCRIBED-CONFIG",
              ProfileSurge.serialize(legacy).hasPrefix("#!SUBSCRIBED-CONFIG"))

        // MARK: Clash → Surge 的引用展开
        //
        // Clash 把订阅源和规则集声明成独立表（`proxy-providers` /
        // `rule-providers`），规则和组里只写名字。Surge 没有这两张表：
        // 订阅挂在组的 `policy-path` 上，规则集直接写 URL。名字不换成
        // URL 的话，到了 Surge 侧就是个解析不了的名字，整条失效——
        // 实测订阅的 8 个规则集、4 个节点订阅全丢。
        // 解析器只认块式写法，流式 `{...}` 不支持，因此这里用块式。
        let clash = """
        proxies:
          - name: HK
            type: ss
            server: 1.2.3.4
            port: 8388
            cipher: aes-256-gcm
            password: x
        proxy-groups:
          - name: PROXY
            type: url-test
            use: [sub-a, sub-b]
        proxy-providers:
          sub-a:
            type: http
            url: "https://a.example.com/sub"
            interval: 3600
          sub-b:
            type: http
            url: "https://b.example.com/sub"
            interval: 3600
        rule-providers:
          myAI:
            type: http
            behavior: classical
            url: "https://r.example.com/myAI.yaml"
            interval: 86400
        rules:
          - RULE-SET,myAI,PROXY
          - MATCH,PROXY
        """
        let cp = ProfileCodec.parse(clash)
        let cOut = ProfileCodec.serialize(cp, format: .surge)
        check("规则集名字展开为 URL",
              cOut.contains("RULE-SET,https://r.example.com/myAI.yaml,PROXY"),
              cOut)
        // URL 不含需要转义的字符时不会被加引号，因此只比对 URL 本身。
        check("多订阅源拆成子组并保留链接",
              cOut.contains("policy-path=https://a.example.com/sub")
              && cOut.contains("policy-path=https://b.example.com/sub")
              && cOut.contains("include-other-group="),
              cOut)
        let cBack = ProfileSurge.parse(cOut)
        check("展开后仍能解析回订阅与规则集",
              cBack.proxyProviders.count == 2
              && cBack.rules.contains { $0.contains("myAI.yaml") },
              "providers=\(cBack.proxyProviders.count) rules=\(cBack.rules)")

        // MARK: 新增 [General] 字段
        //
        // 这些键以前只解析不保存（或压根没解析），导入再导出就没了。
        // 内容不影响运行引擎，但配置是人写的，转换一次少一段谁都会以为
        // 程序坏了——先把保真度补上，引擎用不用是另一件事。
        let generalExtra = """
        [General]
        ipv6 = true
        ipv6-vif = auto
        allow-hotspot-access = true
        udp-priority = false
        use-local-host-item-for-proxy = true
        always-real-ip = *.corp.com, 10.0.0.0/8
        wifi-assist = true
        all-hybrid = false
        force-http-engine-hosts = api.example.com
        always-raw-tcp-hosts = game.example.com

        [Rule]
        FINAL,DIRECT
        """
        let ge = ProfileSurge.parse(generalExtra)
        let geOut = ProfileSurge.serialize(ge)
        let geBack = ProfileSurge.parse(geOut)
        check("[General] 新增字段往返无损",
              geBack.general == ge.general,
              "二次解析=\(geBack.general)")
        check("ipv6-vif 归一化：off → disabled，非法值丢弃",
              Profile.GeneralSettings.normalizeIPv6VIF("off") == "disabled"
              && Profile.GeneralSettings.normalizeIPv6VIF("AUTO") == "auto"
              && Profile.GeneralSettings.normalizeIPv6VIF("bogus") == nil)

        // MARK: Clash 监听设置映射
        //
        // Clash 的 port / mixed-port / socks-port / allow-lan / authentication
        // 与 Surge 的 http-listen / socks5-listen / allow-wifi-access 是同一组
        // 设置。之前顶层标量键整段被跳过，转成自有样式后这几项就没了。
        let clashListen = """
        port: 7890
        socks-port: 7891
        allow-lan: true
        authentication:
          - "alick:secret"
        proxies:
          - name: A
            type: ss
            server: 1.1.1.1
            port: 8388
            cipher: aes-256-gcm
            password: x
        rules:
          - MATCH,DIRECT
        """
        let cl = ProfileCodec.parse(clashListen)
        check("Clash 端口映射到 http-listen / socks5-listen",
              cl.general.httpListen == "0.0.0.0:7890"
              && cl.general.socks5Listen == "0.0.0.0:7891",
              "http=\(String(describing: cl.general.httpListen)) socks=\(String(describing: cl.general.socks5Listen))")
        check("Clash allow-lan 映射到 allow-wifi-access",
              cl.general.allowWiFiAccess == true)
        check("Clash authentication 拆成用户名与密码",
              cl.general.localProxyUser == "alick"
              && cl.general.localProxyPassword == "secret",
              "user=\(cl.general.localProxyUser) pass=\(cl.general.localProxyPassword)")
        let clOut = ProfileCodec.serialize(cl, format: .surge)
        check("转换后 http-listen 带密码且不含用户名",
              clOut.contains("http-listen = secret@0.0.0.0:7890"),
              clOut.components(separatedBy: "\n\n").first ?? "")

        // MARK: base64 分享链接订阅
        //
        // 机场按 UA 返回不同格式：同一个链接用浏览器 UA 取是 base64 节点列表，
        // 用 clash.meta 取才是 YAML。这种内容以前完全解析不出来。
        let links = """
        hysteria2://uuid-1@h.example.com:20601?sni=h.example.com&insecure=1#美·洛杉矶
        vless://uuid-2@v.example.com:443?security=reality&pbk=PUBKEY&sid=ab&flow=xtls-rprx-vision&fp=chrome#日本·东京
        trojan://pass@t.example.com:443?sni=t.example.com#新加坡
        ss://YWVzLTI1Ni1nY206cGFzcw==@s.example.com:8388#香港
        剩余流量：100 GB
        """
        let encoded = Data(links.utf8).base64EncodedString()
        check("识别 base64 分享链接订阅",
              ProfileCodec.detectFormat(encoded) == .shareLinks)
        let sl = ProfileCodec.parse(encoded)
        check("分享链接解析出各协议节点",
              sl.proxies.count == 4
              && sl.proxies.contains { $0.type == "hysteria2" && $0.fields["sni"] == "h.example.com" }
              && sl.proxies.contains { $0.type == "vless" && $0.fields["reality-public-key"] == "PUBKEY" }
              && sl.proxies.contains { $0.type == "trojan" }
              && sl.proxies.contains { $0.type == "ss" && $0.fields["cipher"] == "aes-256-gcm" },
              "proxies=\(sl.proxies.map { $0.type })")
        check("分享链接订阅排除机场信息节点",
              !sl.proxies.contains { $0.name.contains("剩余流量") },
              "names=\(sl.proxies.map(\.name))")
        check("分享链接订阅自动建 select + url-test 组",
              sl.proxyGroups.count == 2
              && sl.proxyGroups.contains { $0.name == "Proxy" && $0.type == "select" }
              && sl.proxyGroups.contains { $0.name == "Auto" && $0.type == "url-test" }
              && sl.proxyGroups.first { $0.name == "Auto" }?.proxies.count == sl.proxies.count,
              "groups=\(sl.proxyGroups.map { ($0.name, $0.type, $0.proxies.count) })")
        check("分享链接订阅的兜底规则指向自动组",
              sl.rules == ["MATCH,Auto"], "\(sl.rules)")
        let slOut = ProfileCodec.serialize(sl, format: .surge)
        check("分享链接转成自有样式后可再解析",
              ProfileCodec.detectFormat(slOut) == .surge
              && ProfileSurge.parse(slOut).proxies.count == 4
              && ProfileSurge.parse(slOut).proxyGroups.count == 2,
              slOut)

        // MARK: 扩展（Addon）的合并语义
        //
        // 行为已经定死：节点/组按名字整条替换，规则只做追加 + 整行去重。
        // 这三条是用户能直接观察到的，写进断言免得以后被"优化"掉。
        var base = Profile()
        base.proxies = [Profile.Proxy(name: "A", type: "ss", fields: ["server": "1.1.1.1"]),
                        Profile.Proxy(name: "B", type: "ss", fields: ["server": "2.2.2.2"])]
        var baseGroup = Profile.ProxyGroup(name: "HOME", type: "select")
        baseGroup.proxies = ["A", "B"]
        base.proxyGroups = [baseGroup]
        base.rules = ["DOMAIN-SUFFIX,google.com,DIRECT", "MATCH,HOME"]

        var addon = Profile()
        addon.proxies = [Profile.Proxy(name: "A", type: "ss", fields: ["server": "9.9.9.9"]),
                         Profile.Proxy(name: "C", type: "ss", fields: ["server": "3.3.3.3"])]
        var addonGroup = Profile.ProxyGroup(name: "HOME", type: "select")
        addonGroup.proxies = ["C"]
        addon.proxyGroups = [addonGroup]
        addon.rules = ["DOMAIN-SUFFIX,google.com,PROXY"]

        let merged = base.merging(addon: addon)
        check("同名节点整条替换、不同名追加",
              merged.profile.proxies.first { $0.name == "A" }?.fields["server"] == "9.9.9.9"
              && merged.profile.proxies.contains { $0.name == "B" }
              && merged.profile.proxies.contains { $0.name == "C" },
              "\(merged.profile.proxies.map(\.name))")
        check("同名策略组整组替换（成员不合并）",
              merged.profile.proxyGroups.first { $0.name == "HOME" }?.proxies == ["C"],
              "\(String(describing: merged.profile.proxyGroups.first { $0.name == "HOME" }))")
        check("规则追加在前的扩展规则 + 整行去重，同名不同策略并存",
              merged.profile.rules == ["DOMAIN-SUFFIX,google.com,PROXY",
                                       "DOMAIN-SUFFIX,google.com,DIRECT",
                                       "MATCH,HOME"],
              "\(merged.profile.rules)")

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
