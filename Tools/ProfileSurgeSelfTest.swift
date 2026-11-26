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
        check("FINAL 归一为 MATCH 且可被 ProfileRule 解析",
              p.rules.last == "MATCH,Smart" && ProfileRule.parse("FINAL,Smart,dns-failed")?.kind == .match)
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

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
