import Foundation
import FlameShared

/// Surge `[General]` 与 `[Host]` 运行时行为独立自检（`HostsResolver` / `read-etc-hosts` /
/// `exclude-simple-hostnames` / `udp-policy-not-supported-behaviour` / `hijack-dns` / `Diag.Level`）。
@main
struct SurgeRuntimeSelfTest {
    nonisolated(unsafe) private static var passed = 0
    nonisolated(unsafe) private static var failed = 0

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
        print("SurgeRuntimeSelfTest")

        // 1. [Host] + read-etc-hosts (mtime 缓存)
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("surge-runtime-selftest-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let hostsURL = tmpDir.appendingPathComponent("hosts")
        let initialHosts = """
        # test hosts file
        127.0.0.1 localhost
        10.20.30.40 intranet.corp nas # inline comment
        10.20.30.41 example.com
        ::1 ip6-localhost
        """
        try? initialHosts.write(to: hostsURL, atomically: true, encoding: .utf8)

        let resolver = HostsResolver(etcHostsPath: hostsURL.path)
        resolver.configure(entries: [
            ("example.com", "1.2.3.4"),
            ("multi.test", "1.1.1.1, 2.2.2.2"),
            ("*.local.test", "10.0.0.2"),
            ("alias.com", "server:223.5.5.5"),
            ("sys.com", "server:system"),
            ("v6.example.com", "2001:db8::1"),
        ], readEtcHosts: false)

        check("[Host] 精确匹配优先于 /etc/hosts",
              resolver.lookup("EXAMPLE.COM") == .ipv4(["1.2.3.4"]))
        check("[Host] 多 IP 映射",
              resolver.lookup("multi.test") == .ipv4(["1.1.1.1", "2.2.2.2"]))
        check("[Host] 通配符匹配",
              resolver.lookup("printer.local.test") == .ipv4(["10.0.0.2"]))
        check("[Host] server: 指定上游",
              resolver.lookup("alias.com") == .upstream("223.5.5.5"))
        check("[Host] server:system 与 IPv6 安全忽略",
              resolver.lookup("sys.com") == .none && resolver.lookup("v6.example.com") == .none)
        check("read-etc-hosts=false 时不读取 /etc/hosts",
              resolver.lookup("intranet.corp") == .none && resolver.etcHostsReloadCount == 0)

        resolver.configure(entries: [
            ("example.com", "1.2.3.4"),
        ], readEtcHosts: true)
        check("read-etc-hosts=true 时命中 /etc/hosts 并去掉行内注释",
              resolver.lookup("intranet.corp") == .ipv4(["10.20.30.40"])
              && resolver.lookup("nas") == .ipv4(["10.20.30.40"])
              && resolver.etcHostsReloadCount == 1)
        check("[Host] 仍优先于 /etc/hosts",
              resolver.lookup("example.com") == .ipv4(["1.2.3.4"]))
        _ = resolver.lookup("nas")
        _ = resolver.lookup("localhost")
        check("重复查询命中 mtime 缓存（不重读磁盘）",
              resolver.etcHostsReloadCount == 1, "reloads=\(resolver.etcHostsReloadCount)")

        // 更新文件并推进 mtime 触发重读
        let updatedHosts = """
        10.20.30.99 intranet.corp
        """
        try? updatedHosts.write(to: hostsURL, atomically: true, encoding: .utf8)
        let futureDate = Date().addingTimeInterval(2)
        try? FileManager.default.setAttributes([.modificationDate: futureDate], ofItemAtPath: hostsURL.path)
        check("/etc/hosts 变更后自动失效缓存并重读",
              resolver.lookup("intranet.corp") == .ipv4(["10.20.30.99"])
              && resolver.etcHostsReloadCount == 2,
              "reloads=\(resolver.etcHostsReloadCount)")

        // 2. exclude-simple-hostnames
        check("单标签主机名识别为 simple hostname",
              Profile.GeneralSettings.isSimpleHostname("localhost")
              && Profile.GeneralSettings.isSimpleHostname("nas01")
              && Profile.GeneralSettings.isSimpleHostname("my-mac")
              && Profile.GeneralSettings.isSimpleHostname("printer."))
        check("含点域名、IP、空串不误判为 simple hostname",
              !Profile.GeneralSettings.isSimpleHostname("example.com")
              && !Profile.GeneralSettings.isSimpleHostname("a.local")
              && !Profile.GeneralSettings.isSimpleHostname("127.0.0.1")
              && !Profile.GeneralSettings.isSimpleHostname("::1")
              && !Profile.GeneralSettings.isSimpleHostname("[::1]")
              && !Profile.GeneralSettings.isSimpleHostname("")
              && !Profile.GeneralSettings.isSimpleHostname("."))

        // 3. udp-policy-not-supported-behaviour
        check("UDPNotSupportedBehaviour 解析",
              UDPNotSupportedBehaviour.parse("DIRECT") == .direct
              && UDPNotSupportedBehaviour.parse("reject") == .reject
              && UDPNotSupportedBehaviour.parse("unknown") == nil)

        // 4. hijack-dns
        let hijackSpecific = HijackDNSFilter(entries: ["8.8.8.8:53", "1.1.1.1"])
        var addr8888 = in_addr()
        var addr9999 = in_addr()
        _ = inet_pton(AF_INET, "8.8.8.8", &addr8888)
        _ = inet_pton(AF_INET, "9.9.9.9", &addr9999)
        check("hijack-dns 精确匹配目标 IP:53",
              hijackSpecific.shouldHijack(dst: addr8888.s_addr, port: 53)
              && !hijackSpecific.shouldHijack(dst: addr8888.s_addr, port: 5353)
              && !hijackSpecific.shouldHijack(dst: addr9999.s_addr, port: 53))
        let hijackWildcard = HijackDNSFilter(entries: ["*:53"])
        check("hijack-dns *:53 通配端口匹配",
              hijackWildcard.shouldHijack(dst: addr9999.s_addr, port: 53)
              && !hijackWildcard.shouldHijack(dst: addr9999.s_addr, port: 443))

        // 5. Diag loglevel 过滤
        final class LogCollector: @unchecked Sendable {
            private let lock = NSLock()
            var items: [(String, String)] = []
            func append(_ tag: String, _ msg: String) {
                lock.lock(); items.append((tag, msg)); lock.unlock()
            }
            func snapshot() -> [(String, String)] {
                lock.lock(); defer { lock.unlock() }
                return items
            }
        }
        let collector = LogCollector()
        Diag.sink = { tag, msg in collector.append(tag, msg) }
        Diag.setLogLevel("warning")
        Diag.log("pump", "调试采样包")
        Diag.log("dns", "常规解析")
        Diag.log("dns", "警告：超时")
        Diag.log("proxy", "连接失败")
        Diag.sink = nil
        Diag.setLogLevel(nil)
        let captured = collector.snapshot()
        check("loglevel=warning 过滤 verbose/info 并保留 warning/error",
              captured.count == 2
              && captured[0].1 == "警告：超时"
              && captured[1].1 == "连接失败",
              "\(captured)")
        check("loglevel 重置为 nil 时恢复默认级别", Diag.currentLogLevel == Diag.defaultLevel)

        // 6. SurgeRuntimeConfig.resolve
        var p = Profile()
        p.general.proxyTestURL = "http://cp.cloudflare.com/generate_204"
        p.general.testTimeout = 4
        p.general.readEtcHosts = true
        p.general.excludeSimpleHostnames = true
        p.general.udpPolicyNotSupportedBehaviour = "DIRECT"
        p.general.hijackDNS = ["*:53"]
        p.general.logLevel = "notify"
        p.hosts = [Profile.HostEntry(host: "a.test", value: "1.2.3.4")]

        let fromProfile = SurgeRuntimeConfig.resolve(cfg: [:], profile: p)
        check("SurgeRuntimeConfig 无 cfg 时从 profile 回退",
              fromProfile.proxyTestURL == "http://cp.cloudflare.com/generate_204"
              && fromProfile.testTimeout == 4
              && fromProfile.readEtcHosts == true
              && fromProfile.excludeSimpleHostnames == true
              && fromProfile.udpPolicyNotSupportedBehaviour == .direct
              && fromProfile.hijackDNS == ["*:53"]
              && fromProfile.logLevel == "notify"
              && fromProfile.hosts == p.hosts)

        let fromCfg = SurgeRuntimeConfig.resolve(cfg: [
            "surgeRuntime": [
                "proxyTestURL": "http://example.com/204",
                "testTimeout": 7,
                "readEtcHosts": false,
                "excludeSimpleHostnames": false,
                "udpPolicyNotSupportedBehaviour": "REJECT",
                "hijackDNS": ["8.8.8.8:53"],
                "logLevel": "error",
                "hosts": [["host": "b.test", "value": "5.6.7.8"]],
            ] as [String: Any],
        ], profile: p)
        check("SurgeRuntimeConfig 优先读取 ne-config.json surgeRuntime",
              fromCfg.proxyTestURL == "http://example.com/204"
              && fromCfg.testTimeout == 7
              && fromCfg.readEtcHosts == false
              && fromCfg.excludeSimpleHostnames == false
              && fromCfg.udpPolicyNotSupportedBehaviour == .reject
              && fromCfg.hijackDNS == ["8.8.8.8:53"]
              && fromCfg.logLevel == "error"
              && fromCfg.hosts == [Profile.HostEntry(host: "b.test", value: "5.6.7.8")])

        // 7. [General] 平台作用域解析、无损序列化与运行态过滤
        let scopedConf = """
        [General]
        loglevel = info
        dns-server = 223.5.5.5
        #!platform=macos
        set-system-socks-proxy = true
        #!platform=ios
        allow-hotspot-access = true
        wifi-assist = true
        all-hybrid = true
        proxy-test-url = http://ios-only.example.com/204
        #!platform=all
        test-timeout = 6
        """
        let parsedScoped = ProfileSurge.parse(scopedConf)
        check("[General] 解析保留跨端字段原值",
              parsedScoped.general.logLevel == "info"
              && parsedScoped.general.setSystemSocksProxy == true
              && parsedScoped.general.allowHotspotAccess == true
              && parsedScoped.general.wifiAssist == true
              && parsedScoped.general.allHybrid == true
              && parsedScoped.general.proxyTestURL == "http://ios-only.example.com/204"
              && parsedScoped.general.testTimeout == 6)
        check("[General] 内置与显式平台归属判断",
              parsedScoped.general.platformScope(for: "allow-hotspot-access") == .iOS
              && parsedScoped.general.platformScope(for: "wifi-assist") == .iOS
              && parsedScoped.general.platformScope(for: "all-hybrid") == .iOS
              && parsedScoped.general.platformScope(for: "set-system-socks-proxy") == .macOS
              && parsedScoped.general.platformScope(for: "proxy-test-url") == .iOS
              && parsedScoped.general.platformScope(for: "test-timeout") == .all
              && parsedScoped.general.shouldIgnore(key: "allow-hotspot-access", on: .macOS)
              && !parsedScoped.general.shouldIgnore(key: "set-system-socks-proxy", on: .macOS)
              && parsedScoped.general.shouldIgnore(key: "set-system-socks-proxy", on: .iOS))

        let macFiltered = parsedScoped.general.filtered(for: .macOS)
        let iosFiltered = parsedScoped.general.filtered(for: .iOS)
        check("[General] macOS 过滤忽略 iOS 项并保留 macOS/全平台项",
              macFiltered.allowHotspotAccess == nil
              && macFiltered.wifiAssist == nil
              && macFiltered.allHybrid == nil
              && macFiltered.proxyTestURL == nil
              && macFiltered.setSystemSocksProxy == true
              && macFiltered.testTimeout == 6)
        check("[General] iOS 过滤忽略 macOS 项并保留 iOS/全平台项",
              iosFiltered.setSystemSocksProxy == nil
              && iosFiltered.allowHotspotAccess == true
              && iosFiltered.wifiAssist == true
              && iosFiltered.allHybrid == true
              && iosFiltered.proxyTestURL == "http://ios-only.example.com/204"
              && iosFiltered.testTimeout == 6)

        let serializedScoped = ProfileSurge.serialize(parsedScoped)
        let reparsedScoped = ProfileSurge.parse(serializedScoped)
        check("[General] 平台作用域序列化分组与无损往返",
              serializedScoped.contains("#!platform=macos")
              && serializedScoped.contains("#!platform=ios")
              && reparsedScoped.general == parsedScoped.general,
              serializedScoped)

        let runtimeFromScoped = SurgeRuntimeConfig.resolve(cfg: [:], profile: parsedScoped)
        check("SurgeRuntimeConfig 自动按当前平台忽略非本平台配置项",
              runtimeFromScoped.proxyTestURL == nil && runtimeFromScoped.testTimeout == 6)

        // 8. [MITM] 多行 ca-p12 解析与无损往返
        let multilineMITMConf = """
        [MITM]
        h2 = true
        ca-passphrase = 82C82DA1
        ca-p12 =
        MIIKPAIBAzCCCgYGCSqGSIb3DQEHAaCCCfcEggnz
        MIIJ7zCCBF8GCSqGSIb3DQEHBqCCBF==
        hostname = *.example.com
        """
        let parsedMITM = ProfileSurge.parse(multilineMITMConf)
        check("[MITM] 多行 ca-p12 无损拼接解析且不吞后续字段",
              parsedMITM.mitm.caPassphrase == "82C82DA1"
              && parsedMITM.mitm.caP12 == "MIIKPAIBAzCCCgYGCSqGSIb3DQEHAaCCCfcEggnzMIIJ7zCCBF8GCSqGSIb3DQEHBqCCBF=="
              && parsedMITM.mitm.hostnames == ["*.example.com"]
              && parsedMITM.mitm.h2 == true,
              "caP12=\(parsedMITM.mitm.caP12) hosts=\(String(describing: parsedMITM.mitm.hostnames))")
        let reparsedMITM = ProfileSurge.parse(ProfileSurge.serialize(parsedMITM))
        check("[MITM] 序列化不写出 ca-p12 与口令",
              reparsedMITM.mitm.caP12.isEmpty && reparsedMITM.mitm.caPassphrase.isEmpty
              && reparsedMITM.mitm.hostnames == ["*.example.com"])

        // 9. [General] takeover-mode 解析、往返与 Surge compatibility-mode 兼容映射
        let compat3 = ProfileSurge.parse("[General]\ncompatibility-mode = 3\n")
        let compat0 = ProfileSurge.parse("[General]\ncompatibility-mode = 0\n")
        let compat4 = ProfileSurge.parse("[General]\ncompatibility-mode = 4\n")
        let compat1 = ProfileSurge.parse("[General]\ncompatibility-mode = 1\n")
        let compat2 = ProfileSurge.parse("[General]\ncompatibility-mode = 2\n")
        let compat5 = ProfileSurge.parse("[General]\ncompatibility-mode = 5\n")
        check("[General] Surge compatibility-mode 0-5 映射到 takeoverMode",
              compat0.general.takeoverMode == "full"
              && compat3.general.takeoverMode == "full"
              && compat5.general.takeoverMode == "full"
              && compat1.general.takeoverMode == "proxyFirst"
              && compat2.general.takeoverMode == "proxyFirst"
              && compat4.general.takeoverMode == "proxyFirst")

        let explicitTakeover = ProfileSurge.parse("""
        [General]
        compatibility-mode = 1
        takeover-mode = proxyFirst
        """)
        let explicitTakeoverFirst = ProfileSurge.parse("""
        [General]
        takeover-mode = full
        compatibility-mode = 5
        """)
        check("[General] 显式 takeover-mode 优先于 compatibility-mode",
              explicitTakeover.general.takeoverMode == "proxyFirst"
              && explicitTakeoverFirst.general.takeoverMode == "full")

        let serializedTakeover = ProfileSurge.serialize(explicitTakeover)
        let reparsedTakeover = ProfileSurge.parse(serializedTakeover)
        check("[General] takeover-mode 序列化往返无损",
              serializedTakeover.contains("takeover-mode = proxyFirst")
              && reparsedTakeover.general.takeoverMode == "proxyFirst",
              serializedTakeover)

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
