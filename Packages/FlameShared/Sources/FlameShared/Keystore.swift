import Foundation

/// 密钥库条目类型，覆盖 MITM CA、OpenVPN/TLS 证书、私钥/SSH 密钥与通用口令。
public enum KeystoreKind: String, CaseIterable, Codable, Equatable, Hashable, Sendable {
    case mitmCA = "mitm-ca"
    case certificate = "certificate"
    case privateKey = "private-key"
    case secret = "secret"

    public var title: String {
        switch self {
        case .mitmCA: return "MITM CA"
        case .certificate: return "证书"
        case .privateKey: return "私钥"
        case .secret: return "通用密钥"
        }
    }

    public var symbol: String {
        switch self {
        case .mitmCA: return "checkmark.shield"
        case .certificate: return "doc.text.fill"
        case .privateKey: return "key.fill"
        case .secret: return "lock.fill"
        }
    }

    public var supportsPassphrase: Bool {
        self == .mitmCA || self == .privateKey
    }
}

/// 密钥保存位置：本机密钥库（Keychain）或当前配置文件（`[Keystore]` 段）。
public enum KeystoreStorage: String, CaseIterable, Codable, Equatable, Hashable, Sendable {
    case keystore = "keystore"
    case profile = "profile"

    public var title: String {
        switch self {
        case .keystore: return "密钥库"
        case .profile: return "配置文件"
        }
    }

    public var detail: String {
        switch self {
        case .keystore: return "仅保存在本机 Keychain，配置中只写 keystore: 引用"
        case .profile: return "保存在当前配置文件 [Keystore] 段，随配置与 iCloud 同步"
        }
    }
}

/// 密钥库单条记录。
public struct KeystoreItem: Codable, Equatable, Hashable, Identifiable, Sendable {
    public var name: String
    public var kind: KeystoreKind
    public var storage: KeystoreStorage
    public var value: String
    public var passphrase: String
    public var note: String
    public var updatedAt: Date

    public var id: String { "\(storage.rawValue):\(name)" }

    /// 供节点字段或 `[MITM]` 引用的占位符：`keystore:<name>`。
    public var reference: String { KeystoreReference.make(name) }

    public init(
        name: String,
        kind: KeystoreKind,
        storage: KeystoreStorage = .keystore,
        value: String,
        passphrase: String = "",
        note: String = "",
        updatedAt: Date = Date()
    ) {
        self.name = name
        self.kind = kind
        self.storage = storage
        self.value = value
        self.passphrase = passphrase
        self.note = note
        self.updatedAt = updatedAt
    }

    /// 卡片展示用的脱敏内容摘要（不暴露私钥明文）。
    public var contentSummary: String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "空内容" }
        var parts: [String] = []
        if kind == .mitmCA {
            let approxBytes = (trimmed.count * 3) / 4
            parts.append(String(format: "PKCS#12 · %.1f KB", Double(max(approxBytes, 100)) / 1024.0))
        } else if trimmed.contains("BEGIN CERTIFICATE") {
            parts.append("X.509 PEM 证书")
        } else if trimmed.contains("BEGIN OPENSSH PRIVATE KEY") {
            parts.append("OpenSSH 私钥")
        } else if trimmed.contains("OpenVPN Static key") {
            parts.append("OpenVPN 静态密钥")
        } else if trimmed.contains("PRIVATE KEY") {
            parts.append("PEM 私钥")
        } else {
            parts.append("\(trimmed.count) 字符")
        }
        if !passphrase.isEmpty {
            parts.append("含口令")
        }
        return parts.joined(separator: " · ")
    }
}

/// `keystore:<名称>` 引用语法解析与构造。
public enum KeystoreReference {
    public static let prefix = "keystore:"

    public static func make(_ name: String) -> String {
        "\(prefix)\(name.trimmingCharacters(in: .whitespacesAndNewlines))"
    }

    public static func parseName(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.lowercased().hasPrefix(prefix) else { return nil }
        let name = String(trimmed.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? nil : name
    }

    public static func isReference(_ raw: String) -> Bool {
        parseName(raw) != nil
    }
}

/// 将配置里的 `keystore:<名称>` 引用展开为实际密钥内容，供运行时下发给 NE。
public enum KeystoreResolver {
    public static func resolve(profile: Profile, localItems: [KeystoreItem]) -> Profile {
        var lookup: [String: KeystoreItem] = [:]
        // 本机 Keychain 密钥库优先作为兜底，配置文件内 `[Keystore]` 同名条目可覆盖。
        for item in localItems {
            lookup[item.name.lowercased()] = item
        }
        for item in profile.keystoreItems {
            lookup[item.name.lowercased()] = item
        }
        guard !lookup.isEmpty else { return profile }

        var resolved = profile
        for idx in resolved.proxies.indices {
            var proxy = resolved.proxies[idx]
            for (k, v) in proxy.fields {
                if let refName = KeystoreReference.parseName(v),
                   let item = lookup[refName.lowercased()] {
                    proxy.fields[k] = item.value
                    // SSH 私钥引用若条目自带口令且节点未显式填口令，自动补全。
                    if k == "private-key", !item.passphrase.isEmpty,
                       (proxy.fields["private-key-passphrase"] ?? "").isEmpty {
                        proxy.fields["private-key-passphrase"] = item.passphrase
                    }
                }
            }
            for (mapName, subMap) in proxy.maps {
                var updatedMap = subMap
                var changed = false
                for (sk, sv) in subMap {
                    if let refName = KeystoreReference.parseName(sv),
                       let item = lookup[refName.lowercased()] {
                        updatedMap[sk] = item.value
                        changed = true
                    }
                }
                if changed {
                    proxy.maps[mapName] = updatedMap
                }
            }
            resolved.proxies[idx] = proxy
        }

        if let refName = KeystoreReference.parseName(resolved.mitm.caP12),
           let item = lookup[refName.lowercased()] {
            resolved.mitm.caP12 = item.value
            if resolved.mitm.caPassphrase.isEmpty, !item.passphrase.isEmpty {
                resolved.mitm.caPassphrase = item.passphrase
            }
        }
        return resolved
    }
}

/// 从本地文件导入为一条或多条 `KeystoreItem`（支持 `.p12`/`.pfx`、`.ovpn`、`.pem`/`.crt`/`.key`、SSH 私钥等）。
public enum KeystoreFileImporter {
    public static func importFile(
        data: Data,
        fileName: String,
        storage: KeystoreStorage = .keystore
    ) -> [KeystoreItem] {
        let url = URL(fileURLWithPath: fileName)
        let ext = url.pathExtension.lowercased()
        let stem = url.deletingPathExtension().lastPathComponent
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let baseName = stem.isEmpty ? "imported-key" : stem

        if ext == "p12" || ext == "pfx" {
            let b64 = data.base64EncodedString()
            return [KeystoreItem(
                name: baseName,
                kind: .mitmCA,
                storage: storage,
                value: b64,
                note: "从 \(fileName) 导入"
            )]
        }

        guard let text = String(data: data, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
            !text.isEmpty else {
            return []
        }

        // `.ovpn` 文件可一次性提取内联的 ca / cert / key / tls-crypt / tls-auth / tls-crypt-v2
        if ext == "ovpn" || OVPNConfigParser.looksLikeOVPN(text),
           let fields = OVPNConfigParser.parse(text) {
            var items: [KeystoreItem] = []
            let mapping: [(key: String, suffix: String, kind: KeystoreKind, desc: String)] = [
                ("ca", "ca", .certificate, "OpenVPN CA 证书"),
                ("cert", "cert", .certificate, "OpenVPN 客户端证书"),
                ("key", "key", .privateKey, "OpenVPN 客户端私钥"),
                ("tls-crypt", "tls-crypt", .privateKey, "OpenVPN tls-crypt 密钥"),
                ("tls-auth", "tls-auth", .privateKey, "OpenVPN tls-auth 密钥"),
                ("tls-crypt-v2", "tls-crypt-v2", .privateKey, "OpenVPN tls-crypt-v2 密钥"),
            ]
            for entry in mapping {
                if let val = fields[entry.key], !val.isEmpty {
                    items.append(KeystoreItem(
                        name: "\(baseName)-\(entry.suffix)",
                        kind: entry.kind,
                        storage: storage,
                        value: val,
                        note: "\(entry.desc)（来自 \(fileName)）"
                    ))
                }
            }
            if !items.isEmpty { return items }
        }

        let kind = inferKind(text: text, ext: ext, fileName: fileName)
        return [KeystoreItem(
            name: baseName,
            kind: kind,
            storage: storage,
            value: text,
            note: "从 \(fileName) 导入"
        )]
    }

    private static func inferKind(text: String, ext: String, fileName: String) -> KeystoreKind {
        let upper = text.uppercased()
        if upper.contains("PRIVATE KEY") || upper.contains("OPENVPN STATIC KEY")
            || ext == "key" || fileName.lowercased().hasPrefix("id_") {
            return .privateKey
        }
        if upper.contains("BEGIN CERTIFICATE") || ["crt", "cer", "pem", "pub"].contains(ext) {
            return .certificate
        }
        return .secret
    }
}
