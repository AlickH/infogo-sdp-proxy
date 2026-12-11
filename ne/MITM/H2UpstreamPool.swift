import Foundation

/// MITM 上游 HTTP/2 连接池：按（origin, 出口策略, TLS 校验参数）复用
/// `HTTP2Client`，引用计数归零后延迟关闭。
///
/// 一条 h2 连接可以并发承载多条请求，所以池的价值不是「并发复用」，
/// 而是**连续请求**不再重复 TCP+TLS 握手。h2 分支在拨号之前先查池；
/// 命中就直接跳过 dial/TLS。
actor H2UpstreamPool {
    static let shared = H2UpstreamPool()

    struct Key: Hashable, Sendable {
        let host: String
        let port: UInt16
        /// 解析后的出口策略；同一 origin 走不同出口不能共池。
        let policy: String
        let skipVerify: Bool
        /// 上游信任根 DER 的 base64 精确字符串（无自定义信任根时为空串）。
        let rootCAHash: String
    }

    private struct Entry {
        let client: HTTP2Client
        var refs: Int
        var idleTask: Task<Void, Never>?
    }

    private static let maxPoolEntries = 64
    private var entries: [Key: Entry] = [:]
    private var generations: [Key: Int] = [:]
    private let idleTimeout: TimeInterval

    init(idleTimeout: TimeInterval = 30) {
        self.idleTimeout = idleTimeout
    }

    /// 取一条连接。`make` 只在池里没有时调用；并发下可能有两个请求同时
    /// 发现没有并各建一条，`commit` 只保留先到的，后到的会被关闭。
    func acquire(_ key: Key,
                 make: @Sendable () async throws -> HTTP2Client)
        async throws -> (client: HTTP2Client,
                         release: @Sendable () -> Void) {
        if let client = await checkout(key) {
            return (client, releaseClosure(key, client))
        }
        let built = try await make()
        if let existing = await commit(key, built) {
            // 另一个请求先提交了：用它，扔掉自己刚建的。
            await existing.discard.close()
            return (existing.client, releaseClosure(key, existing.client))
        }
        return (built, releaseClosure(key, built))
    }

    /// 命中就返回；不命中返回 nil（不触发建连）。
    func checkoutIfPresent(_ key: Key)
        -> (client: HTTP2Client, release: @Sendable () -> Void)? {
        guard let client = checkout(key) else { return nil }
        return (client, releaseClosure(key, client))
    }

    private func releaseClosure(_ key: Key,
                                _ client: HTTP2Client) -> @Sendable () -> Void {
        { [weak self] in
            guard let self else { return }
            Task { await self.release(key, client) }
        }
    }

    private func checkout(_ key: Key) -> HTTP2Client? {
        guard var entry = entries[key] else { return nil }
        // 已失败的连接继续复用只会把请求送进死连接，摘除后按未命中处理。
        if entry.client.isFailed {
            removeEntry(key, entry)
            return nil
        }
        entry.refs += 1
        entry.idleTask?.cancel()
        entry.idleTask = nil
        entries[key] = entry
        return entry.client
    }

    /// 摘除条目并递增代际，使在途的旧空闲任务无法误关同 key 的后继条目。
    private func removeEntry(_ key: Key, _ entry: Entry) {
        entries.removeValue(forKey: key)
        generations[key] = (generations[key] ?? 0) + 1
        entry.idleTask?.cancel()
        entry.client.close()
    }

    /// 返回 nil 表示新连接被采用；非 nil 表示池里已有，调用方应关闭
    /// `discard` 并改用返回的 client。
    private func commit(_ key: Key, _ client: HTTP2Client)
        -> (client: HTTP2Client, discard: HTTP2Client)? {
        if var entry = entries[key] {
            if entry.client.isFailed {
                removeEntry(key, entry)
            } else {
                entry.refs += 1
                entry.idleTask?.cancel()
                entry.idleTask = nil
                entries[key] = entry
                return (entry.client, client)
            }
        }
        // 池满时优先淘汰一条空闲连接，防止长期持有过多上游 FD。
        if entries.count >= Self.maxPoolEntries,
           let idle = entries.first(where: { $0.value.refs == 0 }) {
            removeEntry(idle.key, idle.value)
        }
        entries[key] = Entry(client: client, refs: 1, idleTask: nil)
        return nil
    }

    private func release(_ key: Key, _ client: HTTP2Client) {
        // invalidate 后同 key 可能已有新条目，旧流的迟到 release 不得递减它的引用。
        guard var entry = entries[key], entry.client === client else { return }
        entry.refs = max(0, entry.refs - 1)
        if entry.refs == 0 {
            let generation = (generations[key] ?? 0) + 1
            generations[key] = generation
            let timeout = idleTimeout
            entry.idleTask = Task { [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                guard let self else { return }
                await self.closeIfIdle(key, generation: generation)
            }
        }
        entries[key] = entry
    }

    private func closeIfIdle(_ key: Key, generation: Int) {
        guard let entry = entries[key], entry.refs == 0,
              generations[key] == generation else { return }
        entries.removeValue(forKey: key)
        generations.removeValue(forKey: key)
        entry.idleTask?.cancel()
        entry.client.close()
    }

    /// 连接级失败时把整条连接从池里摘掉（其它请求会各自失败）。
    func invalidate(_ client: HTTP2Client) {
        guard let found = entries.first(where: { $0.value.client === client })
        else { return }
        removeEntry(found.key, found.value)
    }

    func closeAll() {
        for (_, entry) in entries {
            entry.idleTask?.cancel()
            entry.client.close()
        }
        entries.removeAll()
        generations.removeAll()
    }

    /// 测试用：当前池里的连接数。
    func count() -> Int { entries.count }
}
