import Foundation
import Network

/// Tailscale 官方控制面客户端（`controlplane.tailscale.com`）。
///
/// 完整实现 `ts2021` 协议栈：
/// 1. `GET /key?v=<capver>` 拉取控制面 Noise 公钥
/// 2. `POST /ts2021` (`Upgrade: tailscale-control-protocol`, `X-Tailscale-Handshake`) 建立 Noise_IK 加密流
/// 3. 在 Noise 流上运行轻量 HTTP/2 多路复用（`PRI * HTTP/2.0` + Literal HPACK POST），完成：
///    - `/machine/register`（支持 `AuthKey` 预授权与交互式 SSO `AuthURL`）
///    - `/machine/map` 长连接流式接收 4 字节小端长度分帧的 `MapResponse`（增量更新 Peers / DERPMap / DNS / SelfIPs）
final class TSControlClient: @unchecked Sendable {
    struct Config: Sendable {
        var controlURL: String = "https://controlplane.tailscale.com"
        var hostname: String = ""
        var authKey: String = ""
        var ephemeral: Bool = false
        var routableIPs: [String] = []
    }

    struct NetMapSnapshot: Codable, Sendable {
        var selfIPs: [String] = []
        var tailnet: String = ""
        var derpMap: TSControlTypes.DERPMap?
        var dnsConfig: TSControlTypes.DNSConfig?
        var packetFilter: [TSControlTypes.FilterRule]? = nil
        var peers: [Int64: TSControlTypes.NodeInfo] = [:]
        var selfNode: TSControlTypes.NodeInfo?
    }

    enum Event: Sendable {
        case stateChanged(String) // Starting / NeedsLogin / Running / Stopped
        case authURL(String)
        case netMapUpdated(NetMapSnapshot)
        case error(String)
        case popBrowserURL(String)
    }

    private let stateStore: TSStateStore
    private let queue = DispatchQueue(label: "com.alick.flame.ts.control", qos: .userInitiated)
    private let lock = NSLock()

    private var config: Config
    private var endpoints: [String] = []
    private var preferredDERP: Int = 0
    private var running = false
    private var eventHandler: (@Sendable (Event) -> Void)?

    // 控制面长连接与 HTTP/2 状态
    private var conn: ManagedNWConnection?
    private var noiseSession: TSNoiseSession?
    private var pendingHandshake: TSNoiseSession.PendingHandshake?
    private var rawRxBuffer = Data()
    private var httpUpgraded = false
    private var earlyPayloadChecked = false
    private var currentHost = ""
    private var h2RxBuffer = Data()
    private var nextStreamID: UInt32 = 1
    private var streamBodies: [UInt32: Data] = [:]
    private var streamCompletions: [UInt32: @Sendable (Result<Data, Error>) -> Void] = [:]
    private var mapStreamID: UInt32?
    private var mapFrameBuffer = Data()

    private var netMap = NetMapSnapshot()
    private var backendState = "Stopped"
    /// NodeKeyExpired 静默轮换的连续尝试次数，授权成功后清零，上限 2 次
    /// （官方 regen 后仍过期直接报错；这里回落 NeedsLogin 给用户兜底）。
    private var nodeKeyRotationAttempts = 0
    private var lastAuthURL = ""
    /// Map 流会话续传状态（对齐 tailcfg.MapSessionHandle/MapSessionSeq）。
    private var mapSessionHandle: String?
    private var mapSessionSeq: Int64?
    private var lastPingURL = ""
    private var lastPopBrowserURL = ""
    // TKA 同步状态（对齐官方 LocalBackend.tkaSyncIfNeeded 的输入/输出）：
    // lastTKAInfo 为最近一次 MapResponse.TKAInfo；同步未完成时挂起最新一份
    // MapResponse，同步成功后补应用（避免用未验证的 netmap 先行上线）。
    private var lastTKAInfo: TSControlTypes.TKAInfo?
    private var tkaSyncInFlight = false
    private var pendingTKAMapResponse: TSControlTypes.MapResponse?
    private var tkaVerifiedPeerCache: [String: Bool] = [:]
    private var registerInFlight = false
    private var reconnectAttempt = 0
    private var retryAfterDelay: TimeInterval? = nil
    /// 每次 scheduleReconnect/stop/start 递增；asyncAfter 回调只认当前代次，
    /// 避免并发失败路径重复拉起连接、stop 后的旧定时器在再次 start 时复活。
    private var reconnectGeneration: UInt64 = 0

    init(stateStore: TSStateStore, config: Config) {
        self.stateStore = stateStore
        self.config = config
    }

    deinit { stop() }

    func updateConfig(_ newConfig: Config, triggerMapRefresh: Bool = true) {
        lock.lock()
        self.config = newConfig
        let active = running && noiseSession != nil
        lock.unlock()
        if active && triggerMapRefresh {
            queue.async { [weak self] in self?.sendMapUpdate() }
        }
    }

    func updateEndpoints(_ eps: [String], preferredDERP: Int) {
        lock.lock()
        let changed = (self.endpoints != eps || self.preferredDERP != preferredDERP)
        self.endpoints = eps
        self.preferredDERP = preferredDERP
        let active = running && noiseSession != nil
        lock.unlock()
        if changed && active {
            queue.async { [weak self] in self?.sendMapUpdate() }
        }
    }

    func start(onEvent: @escaping @Sendable (Event) -> Void) {
        TSMetrics.register()
        let cachedMap: NetMapSnapshot? = stateStore.isLoggedIn ? stateStore.loadNetMapCache() : nil
        lock.lock()
        eventHandler = onEvent
        running = true
        reconnectAttempt = 0
        reconnectGeneration &+= 1
        retryAfterDelay = nil
        if let cachedMap, !cachedMap.selfIPs.isEmpty {
            netMap = cachedMap
            backendState = "Running"
        } else {
            backendState = "Starting"
        }
        let initialState = backendState
        lock.unlock()
        emit(.stateChanged(initialState))
        if let cachedMap, !cachedMap.selfIPs.isEmpty {
            Diag.log("ts", "命中本地 NetMap 缓存: peers=\(cachedMap.peers.count) selfIPs=\(cachedMap.selfIPs.joined(separator: ","))")
            emit(.netMapUpdated(cachedMap))
        }
        queue.async { [weak self] in self?.connectControlPlane() }
    }

    func requestInteractiveLogin() {
        queue.async { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let hasSession = (self.noiseSession != nil)
            let cachedURL = self.lastAuthURL
            let isRunning = self.running
            let inFlight = self.registerInFlight
            self.lock.unlock()
            if !cachedURL.isEmpty {
                self.emit(.stateChanged("NeedsLogin"))
                self.emit(.authURL(cachedURL))
                return
            }
            if hasSession {
                if !inFlight {
                    self.sendRegister(interactive: true, followupURL: nil)
                }
            } else if isRunning {
                self.connectControlPlane()
            }
        }
    }

    func logout() {
        let oldNodePub = stateStore.nodePublicString
        // 轮换本地 nodeKey 并清除登录状态，确保下次登录必须重新 SSO 授权（支持切换账号）
        stateStore.clearLogin()

        lock.lock()
        let c = conn
        let session = noiseSession
        let oldMapSID = mapStreamID
        mapStreamID = nil
        mapFrameBuffer.removeAll()
        lastAuthURL = ""
        mapSessionHandle = nil
        mapSessionSeq = nil
        lastTKAInfo = nil
        tkaSyncInFlight = false
        pendingTKAMapResponse = nil
        tkaVerifiedPeerCache.removeAll()
        lastPingURL = ""
        lastPopBrowserURL = ""
        registerInFlight = false
        backendState = "NeedsLogin"
        netMap = NetMapSnapshot()
        lock.unlock()

        // 通知控制面注销旧 nodeKey 并关闭旧 map 流（尽力而为，不阻塞本地切换）
        if let c, let session {
            queue.async { [weak self] in
                guard let self else { return }
                if let sid = oldMapSID {
                    let cancelCode = Data([0x00, 0x00, 0x00, 0x08]) // HTTP/2 CANCEL
                    self.sendOverNoise(self.makeH2Frame(type: 0x03, flags: 0x00, streamID: sid, payload: cancelCode), conn: c, session: session)
                }
                let reqObj = TSControlTypes.RegisterRequest(
                    NodeKey: oldNodePub,
                    Auth: nil,
                    Hostinfo: self.makeHostinfo(),
                    Followup: nil,
                    Expiry: "1970-01-01T00:02:03Z",
                    Ephemeral: false
                )
                if let body = try? JSONEncoder().encode(reqObj) {
                    self.postH2JSON(path: "/machine/register", body: body, conn: c, session: session) { _ in }
                }
            }
        }
        emit(.stateChanged("NeedsLogin"))
    }

    func stop() {
        lock.lock()
        running = false
        reconnectGeneration &+= 1
        let c = conn; conn = nil
        noiseSession = nil
        pendingHandshake = nil
        mapStreamID = nil
        let cbs = streamCompletions
        streamCompletions.removeAll()
        streamBodies.removeAll()
        backendState = "Stopped"
        lock.unlock()
        c?.close()
        for (_, cb) in cbs {
            cb(.failure(WGError.invalidConfig("TSControlClient 已停止")))
        }
        emit(.stateChanged("Stopped"))
    }

    // MARK: - 1. 拉取控制面公钥并建立 ts2021 Noise 连接

    private func connectControlPlane() {
        lock.lock()
        guard running else { lock.unlock(); return }
        let baseURL = config.controlURL.isEmpty ? "https://controlplane.tailscale.com" : config.controlURL
        lock.unlock()

        guard let url = URL(string: "\(baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/")))/key?v=\(TSControlTypes.capabilityVersion)"),
              let host = url.host else {
            emit(.error("controlURL 非法: \(baseURL)"))
            return
        }
        let port = UInt16(url.port ?? (url.scheme?.lowercased() == "http" ? 80 : 443))
        let useTLS = (url.scheme?.lowercased() != "http")

        var req = URLRequest(url: url, timeoutInterval: 15)
        req.httpMethod = "GET"
        URLSession.shared.dataTask(with: req) { [weak self] data, _, err in
            guard let self else { return }
            if let err {
                self.scheduleReconnect(reason: "拉取控制面公钥失败: \(err.localizedDescription)")
                return
            }
            guard let data,
                  let keyResp = try? JSONDecoder().decode(TSControlTypes.ServerPublicKeyResponse.self, from: data),
                  let pubHex = keyResp.noisePublicKeyHex,
                  let controlPub = WGCrypto.data(fromHex: pubHex),
                  controlPub.count == 32 else {
                self.scheduleReconnect(reason: "解析控制面公钥失败")
                return
            }
            self.queue.async {
                self.openNoiseChannel(host: host, port: port, useTLS: useTLS, controlPublicKey: controlPub)
            }
        }.resume()
    }

    private func openNoiseChannel(host: String, port: UInt16, useTLS: Bool, controlPublicKey: Data) {
        lock.lock()
        guard running else { lock.unlock(); return }
        lock.unlock()

        let init101: Data
        let pending: TSNoiseSession.PendingHandshake
        do {
            (init101, pending) = try TSNoiseSession.createInitiation(
                machineKey: stateStore.machineKey,
                controlPublicKey: controlPublicKey,
                protocolVersion: UInt16(TSControlTypes.capabilityVersion)
            )
        } catch {
            scheduleReconnect(reason: "构造 ts2021 握手失败: \(error.localizedDescription)")
            return
        }

        let params: NWParameters
        if useTLS {
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, host)
            params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        } else {
            params = NWParameters.tcp
        }
        let c = ManagedNWConnection(
            to: .hostPort(host: .init(host), port: .init(rawValue: port) ?? .https),
            using: params
        )
        lock.lock()
        let previous = self.conn
        self.conn = c
        self.pendingHandshake = pending
        self.noiseSession = nil
        self.rawRxBuffer.removeAll()
        self.h2RxBuffer.removeAll()
        self.httpUpgraded = false
        self.earlyPayloadChecked = false
        self.currentHost = host
        self.registerInFlight = false
        self.nextStreamID = 1
        self.mapStreamID = nil
        self.mapFrameBuffer.removeAll()
        lock.unlock()
        previous?.close()

        c.stateUpdateHandler = { [weak self, weak c] state in
            guard let self, let c, self.isCurrentConnection(c) else { return }
            switch state {
            case .ready:
                let hsB64 = init101.base64EncodedString()
                let lines = [
                    "POST /ts2021 HTTP/1.1",
                    "Host: \(host)",
                    "Upgrade: tailscale-control-protocol",
                    "Connection: upgrade",
                    "X-Tailscale-Handshake: \(hsB64)",
                    "Content-Length: 0",
                    "", ""
                ]
                let req = lines.joined(separator: "\r\n")
                c.send(content: Data(req.utf8), completion: .contentProcessed { [weak self, weak c] err in
                    if let err {
                        guard let self, let c, self.isCurrentConnection(c) else { return }
                        self.scheduleReconnect(reason: "ts2021 发送升级头失败: \(err.localizedDescription)")
                    }
                })
                self.receiveRawLoop(c)
            case .failed(let err):
                self.scheduleReconnect(reason: "ts2021 连接失败: \(err.localizedDescription)")
            case .cancelled:
                self.scheduleReconnect(reason: "ts2021 连接被取消")
            default:
                break
            }
        }
        c.start(queue: queue)
    }

    private func isCurrentConnection(_ c: ManagedNWConnection) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return running && conn === c
    }

    private func receiveRawLoop(_ c: ManagedNWConnection) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self, weak c] data, _, isComplete, err in
            guard let self, let c, self.isCurrentConnection(c) else { return }
            if let data, !data.isEmpty {
                self.handleRawBytes(data, conn: c)
            }
            if let err {
                guard self.isCurrentConnection(c) else { return }
                self.scheduleReconnect(reason: "ts2021 读取错误: \(err.localizedDescription)")
                return
            }
            if isComplete {
                self.scheduleReconnect(reason: "ts2021 连接被远端关闭")
                return
            }
            if self.isCurrentConnection(c) { self.receiveRawLoop(c) }
        }
    }

    private func handleRawBytes(_ data: Data, conn c: ManagedNWConnection) {
        rawRxBuffer.append(data)

        // Step A: 解析 HTTP 101 Switching Protocols
        if !httpUpgraded {
            let sep = Data("\r\n\r\n".utf8)
            guard let range = rawRxBuffer.range(of: sep) else { return }
            let hdrText = String(data: rawRxBuffer[rawRxBuffer.startIndex..<range.lowerBound], encoding: .utf8) ?? ""
            guard hdrText.contains("101") else {
                scheduleReconnect(reason: "ts2021 HTTP Upgrade 被拒: \(hdrText.prefix(80))")
                return
            }
            rawRxBuffer.removeSubrange(rawRxBuffer.startIndex..<range.upperBound)
            httpUpgraded = true
        }

        // Step B: 解析 51 字节 Noise Response 并完成握手
        if noiseSession == nil {
            guard rawRxBuffer.count >= 3 else { return }
            let base = rawRxBuffer.startIndex
            let len = (Int(rawRxBuffer[base + 1]) << 8) | Int(rawRxBuffer[base + 2])
            let total = 3 + len
            guard rawRxBuffer.count >= total else { return }
            let respFrame = Data(rawRxBuffer[base..<(base + total)])
            rawRxBuffer.removeFirst(total)
            guard let pending = pendingHandshake else { return }
            do {
                let session = try TSNoiseSession.completeHandshake(responseFrame: respFrame, pending: pending)
                self.noiseSession = session
                self.pendingHandshake = nil
                self.startHTTP2AndRegister(conn: c, session: session)
            } catch {
                scheduleReconnect(reason: "ts2021 Noise 握手失败: \(error.localizedDescription)")
                return
            }
        }

        // Step C: 解密 Noise 记录帧并交给 HTTP/2 解帧器
        guard let session = noiseSession, !rawRxBuffer.isEmpty else { return }
        let chunk = rawRxBuffer
        rawRxBuffer.removeAll(keepingCapacity: true)
        do {
            let plain = try session.feedAndOpenRecords(chunk)
            if !plain.isEmpty {
                handleH2Bytes(plain, conn: c, session: session)
            }
        } catch {
            scheduleReconnect(reason: "ts2021 Noise 解密失败: \(error.localizedDescription)")
        }
    }

    // MARK: - 2. 轻量 HTTP/2 over Noise + /machine/register & /machine/map

    private func startHTTP2AndRegister(conn c: ManagedNWConnection, session: TSNoiseSession) {
        // 发送 HTTP/2 Client Preface + 空 SETTINGS 帧
        var preface = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        preface.append(makeH2Frame(type: 0x04, flags: 0x00, streamID: 0, payload: Data()))
        sendOverNoise(preface, conn: c, session: session)
        sendRegister(interactive: false, followupURL: nil)
    }

    private static func cleanMacOSVersion() -> String {
        var size = 0
        if sysctlbyname("kern.osproductversion", nil, &size, nil, 0) == 0, size > 1 {
            var buf = [CChar](repeating: 0, count: size)
            if sysctlbyname("kern.osproductversion", &buf, &size, nil, 0) == 0 {
                let s = String(cString: buf).trimmingCharacters(in: .whitespacesAndNewlines)
                if !s.isEmpty { return s }
            }
        }
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
    }

    private static func flameIPNVersion() -> String {
        let info = Bundle.main.infoDictionary
        let shortVer = (info?["CFBundleShortVersionString"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "2.0.0"
        let buildVer = (info?["CFBundleVersion"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "200"
        return "1.106.4-Flame-macOS-\(shortVer)-\(buildVer)"
    }

    private func makeHostinfo() -> TSControlTypes.Hostinfo {
        lock.lock()
        let cfg = config
        let derp = preferredDERP
        lock.unlock()
        let name = cfg.hostname.isEmpty ? (Host.current().localizedName ?? "macOS") : cfg.hostname
        return TSControlTypes.Hostinfo(
            IPNVersion: Self.flameIPNVersion(),
            Hostname: name,
            OS: "macOS",
            OSVersion: Self.cleanMacOSVersion(),
            GoArch: "arm64",
            RoutableIPs: cfg.routableIPs.isEmpty ? nil : cfg.routableIPs,
            Services: nil,
            NetInfo: TSControlTypes.NetInfo(PreferredDERP: derp > 0 ? derp : nil, HaveV6: true, UDP: true)
        )
    }

    private func sendRegister(interactive: Bool, followupURL: String? = nil,
                              resignSignature: Data? = nil, oldNodeKey: String? = nil) {
        lock.lock()
        if registerInFlight {
            lock.unlock()
            return
        }
        let cfg = config
        let c = conn
        let session = noiseSession
        guard let c, let session else {
            lock.unlock()
            return
        }
        registerInFlight = true
        let reqNodePub = stateStore.nodePublicString
        lock.unlock()

        let auth = cfg.authKey.isEmpty ? nil : TSControlTypes.RegisterAuth(AuthKey: cfg.authKey)
        let reqObj = TSControlTypes.RegisterRequest(
            NodeKey: reqNodePub,
            Auth: auth,
            Hostinfo: makeHostinfo(),
            Followup: followupURL,
            Expiry: nil,
            Ephemeral: cfg.ephemeral,
            OldNodeKey: oldNodeKey,
            NLKey: stateStore.networkLockPublicString,
            NodeKeySignature: resignSignature?.base64EncodedString()
        )
        guard let body = try? JSONEncoder().encode(reqObj) else {
            lock.lock(); registerInFlight = false; lock.unlock()
            return
        }

        postH2JSON(path: "/machine/register", body: body, conn: c, session: session) { [weak self] result in
            guard let self else { return }
            self.lock.lock()
            self.registerInFlight = false
            let keyStillMatches = (self.stateStore.nodePublicString == reqNodePub)
            self.lock.unlock()
            guard keyStillMatches else { return }

            switch result {
            case .failure(let err):
                self.scheduleReconnect(reason: "/machine/register 失败: \(err.localizedDescription)")
            case .success(let respData):
                guard let resp = try? JSONDecoder().decode(TSControlTypes.RegisterResponse.self, from: respData) else {
                    self.scheduleReconnect(reason: "/machine/register JSON 解析失败")
                    return
                }
                if let errMsg = resp.Error, !errMsg.isEmpty {
                    self.emit(.error(errMsg))
                    return
                }
                // 对齐官方 doLogin：NodeKeySignature 非空即要求轮换 nodeKey
                // 并以 NL 私钥重签旧签名后重新注册（mustRegen 分支），
                // 优先于 NodeKeyExpired 处理。
                if let nksB64 = resp.NodeKeySignature, !nksB64.isEmpty {
                    self.handleRegisterNodeKeySignature(nksB64: nksB64, authorizedNodePub: reqNodePub)
                    return
                }
                if resp.NodeKeyExpired == true {
                    self.lock.lock()
                    let attempts = self.nodeKeyRotationAttempts
                    self.nodeKeyRotationAttempts += 1
                    self.lock.unlock()
                    if attempts < 2 {
                        // 与官方 controlclient 一致：node key 过期只轮换重注册，
                        // machine key 才是持久身份，不需要重新走浏览器 SSO。
                        Diag.log("ts", "NodeKey 已过期，轮换并静默重注册")
                        self.stateStore.rotateNodeKey()
                        self.sendRegister(interactive: false, followupURL: nil)
                        return
                    }
                    self.lock.lock()
                    self.backendState = "NeedsLogin"
                    let authURL = resp.AuthURL ?? ""
                    if !authURL.isEmpty { self.lastAuthURL = authURL }
                    self.lock.unlock()
                    Diag.log("ts", "NodeKey 已过期，需要重新授权登录")
                    self.emit(.stateChanged("NeedsLogin"))
                    if !authURL.isEmpty {
                        self.emit(.authURL(authURL))
                    }
                    return
                }
                if resp.MachineAuthorized == true {
                    self.lock.lock()
                    self.nodeKeyRotationAttempts = 0
                    self.lastAuthURL = ""
                    self.backendState = "Running"
                    self.lock.unlock()
                    self.emit(.stateChanged("Running"))
                    self.queue.async { [weak self] in self?.startMapStream() }
                } else if let url = resp.AuthURL, !url.isEmpty {
                    self.lock.lock()
                    let changed = (self.lastAuthURL != url)
                    self.lastAuthURL = url
                    self.backendState = "NeedsLogin"
                    self.lock.unlock()
                    self.emit(.stateChanged("NeedsLogin"))
                    if changed || interactive {
                        self.emit(.authURL(url))
                    }
                    // 携带 Followup 长轮询等待当前 AuthURL 完成浏览器 SSO，不再反复生成新链接
                    self.queue.asyncAfter(deadline: .now() + 0.5) { [weak self] in
                        guard let self else { return }
                        self.lock.lock()
                        let stillWaiting = self.running && self.backendState == "NeedsLogin" && self.lastAuthURL == url
                        self.lock.unlock()
                        if stillWaiting {
                            self.sendRegister(interactive: false, followupURL: url)
                        }
                    }
                } else if let prevURL = followupURL, !prevURL.isEmpty {
                    // 长轮询超时或空响应：沿用当前 AuthURL 继续等待
                    self.queue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                        guard let self else { return }
                        self.lock.lock()
                        let stillWaiting = self.running && self.backendState == "NeedsLogin" && self.lastAuthURL == prevURL
                        self.lock.unlock()
                        if stillWaiting {
                            self.sendRegister(interactive: false, followupURL: prevURL)
                        }
                    }
                }
            }
        }
    }

    private func startMapStream() {
        lock.lock()
        let eps = endpoints
        let c = conn
        let session = noiseSession
        lock.unlock()
        guard let c, let session else { return }

        var reqObj = TSControlTypes.MapRequest(
            NodeKey: stateStore.nodePublicString,
            DiscoKey: stateStore.discoPublicString,
            Endpoints: eps,
            Stream: true,
            Hostinfo: makeHostinfo(),
            ReadOnly: false,
            OmitPeers: false
        )
        // KeepAlive=true：请控制面定期回保活帧（官方流式请求恒为 true），
        // 否则空闲时 NAT/防火墙老化会让 map 流静默断连。收端处理已就绪。
        reqObj.KeepAlive = true
        lock.lock()
        reqObj.MapSessionHandle = mapSessionHandle
        reqObj.MapSessionSeq = mapSessionHandle != nil ? mapSessionSeq : nil
        lock.unlock()
        guard let body = try? JSONEncoder().encode(reqObj) else { return }

        let sid = allocateStreamID()
        mapStreamID = sid
        mapFrameBuffer.removeAll()
        sendH2Post(streamID: sid, path: "/machine/map", body: body, conn: c, session: session)
    }

    private func sendMapUpdate() {
        lock.lock()
        let eps = endpoints
        let c = conn
        let session = noiseSession
        lock.unlock()
        guard let c, let session else { return }

        let reqObj = TSControlTypes.MapRequest(
            NodeKey: stateStore.nodePublicString,
            DiscoKey: stateStore.discoPublicString,
            Endpoints: eps,
            Stream: false,
            Hostinfo: makeHostinfo(),
            ReadOnly: false,
            OmitPeers: true
        )
        guard let body = try? JSONEncoder().encode(reqObj) else { return }
        postH2JSON(path: "/machine/map", body: body, conn: c, session: session) { _ in }
    }

    // MARK: - 3. HTTP/2 极简帧编解码（单向 POST + 长流 DATA）

    private func allocateStreamID() -> UInt32 {
        let id = nextStreamID
        nextStreamID += 2
        return id
    }

    private func postH2JSON(path: String, body: Data, conn c: ManagedNWConnection, session: TSNoiseSession,
                            method: String = "POST",
                            completion: @escaping @Sendable (Result<Data, Error>) -> Void) {
        let sid = allocateStreamID()
        streamBodies[sid] = Data()
        streamCompletions[sid] = completion
        sendH2Post(streamID: sid, path: path, body: body, conn: c, session: session, method: method)
    }

    private func sendH2Post(streamID: UInt32, path: String, body: Data, conn c: ManagedNWConnection, session: TSNoiseSession,
                            method: String = "POST") {
        // HPACK 无索引字面量编码（静态表索引 + 字面量）
        let authority = currentHost.isEmpty ? "unused" : currentHost
        var hdr = Data()
        // :method 索引字段：GET = 静态表索引 2 (0x82)，POST = 索引 3 (0x83)。
        // TKA 的 bootstrap/sync RPC 官方用 GET 携带 JSON 体（ipnlocal 的
        // tkaFetchBootstrap/tkaDoSyncOffer/tkaDoSyncSend），这里保持一致。
        hdr.append(method == "GET" ? 0x82 : 0x83)
        hdr.append(0x87) // :scheme = https (static table index 7)
        appendHPACKLiteral(&hdr, name: ":path", value: path)
        appendHPACKLiteral(&hdr, name: ":authority", value: authority)
        appendHPACKLiteral(&hdr, name: "content-type", value: "application/json")

        var frames = Data()
        frames.append(makeH2Frame(type: 0x01, flags: 0x04, streamID: streamID, payload: hdr)) // HEADERS + END_HEADERS
        // 按 16384B 分片发送 DATA
        var off = body.startIndex
        while off < body.endIndex {
            let end = min(off + 16384, body.endIndex)
            let isLast = (end == body.endIndex)
            frames.append(makeH2Frame(
                type: 0x00,
                flags: isLast ? 0x01 : 0x00, // END_STREAM
                streamID: streamID,
                payload: Data(body[off..<end])
            ))
            off = end
        }
        sendOverNoise(frames, conn: c, session: session)
    }

    private func handleH2Bytes(_ data: Data, conn c: ManagedNWConnection, session: TSNoiseSession) {
        h2RxBuffer.append(data)
        // 协议首帧可选携带 9 字节 EarlyNoise 头（0xFF 0xFF 0xFF 'T' 'S' + 4B 大端长度）及 JSON 载荷，需先剥离再做 HTTP/2 解帧
        if !earlyPayloadChecked {
            guard h2RxBuffer.count >= 9 else { return }
            let b = h2RxBuffer.startIndex
            if h2RxBuffer[b] == 0xFF && h2RxBuffer[b + 1] == 0xFF && h2RxBuffer[b + 2] == 0xFF
                && h2RxBuffer[b + 3] == 0x54 && h2RxBuffer[b + 4] == 0x53 {
                let epLen = (Int(h2RxBuffer[b + 5]) << 24)
                    | (Int(h2RxBuffer[b + 6]) << 16)
                    | (Int(h2RxBuffer[b + 7]) << 8)
                    | Int(h2RxBuffer[b + 8])
                guard epLen >= 0 && epLen <= (1 << 20) else {
                    scheduleReconnect(reason: "EarlyNoise 长度非法: \(epLen)")
                    return
                }
                guard h2RxBuffer.count >= 9 + epLen else { return }
                h2RxBuffer.removeFirst(9 + epLen)
            }
            earlyPayloadChecked = true
        }
        while h2RxBuffer.count >= 9 {
            let base = h2RxBuffer.startIndex
            let len = (Int(h2RxBuffer[base]) << 16) | (Int(h2RxBuffer[base + 1]) << 8) | Int(h2RxBuffer[base + 2])
            let type = h2RxBuffer[base + 3]
            let flags = h2RxBuffer[base + 4]
            let sid = (UInt32(h2RxBuffer[base + 5] & 0x7F) << 24)
                | (UInt32(h2RxBuffer[base + 6]) << 16)
                | (UInt32(h2RxBuffer[base + 7]) << 8)
                | UInt32(h2RxBuffer[base + 8])
            guard h2RxBuffer.count >= 9 + len else { break }
            let payload = Data(h2RxBuffer[(base + 9)..<(base + 9 + len)])
            h2RxBuffer.removeFirst(9 + len)

            switch type {
            case 0x04: // SETTINGS -> 回 ACK
                if (flags & 0x01) == 0 {
                    sendOverNoise(makeH2Frame(type: 0x04, flags: 0x01, streamID: 0, payload: Data()), conn: c, session: session)
                }
            case 0x06: // PING -> 回 ACK
                if (flags & 0x01) == 0 && payload.count == 8 {
                    sendOverNoise(makeH2Frame(type: 0x06, flags: 0x01, streamID: 0, payload: payload), conn: c, session: session)
                }
            case 0x00: // DATA
                if len > 0 {
                    // 及时补充连接级与流级 WINDOW_UPDATE，防止长连接流控卡死
                    var inc = Data(count: 4)
                    var v = UInt32(len).bigEndian
                    Swift.withUnsafeBytes(of: &v) { inc.replaceSubrange(0..<4, with: $0) }
                    var wu = makeH2Frame(type: 0x08, flags: 0, streamID: 0, payload: inc)
                    wu.append(makeH2Frame(type: 0x08, flags: 0, streamID: sid, payload: inc))
                    sendOverNoise(wu, conn: c, session: session)
                }
                if sid == mapStreamID {
                    handleMapStreamData(payload)
                } else {
                    streamBodies[sid, default: Data()].append(payload)
                    if (flags & 0x01) != 0 { // END_STREAM
                        let body = streamBodies.removeValue(forKey: sid) ?? Data()
                        if let cb = streamCompletions.removeValue(forKey: sid) {
                            cb(.success(body))
                        }
                    }
                }
            case 0x01: // HEADERS
                if let retrySec = Self.extractRetryAfterSeconds(fromH2Headers: payload) {
                    lock.lock()
                    retryAfterDelay = retrySec
                    lock.unlock()
                }
                if (flags & 0x01) != 0, let cb = streamCompletions.removeValue(forKey: sid) {
                    let body = streamBodies.removeValue(forKey: sid) ?? Data()
                    cb(.success(body))
                }
            case 0x03: // RST_STREAM
                streamBodies.removeValue(forKey: sid)
                if let cb = streamCompletions.removeValue(forKey: sid) {
                    cb(.failure(WGError.invalidConfig("HTTP/2 RST_STREAM sid=\(sid)")))
                }
                if sid == mapStreamID {
                    scheduleReconnect(reason: "Map 长连接被 RST_STREAM")
                }
            case 0x07: // GOAWAY
                scheduleReconnect(reason: "控制面发送 HTTP/2 GOAWAY")
            default:
                break
            }
        }
    }

    /// 解析 `/machine/map` 流式响应：每帧前 4 字节为小端长度，随后为 `MapResponse` JSON。
    private func handleMapStreamData(_ chunk: Data) {
        mapFrameBuffer.append(chunk)
        while mapFrameBuffer.count >= 4 {
            let base = mapFrameBuffer.startIndex
            let size = Int(UInt32(mapFrameBuffer[base])
                | (UInt32(mapFrameBuffer[base + 1]) << 8)
                | (UInt32(mapFrameBuffer[base + 2]) << 16)
                | (UInt32(mapFrameBuffer[base + 3]) << 24))
            guard size >= 0, size <= (64 << 20) else {
                scheduleReconnect(reason: "MapResponse 帧长度非法: \(size)")
                return
            }
            guard mapFrameBuffer.count >= 4 + size else { break }
            let jsonBytes = Data(mapFrameBuffer[(base + 4)..<(base + 4 + size)])
            mapFrameBuffer.removeFirst(4 + size)
            do {
                let msg = try JSONDecoder().decode(TSControlTypes.MapResponse.self, from: jsonBytes)
                applyMapResponse(msg)
            } catch {
                Diag.log("ts", "MapResponse JSON 解码失败 (size=\(size)): \(error)")
            }
        }
    }

    private func applyMapResponse(_ resp: TSControlTypes.MapResponse) {
        handleMapSessionAndSideEffects(resp)
        if let info = resp.TKAInfo {
            lock.lock()
            lastTKAInfo = info
            lock.unlock()
            if tkaGateIfNeeded(resp, info) { return }
        }
        applyMapResponseNow(resp)
    }

    /// TKA 未就绪（无本地 Authority 或 Head 与控制面不一致）时挂起本响应，
    /// 待 /machine/tka/bootstrap + sync/offer|send 完成后补应用；
    /// 返回 true 表示已挂起。Disabled 分支见 runTKASync 的说明。
    private func tkaGateIfNeeded(_ resp: TSControlTypes.MapResponse, _ info: TSControlTypes.TKAInfo) -> Bool {
        if info.Disabled == true {
            // 停用需 Argon2id(p=4) 验证 disablement secret，本仓 Argon2id
            // 仅支持 p=1（SnellArgon2id），无法验证：记日志保持 TKA 启用，
            // 不应用未验证的停用（官方tkaApplyDisablementLocked 失败时同理）。
            if currentTKAAuthority() != nil {
                Diag.log("ts", "控制面要求停用 Tailnet Lock，但本机不支持 Argon2id(p=4) 校验 disablement secret，保持 TKA 启用")
            }
            return false
        }
        let wantHead = info.Head ?? ""
        guard !wantHead.isEmpty else { return false }
        if let auth = currentTKAAuthority(), auth.headText == wantHead { return false }
        lock.lock()
        pendingTKAMapResponse = resp
        let inFlight = tkaSyncInFlight
        if !inFlight { tkaSyncInFlight = true }
        lock.unlock()
        if !inFlight {
            Diag.log("ts", "TKA Head 不一致（want=\(wantHead)），启动 bootstrap/sync")
            runTKASync(wantHead: wantHead)
        }
        return true
    }

    private func applyMapResponseNow(_ resp: TSControlTypes.MapResponse) {
        if resp.KeepAlive == true && resp.Node == nil && resp.Peers == nil
            && resp.PeersChanged == nil && resp.PeersChangedPatch == nil
            && resp.PeersRemoved == nil && resp.DERPMap == nil {
            return
        }
        // TKA 启用时先重放本地链得到 Authority，过滤在锁内与 netMap 合并一并完成。
        let tkaAuthority = currentTKAAuthority()
        lock.lock()
        if let node = resp.Node {
            netMap.selfNode = node
            if let addrs = node.Addresses, !addrs.isEmpty {
                netMap.selfIPs = addrs.map { $0.split(separator: "/").first.map(String.init) ?? $0 }
            }
        }
        if let domain = resp.Domain, !domain.isEmpty {
            netMap.tailnet = domain
        }
        if let dm = resp.DERPMap {
            netMap.derpMap = dm
        }
        if let dns = resp.DNSConfig {
            netMap.dnsConfig = dns
        }
        if let pf = resp.PacketFilter {
            netMap.packetFilter = pf
        }
        if let peers = resp.Peers {
            var dict: [Int64: TSControlTypes.NodeInfo] = [:]
            for p in peers {
                if let id = p.ID { dict[id] = p }
            }
            netMap.peers = dict
        }
        if let changed = resp.PeersChanged {
            for p in changed {
                if let id = p.ID { netMap.peers[id] = p }
            }
        }
        if let patches = resp.PeersChangedPatch {
            for patch in patches {
                guard var peer = netMap.peers[patch.NodeID] else { continue }
                if let region = patch.DERPRegion, region > 0 {
                    peer.HomeDERP = region
                    peer.DERP = "127.3.3.40:\(region)"
                }
                if let cap = patch.Cap, cap > 0 { peer.Cap = cap }
                if let capMap = patch.CapMap { peer.CapMap = capMap }
                if let eps = patch.Endpoints, !eps.isEmpty { peer.Endpoints = eps }
                if let key = patch.Key, !key.isEmpty { peer.Key = key }
                if let sig = patch.KeySignature, !sig.isEmpty { peer.KeySignature = sig }
                if let disco = patch.DiscoKey, !disco.isEmpty { peer.DiscoKey = disco }
                if let online = patch.Online { peer.Online = online }
                netMap.peers[patch.NodeID] = peer
            }
        }
        if let removed = resp.PeersRemoved {
            for id in removed { netMap.peers.removeValue(forKey: id) }
        }
        // 对齐官方 tkaFilterNetmapLocked：TKA 启用时签名缺失/无效的 peer
        // 直接从 netmap 剔除（不进快照/缓存）；自身签名无效则锁定为
        // NeedsLogin、不下发 netmap（任务要求：校验失败保持 NeedsLogin）。
        var tkaSelfLockedOut = false
        if let authority = tkaAuthority {
            if let selfNode = netMap.selfNode,
               !verifyNodeKeySignatureLocked(nodeKeyString: selfNode.Key, sigB64: selfNode.KeySignature, authority: authority) {
                tkaSelfLockedOut = true
                Diag.log("ts", "Tailnet Lock: 本节点签名验证失败，锁定为 NeedsLogin（self nodekey=\(selfNode.Key ?? "")）")
            }
            if !tkaSelfLockedOut {
                var dropped: [Int64] = []
                for (id, peer) in netMap.peers
                where !verifyNodeKeySignatureLocked(nodeKeyString: peer.Key, sigB64: peer.KeySignature, authority: authority) {
                    dropped.append(id)
                }
                for id in dropped {
                    Diag.log("ts", "Tailnet Lock: 剔除未授权 peer id=\(id)（签名缺失或无效）")
                    netMap.peers.removeValue(forKey: id)
                }
            }
        }
        reconnectAttempt = 0
        retryAfterDelay = nil
        let snapshot = netMap
        lock.unlock()

        if tkaSelfLockedOut {
            lock.lock()
            backendState = "NeedsLogin"
            lock.unlock()
            emit(.error("Tailnet Lock 节点密钥签名验证失败"))
            emit(.stateChanged("NeedsLogin"))
            return
        }
        if !snapshot.selfIPs.isEmpty {
            stateStore.markLoggedIn(selfIPs: snapshot.selfIPs, tailnet: snapshot.tailnet)
            stateStore.saveNetMapCache(snapshot)
        }
        emit(.netMapUpdated(snapshot))
    }

    // MARK: - TKA 同步与节点签名处理

    /// 从 StateStore 持久化链重放 Authority（无链即未启用 TKA）。
    private func currentTKAAuthority() -> TSControlTypes.TKA.AuthorityState? {
        let chain = stateStore.tkaAUMChain
        guard !chain.isEmpty else { return nil }
        return TSControlTypes.TKA.replay(chain: chain)
    }

    /// 调用方须持有 lock（缓存一致性）。签名缺失一律视为未授权。
    private func verifyNodeKeySignatureLocked(nodeKeyString: String?, sigB64: String?,
                                              authority: TSControlTypes.TKA.AuthorityState) -> Bool {
        guard let nodeKeyString, let raw = TSControlTypes.rawKeyData(nodeKeyString),
              let sigB64, !sigB64.isEmpty, let sigData = Data(base64Encoded: sigB64) else { return false }
        let cacheKey = "\(nodeKeyString)|\(sigB64)"
        if let cached = tkaVerifiedPeerCache[cacheKey] { return cached }
        let ok = TSControlTypes.TKA.nodeKeyAuthorized(nodePublicRaw: raw, nksRaw: sigData, authority: authority)
        tkaVerifiedPeerCache[cacheKey] = ok
        return ok
    }

    private func tkaLockedOut(_ reason: String) {
        Diag.log("ts", "Tailnet Lock: \(reason)")
        lock.lock()
        backendState = "NeedsLogin"
        lock.unlock()
        emit(.error(reason))
        emit(.stateChanged("NeedsLogin"))
    }

    /// 处理 RegisterResponse.NodeKeySignature：已有 Authority 时先验证旧签名
    /// 确实授权本次注册的 nodeKey；随后轮换 nodeKey 并用 NL 私钥重签，
    /// 以 SigRotation 形式随下一次 register 回带（对齐官方 mustRegen 流程）。
    private func handleRegisterNodeKeySignature(nksB64: String, authorizedNodePub: String) {
        guard let nksData = Data(base64Encoded: nksB64), !nksData.isEmpty else {
            tkaLockedOut("RegisterResponse.NodeKeySignature base64 非法")
            return
        }
        if let authority = currentTKAAuthority() {
            guard let raw = TSControlTypes.rawKeyData(authorizedNodePub) else {
                tkaLockedOut("RegisterResponse.NodeKeySignature 对应的 nodeKey 非法")
                return
            }
            guard TSControlTypes.TKA.nodeKeyAuthorized(nodePublicRaw: raw, nksRaw: nksData, authority: authority) else {
                tkaLockedOut("RegisterResponse.NodeKeySignature 验证失败，拒绝继续注册")
                return
            }
        } else {
            // 尚无 Authority（首次注册先于 Map）：与官方一致不在此步强验，
            // 重签后对端/Map 阶段过滤仍会按 Authority 把关。
            Diag.log("ts", "尚未建立 TKA Authority，暂无法验证 RegisterResponse.NodeKeySignature；先轮换重签")
        }
        let oldPub = authorizedNodePub
        stateStore.rotateNodeKey()
        guard let newRaw = TSControlTypes.rawKeyData(stateStore.nodePublicString),
              let resigned = TSControlTypes.TKA.resignNKS(newNodePublicRaw: newRaw, oldNKSRaw: nksData,
                                                          signer: stateStore.networkLockPrivateKey) else {
            tkaLockedOut("重签 NodeKeySignature 失败")
            return
        }
        Diag.log("ts", "已用 NL 私钥重签 NodeKeySignature，重新注册")
        sendRegister(interactive: false, followupURL: nil, resignSignature: resigned, oldNodeKey: oldPub)
    }

    /// GET 携带 JSON 的 Noise RPC（官方 ipnlocal TKA RPC 同形态）。
    private func tkaRPC(path: String, body: Data, completion: @escaping @Sendable (Result<Data, Error>) -> Void) {
        lock.lock()
        let isRunning = running
        let c = conn
        let session = noiseSession
        lock.unlock()
        guard isRunning, let c, let session else {
            completion(.failure(WGError.invalidConfig("TKA RPC 无可用控制面连接")))
            return
        }
        postH2JSON(path: path, body: body, conn: c, session: session, method: "GET", completion: completion)
    }

    /// 完整引导/同步链：无 Authority 时先 /machine/tka/bootstrap 取 genesis
    /// checkpoint 并落盘，再走 sync/offer（应用 MissingAUMs，整批原子校验）
    /// 与 sync/send（回告 Head）。失败即锁定 NeedsLogin 并丢弃挂起的响应。
    private func runTKASync(wantHead: String) {
        let finish: @Sendable (Result<Void, Error>) -> Void = { [weak self] result in
            guard let self else { return }
            self.lock.lock()
            self.tkaSyncInFlight = false
            let pending = self.pendingTKAMapResponse
            self.pendingTKAMapResponse = nil
            self.lock.unlock()
            switch result {
            case .success:
                Diag.log("ts", "TKA 同步完成（wantHead=\(wantHead)）")
                if let pending { self.applyMapResponseNow(pending) }
            case .failure(let err):
                self.tkaLockedOut("TKA 同步失败: \(err.localizedDescription)")
            }
        }
        if currentTKAAuthority() != nil {
            tkaSyncOfferStep(completion: finish)
        } else {
            tkaBootstrapStep { [weak self] result in
                guard let self else { return }
                switch result {
                case .success:
                    self.tkaSyncOfferStep(completion: finish)
                case .failure(let err):
                    finish(.failure(err))
                }
            }
        }
    }

    private func tkaBootstrapStep(completion: @escaping @Sendable (Result<Void, Error>) -> Void) {
        let req = TSControlTypes.TKABootstrapRequest(NodeKey: stateStore.nodePublicString, Head: "")
        guard let body = try? JSONEncoder().encode(req) else {
            completion(.failure(WGError.invalidConfig("TKABootstrapRequest 编码失败")))
            return
        }
        tkaRPC(path: "/machine/tka/bootstrap", body: body) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let err):
                completion(.failure(err))
            case .success(let data):
                guard let resp = try? JSONDecoder().decode(TSControlTypes.TKABootstrapResponse.self, from: data),
                      let genesisB64 = resp.GenesisAUM, !genesisB64.isEmpty,
                      let genesisRaw = Data(base64Encoded: genesisB64),
                      let authority = TSControlTypes.TKA.bootstrapAuthority(genesisRaw: genesisRaw) else {
                    completion(.failure(WGError.invalidConfig("/machine/tka/bootstrap 响应非法或缺 genesis AUM")))
                    return
                }
                self.stateStore.saveTKAAUMChain(authority.chain)
                Diag.log("ts", "TKA bootstrap 完成，genesis head=\(authority.headText)")
                completion(.success(()))
            }
        }
    }

    private func tkaSyncOfferStep(completion: @escaping @Sendable (Result<Void, Error>) -> Void) {
        guard let authority = currentTKAAuthority() else {
            completion(.failure(WGError.invalidConfig("TKA sync/offer 前无 Authority")))
            return
        }
        let req = TSControlTypes.TKASyncOfferRequest(
            NodeKey: stateStore.nodePublicString,
            Head: authority.headText,
            Ancestors: TSControlTypes.TKA.syncOfferAncestors(chain: stateStore.tkaAUMChain))
        guard let body = try? JSONEncoder().encode(req) else {
            completion(.failure(WGError.invalidConfig("TKASyncOfferRequest 编码失败")))
            return
        }
        tkaRPC(path: "/machine/tka/sync/offer", body: body) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let err):
                completion(.failure(err))
            case .success(let data):
                guard let resp = try? JSONDecoder().decode(TSControlTypes.TKASyncOfferResponse.self, from: data) else {
                    completion(.failure(WGError.invalidConfig("/machine/tka/sync/offer 响应解码失败")))
                    return
                }
                let missingB64 = resp.MissingAUMs ?? []
                let missing = missingB64.compactMap { Data(base64Encoded: $0) }
                guard missing.count == missingB64.count else {
                    completion(.failure(WGError.invalidConfig("/machine/tka/sync/offer MissingAUMs base64 非法")))
                    return
                }
                if !missing.isEmpty {
                    // 线性链原子应用：父哈希不连续（分叉）或任一签名无效整批拒绝。
                    guard let next = TSControlTypes.TKA.applying(authority: authority, aumRaws: missing) else {
                        completion(.failure(WGError.invalidConfig("TKA MissingAUMs 校验失败（分叉或签名无效）")))
                        return
                    }
                    self.stateStore.saveTKAAUMChain(next.chain)
                    Diag.log("ts", "TKA 应用增量 AUM x\(missing.count)，head=\(next.headText)")
                }
                self.tkaSyncSendStep(completion: completion)
            }
        }
    }

    private func tkaSyncSendStep(completion: @escaping @Sendable (Result<Void, Error>) -> Void) {
        guard let authority = currentTKAAuthority() else {
            completion(.failure(WGError.invalidConfig("TKA sync/send 前无 Authority")))
            return
        }
        // MissingAUMs 恒空：本实现从不生成新的 AUM，无可回告控制面的增量；
        // 官方的 MissingAUMs(storage, controlOffer) 计算未实现（见报告边界）。
        let req = TSControlTypes.TKASyncSendRequest(
            NodeKey: stateStore.nodePublicString,
            Head: authority.headText,
            MissingAUMs: [],
            Interactive: false)
        guard let body = try? JSONEncoder().encode(req) else {
            completion(.failure(WGError.invalidConfig("TKASyncSendRequest 编码失败")))
            return
        }
        tkaRPC(path: "/machine/tka/sync/send", body: body) { result in
            switch result {
            case .failure(let err):
                completion(.failure(err))
            case .success(let data):
                if let resp = try? JSONDecoder().decode(TSControlTypes.TKASyncSendResponse.self, from: data),
                   let head = resp.Head, head != authority.headText {
                    Diag.log("ts", "TKA desync: 本机 head=\(authority.headText) 与控制面=\(head) 不一致")
                }
                completion(.success(()))
            }
        }
    }

    private func sendOverNoise(_ plaintext: Data, conn c: ManagedNWConnection, session: TSNoiseSession) {
        guard let wire = try? session.sealRecords(plaintext) else { return }
        c.send(content: wire, completion: .contentProcessed { _ in })
    }

    private func makeH2Frame(type: UInt8, flags: UInt8, streamID: UInt32, payload: Data) -> Data {
        let len = payload.count
        var out = Data(capacity: 9 + len)
        out.append(UInt8((len >> 16) & 0xFF))
        out.append(UInt8((len >> 8) & 0xFF))
        out.append(UInt8(len & 0xFF))
        out.append(type)
        out.append(flags)
        let sid = streamID & 0x7FFF_FFFF
        out.append(UInt8((sid >> 24) & 0xFF))
        out.append(UInt8((sid >> 16) & 0xFF))
        out.append(UInt8((sid >> 8) & 0xFF))
        out.append(UInt8(sid & 0xFF))
        out.append(payload)
        return out
    }

    private func appendHPACKLiteral(_ out: inout Data, name: String, value: String) {
        out.append(0x00) // Literal Header Field without Indexing - New Name
        let nBytes = Array(name.utf8)
        let vBytes = Array(value.utf8)
        appendHPACKInt(&out, nBytes.count)
        out.append(contentsOf: nBytes)
        appendHPACKInt(&out, vBytes.count)
        out.append(contentsOf: vBytes)
    }

    private func appendHPACKInt(_ out: inout Data, _ value: Int) {
        if value < 127 {
            out.append(UInt8(value))
            return
        }
        out.append(127)
        var rem = value - 127
        while rem >= 128 {
            out.append(UInt8((rem & 0x7F) | 0x80))
            rem >>= 7
        }
        out.append(UInt8(rem))
    }

    /// 从 HTTP/2 HEADERS 原始载荷中提取字面量 `retry-after` 秒数（用于 429/503 退避）。
    private static func extractRetryAfterSeconds(fromH2Headers payload: Data) -> TimeInterval? {
        let needle = Data("retry-after".utf8)
        guard let range = payload.range(of: needle) else { return nil }
        var idx = range.upperBound
        if idx < payload.endIndex { idx += 1 }
        var digits = ""
        while idx < payload.endIndex && digits.count < 6 {
            let ch = payload[idx]
            if ch >= 0x30 && ch <= 0x39 {
                digits.append(Character(UnicodeScalar(ch)))
                idx += 1
            } else if digits.isEmpty {
                idx += 1
            } else {
                break
            }
        }
        guard let sec = Double(digits), sec > 0 else { return nil }
        return min(sec, 120.0)
    }

    private func scheduleReconnect(reason: String) {
        lock.lock()
        guard running else { lock.unlock(); return }
        let old = conn; conn = nil
        noiseSession = nil
        mapStreamID = nil
        registerInFlight = false
        let attempt = reconnectAttempt
        reconnectAttempt = min(attempt + 1, 6)
        reconnectGeneration &+= 1
        let generation = reconnectGeneration
        let serverDelay = retryAfterDelay
        retryAfterDelay = nil
        lock.unlock()
        old?.close()
        TSMetrics.controlReconnect()
        emit(.error(reason))
        // 指数退避 + 抖动（1s → 2s → 4s → 8s → 16s → 30s），若服务端返回 Retry-After 则取较大值
        let baseDelay = min(30.0, pow(2.0, Double(attempt)))
        let jitter = Double.random(in: 0...0.5)
        let delay = max(baseDelay + jitter, serverDelay ?? 0)
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let isCurrent = self.reconnectGeneration == generation
            self.lock.unlock()
            guard isCurrent else { return }
            self.connectControlPlane()
        }
    }

    /// Map 会话续传记账与 PingRequest/PopBrowserURL 副作用处理（对齐官方
    /// controlclient 对 MapResponse 的逐项处理；KeepAlive 响应也可能携带后两者）。
    ///
    /// Seq 语义（tailcfg.MapResponse.Seq）：无状态变化的响应（KeepAlive / 部分
    /// PingRequest）可以省略 Seq——省略即「无新序号」，保留已记的最大 Seq 不回退；
    /// 出现新 handle 即新会话，Seq 从该响应重新起记（缺失记为 nil）。
    private func handleMapSessionAndSideEffects(_ resp: TSControlTypes.MapResponse) {
        var pingToAnswer: TSControlTypes.PingRequest?
        var popURL: String?
        lock.lock()
        if let handle = resp.MapSessionHandle, !handle.isEmpty {
            if handle != mapSessionHandle {
                mapSessionHandle = handle
                mapSessionSeq = resp.Seq
            } else if let seq = resp.Seq {
                mapSessionSeq = seq
            }
        } else if mapSessionHandle != nil, let seq = resp.Seq {
            mapSessionSeq = seq
        }
        if let pr = resp.PingRequest, let url = pr.URL, !url.isEmpty, url != lastPingURL {
            lastPingURL = url
            pingToAnswer = pr
        }
        if let url = resp.PopBrowserURL, !url.isEmpty, url != lastPopBrowserURL {
            lastPopBrowserURL = url
            popURL = url
        }
        lock.unlock()
        if let pingToAnswer {
            answerPingRequest(pingToAnswer)
        }
        if let popURL {
            Diag.log("ts", "控制面要求打开浏览器 URL: \(popURL)")
            emit(.popBrowserURL(popURL))
        }
    }

    /// 响应 PingRequest（对齐官方 answerHeadPing 的无类型分支）：无 Types 时向 URL
    /// 发 HTTP 请求证明连接存活；带 Types（TSMP/disco/c2n）或要求走 Noise 时无现成
    /// 处理通道，只记日志不冒充已响应。不阻塞 map 流：URLSession 异步回调。
    private func answerPingRequest(_ pr: TSControlTypes.PingRequest) {
        guard let urlStr = pr.URL, let url = URL(string: urlStr),
              let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            Diag.log("ts", "PingRequest URL 非法，忽略")
            return
        }
        if pr.URLIsNoise == true || !(pr.Types ?? "").isEmpty {
            Diag.log("ts", "PingRequest 需要 Noise/类型化响应（URLIsNoise=\(pr.URLIsNoise == true) Types=\(pr.Types ?? "")），暂不支持")
            return
        }
        var req = URLRequest(url: url, timeoutInterval: 15)
        req.httpMethod = "GET"
        URLSession.shared.dataTask(with: req) { _, _, err in
            if let err {
                Diag.log("ts", "PingRequest 响应失败: \(err.localizedDescription)")
            }
        }.resume()
    }

    private func emit(_ event: Event) {
        lock.lock()
        let cb = eventHandler
        lock.unlock()
        cb?(event)
    }
}
