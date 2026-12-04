import Darwin
import Foundation

/// 官方 `DirectConnectorRpc`（`easytier/src/connector/direct.rs`）。
///
/// 职责：
/// - 服务端：`GetIpList` 交换本机的公网/内网地址与监听 URL，
///   `SendUdpHolePunchPacket` 让本机监听端口先向对端打一个洞（NAT 端口限制时，
///   对端必须先收到本机发出的包才能反向进来）；
/// - 客户端：拿到对端 listeners 后逐个拨号（UDP 优先），建立直连 peer link。
///   打洞失败的 peer 由引擎的 UDP 打洞流程接手。
enum ETDirectConnector {
    // MARK: - 服务端

    static func ipList(engine: ETWireEngine) -> ETProto.GetIpListResponse {
        var listeners = engine.listenerURLs()
        listeners.append(contentsOf: engine.configuredMappedListeners)
        var seen = Set<String>()
        listeners = listeners.filter { seen.insert($0).inserted }
        let publicIPv4 = engine.natInfo?.publicIPs
            .compactMap { ETIPv4.value($0) }
            .first
        return ETProto.GetIpListResponse(
            publicIPv4: publicIPv4,
            interfaceIPv4s: interfaceIPv4s(),
            listeners: listeners
        )
    }

    static func sendUdpHolePunchPacket(
        engine: ETWireEngine,
        request: ETProto.SendUdpHolePunchPacketRequest
    ) throws {
        guard let destination = ETIPv4.value(request.connectorAddr.host) else {
            throw ETWireError.socketFailure("connector_addr 不是 IPv4：\(request.connectorAddr.host)")
        }
        let listenerPort = UInt16(truncatingIfNeeded: request.listenerPort)
        guard engine.udpListenerPorts().contains(listenerPort)
                || engine.holePunchServer?.findListener(localPort: listenerPort) != nil else {
            throw ETWireError.socketFailure("本机没有监听端口 \(listenerPort) 的 UDP listener")
        }
        // 官方从 loopback 把 V4HolePunch 发给自己的监听端口；listener 收到后
        // 用该端口向 connector_addr 发出真正的打洞包，从而打开本机的 NAT 映射。
        var body = Data()
        body.append(contentsOf: withUnsafeBytes(of: destination.bigEndian) { Array($0) })
        body.etAppendLE16(request.connectorAddr.port)
        let frame = ETUDPFrame.make(
            connID: UInt32(request.connectorAddr.port),
            type: .v4HolePunch,
            body: body
        )
        let socket = try UDPSocket(port: 0)
        defer { socket.closeSocket() }
        let target = TransportEndpoint(scheme: "udp", host: "127.0.0.1", port: listenerPort)
        for _ in 0..<3 {
            try socket.send(frame, to: target)
            Thread.sleep(forTimeInterval: 0.03)
        }
    }

    // MARK: - 客户端

    /// 通过 GetIpList 交换到的监听地址建立直连。返回是否已建立直连链路。
    static func attempt(engine: ETWireEngine, peerID: UInt32) async -> Bool {
        guard !engine.hasDirectLink(peerID) else { return true }
        let response: ETProto.GetIpListResponse
        do {
            let raw = try await rpc(
                engine: engine,
                to: peerID,
                descriptor: ETProto.directConnectorDescriptor(
                    networkName: engine.networkName,
                    method: 1
                ),
                request: Data(),
                timeout: 6
            )
            response = try ETProto.GetIpListResponse.decode(raw)
        } catch {
            engine.log("P2P：peer=\(peerID) GetIpList 失败：\(error.localizedDescription)")
            return false
        }

        let listeners = sortListeners(response.listeners)
        guard !listeners.isEmpty else {
            engine.log("P2P：peer=\(peerID) 没有可用的 listener（对端未监听）")
            return false
        }

        let publicHost = response.publicIPv4.map { ETIPv4.string($0) }
        let interfaceHosts = response.interfaceIPv4s.map { ETIPv4.string($0) }

        for listener in listeners {
            guard let url = URL(string: listener),
                  let scheme = url.scheme,
                  let port = url.port,
                  port > 0, port <= Int(UInt16.max),
                  let host = url.host else { continue }
            switch scheme {
            case "udp":
                let hosts = expandCandidateHosts(host: host, publicHost: publicHost, interfaceHosts: interfaceHosts)
                for candidate in hosts {
                    if await connectUDPLink(
                        engine: engine,
                        peerID: peerID,
                        host: candidate,
                        port: UInt16(port)
                    ) {
                        return true
                    }
                }
            case "quic":
                let hosts = expandCandidateHosts(host: host, publicHost: publicHost, interfaceHosts: interfaceHosts)
                for candidate in hosts {
                    if await connectQUICLink(
                        engine: engine,
                        peerID: peerID,
                        host: candidate,
                        port: UInt16(port)
                    ) {
                        return true
                    }
                }
            case "tcp":
                if await connectTCPLink(
                    engine: engine,
                    peerID: peerID,
                    host: host,
                    port: UInt16(port)
                ) {
                    return true
                }
            case "ws", "wss":
                if await connectWebSocketLink(
                    engine: engine,
                    peerID: peerID,
                    host: host,
                    port: UInt16(port),
                    secure: scheme == "wss",
                    path: url.path.isEmpty ? "/" : url.path
                ) {
                    return true
                }
            case "wg":
                let hosts = expandCandidateHosts(host: host, publicHost: publicHost, interfaceHosts: interfaceHosts)
                for candidate in hosts {
                    if await connectWGLink(
                        engine: engine,
                        peerID: peerID,
                        host: candidate,
                        port: UInt16(port)
                    ) {
                        return true
                    }
                }
            default:
                engine.log("P2P：暂不支持 \(listener) 的直连")
            }
        }
        return false
    }

    private static func connectUDPLink(
        engine: ETWireEngine,
        peerID: UInt32,
        host: String,
        port: UInt16
    ) async -> Bool {
        let remote = TransportEndpoint(scheme: "udp", host: host, port: port)
        let socket: UDPSocket
        do {
            socket = try UDPSocket(port: 0)
        } catch {
            engine.log("P2P：UDP 直连 \(remote) 无法绑定本地端口：\(error.localizedDescription)")
            return false
        }
        let transport = ETUDPTransport(socket: socket)
        transport.start()

        // 端口限制型 NAT 下对端必须先收到我们的包，所以先请对端从它的
        // listener 端口向我们发一个打洞包（官方同样做，失败不阻塞）。
        if let mapping = await ETUDPMapping.discover(
            socket: socket,
            servers: engine.configuredSTUNServers()
        ), mapping.port > 0 {
            let request = ETProto.SendUdpHolePunchPacketRequest(
                connectorAddr: ETProto.SocketAddr(endpoint: mapping),
                listenerPort: UInt32(port)
            )
            _ = try? await rpc(
                engine: engine,
                to: peerID,
                descriptor: ETProto.directConnectorDescriptor(
                    networkName: engine.networkName,
                    method: 2
                ),
                request: request.encode(),
                timeout: 5
            )
        }

        let tunnel: ETUDPTunnelSession
        do {
            tunnel = try transport.connect(remote: remote, timeout: 2)
        } catch {
            engine.log("P2P：UDP 直连 \(remote) 失败：\(error.localizedDescription)")
            transport.stop()
            socket.closeSocket()
            return false
        }
        do {
            let link = try ETPeerLink.connect(
                engine: engine,
                tunnel: tunnel,
                remoteDescription: tunnel.remoteDescription
            )
            guard link.remotePeerID == peerID else {
                engine.log(
                    "P2P：\(remote) 握手得到 peer=\(link.remotePeerID)，与期望的 \(peerID) 不符，断开"
                )
                link.close()
                transport.stop()
                socket.closeSocket()
                return false
            }
            engine.addDirectLink(link)
            engine.log("P2P：UDP 直连成功 peer=\(peerID) via \(remote)")
            return true
        } catch {
            engine.log("P2P：与 \(remote) 的 UDP 握手失败：\(error.localizedDescription)")
            tunnel.close()
            transport.stop()
            socket.closeSocket()
            return false
        }
    }

    private static func connectTCPLink(
        engine: ETWireEngine,
        peerID: UInt32,
        host: String,
        port: UInt16
    ) async -> Bool {
        do {
            let link = try await withCheckedThrowingContinuation {
                (continuation: CheckedContinuation<ETPeerLink, Error>) in
                DispatchQueue.global().async {
                    do {
                        continuation.resume(returning: try ETPeerLink.connect(
                            engine: engine,
                            host: host,
                            port: port,
                            timeout: 2
                        ))
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
            guard link.remotePeerID == peerID else {
                link.close()
                return false
            }
            engine.addDirectLink(link)
            engine.log("P2P：TCP 直连成功 peer=\(peerID) via tcp://\(host):\(port)")
            return true
        } catch {
            engine.log("P2P：TCP 直连 tcp://\(host):\(port) 失败：\(error.localizedDescription)")
            return false
        }
    }

    private static func connectWGLink(
        engine: ETWireEngine,
        peerID: UInt32,
        host: String,
        port: UInt16
    ) async -> Bool {
        do {
            let link = try await withCheckedThrowingContinuation {
                (continuation: CheckedContinuation<ETPeerLink, Error>) in
                DispatchQueue.global().async {
                    do {
                        let tunnel = try ETWGTunnel.connect(
                            host: host,
                            port: port,
                            networkName: engine.networkName,
                            networkSecret: engine.networkSecret,
                            log: { engine.log($0) }
                        )
                        continuation.resume(returning: try ETPeerLink.connect(
                            engine: engine,
                            tunnel: tunnel,
                            remoteDescription: tunnel.remoteDescription
                        ))
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
            guard link.remotePeerID == peerID else {
                link.close()
                return false
            }
            engine.addDirectLink(link)
            engine.log("P2P：wg 直连成功 peer=\(peerID) via wg://\(host):\(port)")
            return true
        } catch {
            engine.log("P2P：wg 直连 wg://\(host):\(port) 失败：\(error.localizedDescription)")
            return false
        }
    }

    private static func connectQUICLink(
        engine: ETWireEngine,
        peerID: UInt32,
        host: String,
        port: UInt16
    ) async -> Bool {
        do {
            let link = try await withCheckedThrowingContinuation {
                (continuation: CheckedContinuation<ETPeerLink, Error>) in
                DispatchQueue.global().async {
                    do {
                        let tunnel = try ETQUICTunnel.connect(
                            host: host,
                            port: port,
                            timeout: 4
                        )
                        continuation.resume(returning: try ETPeerLink.connect(
                            engine: engine,
                            tunnel: tunnel,
                            remoteDescription: "quic://\(host):\(port)"
                        ))
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
            guard link.remotePeerID == peerID else {
                link.close()
                return false
            }
            engine.addDirectLink(link)
            engine.log("P2P：quic 直连成功 peer=\(peerID) via quic://\(host):\(port)")
            return true
        } catch {
            engine.log("P2P：quic 直连 quic://\(host):\(port) 失败：\(error.localizedDescription)")
            return false
        }
    }

    /// 候选排序优先级：udp > quic > wg > tcp > ws/wss。
    static func sortListeners(_ listeners: [String]) -> [String] {
        func priority(_ s: String) -> Int {
            if s.hasPrefix("udp://") { return 0 }
            if s.hasPrefix("quic://") { return 1 }
            if s.hasPrefix("wg://") { return 2 }
            if s.hasPrefix("tcp://") { return 3 }
            if s.hasPrefix("ws://") { return 4 }
            if s.hasPrefix("wss://") { return 5 }
            return 6
        }
        return listeners.filter { !$0.isEmpty }.sorted { lhs, rhs in
            let pl = priority(lhs), pr = priority(rhs)
            if pl != pr { return pl < pr }
            return lhs < rhs
        }
    }

    static func expandCandidateHosts(
        host: String,
        publicHost: String?,
        interfaceHosts: [String]
    ) -> [String] {
        var hosts: [String] = []
        if host == "0.0.0.0" || host == "::" {
            if let publicHost { hosts.append(publicHost) }
            hosts.append(contentsOf: interfaceHosts)
        } else {
            hosts.append(host)
        }
        var seen = Set<String>()
        return hosts.filter { seen.insert($0).inserted }
    }

    private static func connectWebSocketLink(
        engine: ETWireEngine,
        peerID: UInt32,
        host: String,
        port: UInt16,
        secure: Bool,
        path: String
    ) async -> Bool {
        let scheme = secure ? "wss" : "ws"
        do {
            let link = try await withCheckedThrowingContinuation {
                (continuation: CheckedContinuation<ETPeerLink, Error>) in
                DispatchQueue.global().async {
                    do {
                        let tunnel = try ETWebSocketTunnel.connect(
                            host: host,
                            port: port,
                            secure: secure,
                            path: path
                        )
                        continuation.resume(returning: try ETPeerLink.connect(
                            engine: engine,
                            tunnel: tunnel,
                            remoteDescription: tunnel.remoteDescription
                        ))
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
            guard link.remotePeerID == peerID else {
                link.close()
                return false
            }
            engine.addDirectLink(link)
            engine.log("P2P：\(scheme) 直连成功 peer=\(peerID) via \(scheme)://\(host):\(port)")
            return true
        } catch {
            engine.log("P2P：\(scheme) 直连 \(scheme)://\(host):\(port) 失败：\(error.localizedDescription)")
            return false
        }
    }

    // MARK: - 工具

    static func rpc(
        engine: ETWireEngine,
        to peerID: UInt32,
        descriptor: ETProto.RpcDescriptor,
        request: Data,
        timeout: TimeInterval
    ) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            engine.rpcCall(
                to: peerID,
                descriptor: descriptor,
                request: request,
                timeout: timeout
            ) { result in
                continuation.resume(with: result)
            }
        }
    }

    static func interfaceIPv4s() -> [UInt32] {
        var interfaces: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&interfaces) == 0, let first = interfaces else { return [] }
        defer { freeifaddrs(interfaces) }
        var values: [UInt32] = []
        var pointer: UnsafeMutablePointer<ifaddrs>? = first
        while let info = pointer {
            let flags = Int32(info.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0 && (flags & IFF_LOOPBACK) == 0
            let name = String(cString: info.pointee.ifa_name)
            let isVirtual = name.hasPrefix("utun") || name.hasPrefix("tun")
                || name.hasPrefix("lo") || name.hasPrefix("awdl")
                || name.hasPrefix("llw") || name.hasPrefix("anpi")
            if isUp && !isVirtual,
               let address = info.pointee.ifa_addr, address.pointee.sa_family == UInt8(AF_INET) {
                let value = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
                }
                let firstOctet = (value >> 24) & 0xFF
                let secondOctet = (value >> 16) & 0xFF
                // 过滤 0.0.0.0、127.0.0.0/8（环回）、169.254.0.0/16（链路本地）、198.18.0.0/15（FakeIP/TUN）
                let isInvalid = value == 0 || firstOctet == 127
                    || (firstOctet == 169 && secondOctet == 254)
                    || (firstOctet == 198 && (secondOctet == 18 || secondOctet == 19))
                if !isInvalid { values.append(value) }
            }
            pointer = info.pointee.ifa_next
        }
        var seen = Set<UInt32>()
        return values.filter { seen.insert($0).inserted }
    }
}

/// 在共享的 `UDPSocket` 上做一次 STUN Binding，取当前端口的外部映射地址。
enum ETUDPMapping {
    static func discover(
        socket: UDPSocket,
        servers: [TransportEndpoint],
        timeout: TimeInterval = 2.5
    ) async -> TransportEndpoint? {
        guard !servers.isEmpty else { return nil }
        let demux = STUNDemultiplexer(socket: socket)
        defer { demux.close() }
        for server in servers.prefix(3) {
            if let observation = await demux.request(
                server: server,
                changeIP: false,
                changePort: false,
                timeout: timeout
            ), let mapped = observation.mapped {
                return mapped
            }
        }
        return nil
    }
}
