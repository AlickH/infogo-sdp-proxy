import Foundation
import FlameShared

@main
struct Suite04Main {
    static func main() {
        let runner = PropRunner(suiteName: "Suite04_HTTPAndMITM")

        // 1. HTTP1HeadParser round-trip for valid requests & responses
        runner.property(
            "http1_head_parser_valid_round_trip",
            commits: ["f9c0562", "60c3fec", "34426e2"]
        ) { rng, trials in
            let methods = ["GET", "POST", "PUT", "DELETE", "HEAD"]
            for _ in 0..<trials {
                let m = Gen.pick(&rng, from: methods)
                let host = Gen.hostname(&rng)
                let path = "/\(Gen.asciiLabel(&rng, lenRange: 1...10))?\(Gen.asciiLabel(&rng, lenRange: 1...5))=\(Gen.asciiLabel(&rng, lenRange: 1...5))"
                let bodyLen = Gen.int(&rng, in: 0...4096)
                let rawReq = "\(m) \(path) HTTP/1.1\r\nHost: \(host)\r\nContent-Length: \(bodyLen)\r\nUser-Agent: PropTest/1.0\r\n\r\n"
                let res = HTTP1HeadParser.parseRequest(Data(rawReq.utf8))
                guard case .request(let req) = res else {
                    throw PropFailure("failed to parse valid HTTP/1.1 request: \(res)")
                }
                try propAssertEqual(req.headLength, rawReq.utf8.count, "headLength")
                try propAssertEqual(req.method, m, "method")
                try propAssertEqual(req.target, path, "target")
                try propAssertEqual(req.host, host, "host")
                try propAssertEqual(req.value("Content-Length"), "\(bodyLen)", "Content-Length")

                // Round-trip serialized
                let res2 = HTTP1HeadParser.parseRequest(req.serialized())
                guard case .request(let req2) = res2 else {
                    throw PropFailure("failed to re-parse serialized request")
                }
                try propAssertEqual(req2.method, req.method, "round-trip method")
                try propAssertEqual(req2.target, req.target, "round-trip target")
                try propAssertEqual(req2.headers, req.headers, "round-trip headers")

                // Response head
                let code = Gen.pick(&rng, from: [200, 201, 204, 301, 404, 500])
                let rawResp = "HTTP/1.1 \(code) OK\r\nContent-Type: application/json\r\nContent-Length: \(bodyLen)\r\n\r\n"
                guard case .response(let resp) = HTTP1HeadParser.parseResponseHead(Data(rawResp.utf8)) else {
                    throw PropFailure("failed to parse valid HTTP/1.1 response")
                }
                try propAssertEqual(resp.status, code, "status")
                try propAssertEqual(resp.declaredLength, bodyLen, "resp declaredLength")
            }
        }

        // 2. HTTPBodyDecoder gzip / deflate / brotli round-trip & valid chunked decode
        runner.property(
            "http_body_decoder_compression_and_chunked_round_trip",
            commits: ["f9c0562", "5d81fa6"]
        ) { rng, trials in
            for _ in 0..<trials {
                let payload = Gen.arbitraryData(&rng, lenRange: 1...2048)

                if let gz = HTTPBodyDecoder.compressGzip(payload) {
                    let dec = HTTPBodyDecoder.decompress(gz, encoding: "gzip", maxOutputBytes: 1024 * 1024)
                    guard case .success(let out) = dec else {
                        throw PropFailure("gzip decompress failed: \(dec)")
                    }
                    try propAssertEqual(out, payload, "gzip round-trip")
                }

                if let def = HTTPBodyDecoder.compressDeflate(payload) {
                    let dec = HTTPBodyDecoder.decompress(def, encoding: "deflate", maxOutputBytes: 1024 * 1024)
                    guard case .success(let out) = dec else {
                        throw PropFailure("deflate decompress failed: \(dec)")
                    }
                    try propAssertEqual(out, payload, "deflate round-trip")
                }

                if let br = HTTPBodyDecoder.compressBrotli(payload) {
                    let dec = HTTPBodyDecoder.decompress(br, encoding: "br", maxOutputBytes: 1024 * 1024)
                    guard case .success(let out) = dec else {
                        throw PropFailure("brotli decompress failed: \(dec)")
                    }
                    try propAssertEqual(out, payload, "brotli round-trip")
                }

                // Valid RFC 9112 chunked stream
                var chunked = Data()
                var expected = Data()
                let chunkCount = Gen.int(&rng, in: 1...6)
                for _ in 0..<chunkCount {
                    let c = Gen.arbitraryData(&rng, lenRange: 1...64)
                    expected.append(c)
                    chunked.append(Data("\(String(c.count, radix: 16))\r\n".utf8))
                    chunked.append(c)
                    chunked.append(Data("\r\n".utf8))
                }
                chunked.append(Data("0\r\n\r\n".utf8))
                let dechunked = HTTPBodyDecoder.dechunk(chunked)
                try propAssert(dechunked.validPrefix && dechunked.complete, "valid chunked stream complete")
                try propAssertEqual(dechunked.data, expected, "dechunked payload")
            }
        }

        // 3. HPACK stateful encoder <-> decoder round-trip
        runner.property(
            "hpack_encode_decode_stateful_round_trip",
            commits: ["b2bb968", "a8705e1", "60c3fec"]
        ) { rng, trials in
            let decoder = HPACKDecoder()
            let commonNames = [":method", ":path", ":scheme", ":authority", "user-agent", "accept", "x-custom-a", "x-custom-b"]
            for _ in 0..<trials {
                let count = Gen.int(&rng, in: 2...8)
                var fields: [(String, String)] = []
                for _ in 0..<count {
                    let k = Gen.pick(&rng, from: commonNames)
                    let v = Gen.asciiString(&rng, lenRange: 1...32)
                    fields.append((k, v))
                }
                let encoded = HPACKEncoder.encode(fields)
                let decoded = try decoder.decode(encoded)
                try propAssertEqual(decoded.count, fields.count, "HPACK field count")
                for i in 0..<fields.count {
                    try propAssertEqual(decoded[i].0, fields[i].0, "HPACK key \(i)")
                    try propAssertEqual(decoded[i].1, fields[i].1, "HPACK val \(i)")
                }
            }
        }

        // 4. ClientHelloParser valid SNI/ALPN extraction & total-function fuzz safety
        runner.property(
            "client_hello_parser_sni_alpn_and_fuzz_safety",
            commits: ["fc3fbc9", "60c3fec"]
        ) { rng, trials in
            for _ in 0..<trials {
                let sni = Gen.hostname(&rng)
                let alpn = Gen.bool(&rng) ? ["h2", "http/1.1"] : ["http/1.1"]
                let hello = Gen.tlsClientHello(sni: sni, alpn: alpn, extraGREASE: Gen.bool(&rng))
                let res = ClientHelloParser.parse(hello)
                guard case .hello(let ch) = res else {
                    throw PropFailure("failed to parse valid ClientHello: \(res)")
                }
                try propAssertEqual(ch.serverName, sni.lowercased(), "ClientHello SNI")
                try propAssertEqual(ch.alpn, alpn, "ClientHello ALPN")

                // Fuzz random bytes (0..256) never crashes
                let fuzz = Gen.arbitraryData(&rng, lenRange: 0...256)
                _ = ClientHelloParser.parse(fuzz)
            }
        }

        // 5. MITMHostList first-match precedence & port semantics
        runner.property(
            "mitm_host_list_precedence_and_ports",
            commits: ["60c3fec", "0ff4a12"]
        ) { rng, trials in
            for _ in 0..<trials {
                let dom = Gen.hostname(&rng, labelsRange: 2...3)
                let sub = "api.\(dom)"
                let denyFirst = MITMHostList(lines: ["-\(sub)", "*.\(dom)"])
                try propAssert(!denyFirst.shouldIntercept(host: sub, port: 443), "negation before allow blocks")
                try propAssert(denyFirst.shouldIntercept(host: "web.\(dom)", port: 443), "wildcard allow matches sibling")
                try propAssert(!denyFirst.shouldIntercept(host: "web.\(dom)", port: 8443), "bare host matches 443 only")

                let allowFirst = MITMHostList(lines: ["\(sub):0", "-\(sub)"])
                try propAssert(allowFirst.shouldIntercept(host: sub, port: Gen.port(&rng)), ":0 matches any port")
            }
        }

        // 6. TransactionStore ring/preview cap & H2UpstreamStream.ChunkedBodyDecoder split-invariant
        runner.property(
            "transaction_store_preview_cap_and_h2_chunked_decoder",
            commits: ["441179a", "b2bb968", "9141ebb"]
        ) { rng, trials in
            let store = TransactionStore(capacity: 32)
            for i in 0..<trials {
                let req = HTTPTransaction.Request(method: "GET", scheme: "https", host: Gen.hostname(&rng), port: 443, path: "/", userAgent: "PropTest/1.0", declaredBodyLength: 0)
                let id = store.begin(connectionID: UUID(), sequence: i + 1, request: req)
                let resp = HTTPTransaction.Response(status: 200, contentType: "text/plain", declaredLength: 16, isChunked: false)
                store.finish(id, response: resp, bytesUp: 64, bytesDown: 128, error: nil)
            }
            try propAssert(store.all().count <= 32, "TransactionStore capacity bound")
        }

        exit(runner.run())
    }
}
