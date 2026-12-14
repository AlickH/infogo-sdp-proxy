import Foundation

/// QuickJS MITM 脚本引擎自检：URL/头改写、语法错误、死循环超时、内存上限。
@main
struct MITMScriptSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool,
                              _ detail: @autoclosure () -> String = "") {
        if ok { passed += 1; print("  PASS  \(name)") }
        else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }

    private static func call(_ js: OpaquePointer?, _ fn: String, _ json: String)
        -> (String?, String?) {
        var error: UnsafeMutablePointer<CChar>?
        let result = FlameJSCallJSON(js, fn, json, &error)
        let text = result.map { String(cString: $0) }
        if let result { FlameJSFreeString(result) }
        let message = error.map { value -> String in
            defer { FlameJSFreeString(value) }
            return String(cString: value)
        }
        return (text, message)
    }

    private static func create(_ source: String, memory: Int = 8 * 1024 * 1024,
                               time: Double = 0.1) -> (OpaquePointer?, String?) {
        var error: UnsafeMutablePointer<CChar>?
        let js = FlameJSCreate(source, memory, time, &error)
        let message = error.map { value -> String in
            defer { FlameJSFreeString(value) }
            return String(cString: value)
        }
        return (js, message)
    }

    private static func json(_ object: [String: Any]) -> String {
        let data = try! JSONSerialization.data(withJSONObject: object)
        return String(data: data, encoding: .utf8)!
    }

    private static func parse(_ text: String?) -> [String: Any] {
        guard let text, let data = text.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data)
                as? [String: Any] else { return [:] }
        return obj
    }

    static func main() {
        print("=== QuickJS MITM 脚本引擎自检 ===")
        let source = """
        function processRequest(ctx) {
          ctx.url = ctx.url + "?script=1";
          ctx.headers["X-Script"] = "yes";
          return ctx;
        }
        function processResponse(ctx) {
          ctx.status = 201;
          ctx.headers["X-Script-Resp"] = "yes";
          return ctx;
        }
        """
        let (js, createError) = create(source)
        check("脚本加载", js != nil, createError ?? "")
        if let js {
            let (reqText, reqError) = call(js, "processRequest", json([
                "url": "https://example.com/a", "method": "GET",
                "headers": ["A": "1"],
            ]))
            let req = parse(reqText)
            check("URL 改写", (req["url"] as? String)?.hasSuffix("?script=1") == true,
                  reqError ?? "\(req)")
            let headers = req["headers"] as? [String: Any] ?? [:]
            check("请求头改写", headers["X-Script"] as? String == "yes", "\(headers)")

            let (respText, respError) = call(js, "processResponse", json([
                "status": 200, "headers": ["B": "2"], "body": "ok",
            ]))
            let resp = parse(respText)
            check("状态码改写", resp["status"] as? Int == 201, respError ?? "\(resp)")
            let rheaders = resp["headers"] as? [String: Any] ?? [:]
            check("响应头改写", rheaders["X-Script-Resp"] as? String == "yes",
                  "\(rheaders)")
            FlameJSFree(js)
        }

        let (bad, badError) = create("function processRequest(ctx) { this is not js }")
        check("语法错误被拒", bad == nil && (badError?.isEmpty == false), badError ?? "")
        if let bad { FlameJSFree(bad) }

        let (loop, loopError) = create(
            "function processRequest(ctx) { while (true) {} }", time: 0.05)
        if let loop {
            let started = Date()
            let (out, error) = call(loop, "processRequest", json(["url": "x"]))
            let elapsed = Date().timeIntervalSince(started)
            check("死循环被超时终止", out == nil && error != nil && elapsed < 2,
                  "out=\(out ?? "nil") err=\(error ?? "nil") t=\(elapsed)")
            FlameJSFree(loop)
        } else {
            check("死循环脚本加载", false, loopError ?? "")
        }

        let (oom, oomError) = create(
            "function processRequest(ctx) { var a = new Uint8Array(50000000); a[0]=1; return ctx; }",
            memory: 4 * 1024 * 1024)
        if let oom {
            let (out, error) = call(oom, "processRequest", json(["url": "x"]))
            check("内存上限生效", out == nil && error != nil,
                  "out=\(out ?? "nil") err=\(error ?? "nil")")
            FlameJSFree(oom)
        } else {
            check("内存脚本加载", false, oomError ?? "")
        }

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
