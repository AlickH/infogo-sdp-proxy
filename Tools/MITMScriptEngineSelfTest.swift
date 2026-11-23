import Foundation

/// Swift 封装层的自检：请求/响应改写、失败 fail-open、脚本互不污染。
@main
struct MITMScriptEngineSelfTest {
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

    static func main() {
        print("=== MITM 脚本 Swift 封装自检 ===")
        let engine = MITMScriptEngine(
            requestSource: """
            function processRequest(ctx) {
              ctx.url = ctx.url + "?from=script";
              ctx.method = "POST";
              ctx.headers["X-Script"] = "req";
              return ctx;
            }
            """,
            responseSource: """
            function processResponse(ctx) {
              ctx.status = 201;
              ctx.headers["X-Script"] = "resp";
              return ctx;
            }
            """,
            log: { print("    [log] \($0)") })
        check("引擎激活", engine.isActive)

        let request = engine.processRequest(.init(
            url: "https://example.com/a", method: "GET",
            headers: ["A": "1"]))
        check("请求 URL 改写",
              request?.url.hasSuffix("?from=script") == true,
              request?.url ?? "nil")
        check("请求方法改写", request?.method == "POST", request?.method ?? "nil")
        check("请求头改写", request?.headers["X-Script"] == "req",
              "\(String(describing: request?.headers))")

        let response = engine.processResponse(.init(
            status: 200, headers: ["B": "2"]))
        check("响应状态改写", response?.status == 201,
              "\(String(describing: response?.status))")
        check("响应头改写", response?.headers["X-Script"] == "resp",
              "\(String(describing: response?.headers))")

        let broken = MITMScriptEngine(
            requestSource: "function processRequest(ctx) { throw new Error('boom') }",
            responseSource: "", log: { _ in })
        let unchanged = broken.processRequest(.init(
            url: "https://example.com", method: "GET", headers: [:]))
        check("脚本抛错时 fail-open", unchanged == nil)
        check("响应脚本为空时不做处理",
              broken.processResponse(.init(status: 200, headers: [:])) == nil)

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
