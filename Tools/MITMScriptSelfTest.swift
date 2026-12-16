import Foundation

/// JavaScriptCore MITM 脚本引擎自检：URL/头/状态码/正文改写、语法错误拒绝、异常 fail-open、返回值上限。
@main
struct MITMScriptSelfTest {
    nonisolated(unsafe) private static var passed = 0
    nonisolated(unsafe) private static var failed = 0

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
        print("=== JavaScriptCore MITM 脚本引擎自检 ===")
        let reqSource = """
        function processRequest(ctx) {
          ctx.url = ctx.url + "?script=1";
          ctx.headers["X-Script"] = "yes";
          if (ctx.body) { ctx.body = ctx.body + "!"; }
          return ctx;
        }
        """
        let respSource = """
        function processResponse(ctx) {
          ctx.status = 201;
          ctx.headers["X-Script-Resp"] = "yes";
          return ctx;
        }
        """
        let logs = NSLock()
        nonisolated(unsafe) var logLines: [String] = []
        let logger: @Sendable (String) -> Void = { msg in
            logs.withLock { logLines.append(msg) }
        }

        let engine = MITMScriptEngine(requestSource: reqSource, responseSource: respSource, log: logger)
        check("脚本加载", engine.isActive && engine.hasRequestScript && engine.hasResponseScript)

        let reqOut = engine.processRequest(.init(
            url: "https://example.com/a", method: "GET",
            headers: ["A": "1"], body: "hello"
        ))
        check("URL 改写", reqOut?.url.hasSuffix("?script=1") == true, "\(String(describing: reqOut))")
        check("请求头改写", reqOut?.headers["X-Script"] == "yes", "\(String(describing: reqOut))")
        check("请求正文改写", reqOut?.body == "hello!", "\(String(describing: reqOut))")

        let respOut = engine.processResponse(.init(
            status: 200, headers: ["B": "2"], body: "ok"
        ))
        check("状态码改写", respOut?.status == 201, "\(String(describing: respOut))")
        check("响应头改写", respOut?.headers["X-Script-Resp"] == "yes", "\(String(describing: respOut))")

        let badEngine = MITMScriptEngine(
            requestSource: "function processRequest(ctx) { this is not js }",
            responseSource: "", log: logger
        )
        check("语法错误被拒", !badEngine.hasRequestScript && !badEngine.isActive)

        let throwEngine = MITMScriptEngine(
            requestSource: "function processRequest(ctx) { throw new Error('boom'); }",
            responseSource: "", log: logger
        )
        let throwOut = throwEngine.processRequest(.init(url: "https://example.com", method: "GET", headers: [:]))
        check("运行期异常 fail-open", throwOut == nil)

        let oversizedEngine = MITMScriptEngine(
            requestSource: "function processRequest(ctx) { ctx.body = 'a'.repeat(600000); return ctx; }",
            responseSource: "", log: logger
        )
        let overOut = oversizedEngine.processRequest(.init(url: "https://example.com", method: "GET", headers: [:]))
        check("正文超 512 KiB 被拒", overOut == nil)

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
