import SwiftUI
import FlameShared
import WebKit

/// 二维码视图：直接加载官方登录页
/// - 页面缩放到 300 宽（官方最小宽度 375）
/// - 注入 CSS 去掉顶部灰色留白、白底贴顶
/// - 扫码后跳转必须放行（服务端靠这次请求记录扫码），收到响应后再取消渲染
struct QRContainer: View {
    let url: String
    let onScanned: () -> Void
    @State private var loaded = false

    var body: some View {
        ZStack {
            QRWebView(url: url, onLoaded: {
                withAnimation(.easeOut(duration: 0.18)) { loaded = true }
            }, onScanned: onScanned)
            .opacity(loaded && !url.isEmpty ? 1 : 0)

            if !loaded || url.isEmpty {
                ProgressView()
            }
        }
        .onChange(of: url) { _ in loaded = false }
    }
}

struct QRWebView: NSViewRepresentable {
    let url: String
    let onLoaded: () -> Void
    let onScanned: () -> Void

    static let viewSize = CGSize(width: 300, height: 352)

    func makeNSView(context: Context) -> WKWebView {
        let cfg = WKWebViewConfiguration()
        let wv = WKWebView(frame: NSRect(origin: .zero, size: Self.viewSize), configuration: cfg)
        wv.navigationDelegate = context.coordinator
        wv.autoresizingMask = [.width, .height]
        wv.pageZoom = 0.8
        return wv
    }

    func updateNSView(_ wv: WKWebView, context: Context) {
        // 禁用 WebView 自身的滚动与回弹：官方登录页在小视口里本来就能滚，
        // 嵌进固定大小的框后用户一划二维码就跑了。
        // 必须在视图已进入层级后设置，makeNSView 阶段 enclosingScrollView 还是 nil。
        if let sv = wv.enclosingScrollView {
            sv.hasHorizontalScroller = false
            sv.hasVerticalScroller = false
            sv.horizontalScrollElasticity = .none
            sv.verticalScrollElasticity = .none
            sv.drawsBackground = false
        }

        guard !url.isEmpty, context.coordinator.loadedURL != url else { return }
        context.coordinator.loadedURL = url
        context.coordinator.onLoaded = onLoaded
        context.coordinator.onScanned = onScanned
        if let u = URL(string: url) {
            wv.load(URLRequest(url: u))
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    final class Coordinator: NSObject, WKNavigationDelegate {
        var loadedURL = ""
        var onLoaded: (() -> Void)?
        var onScanned: (() -> Void)?
        private var injected = false

        /// 官方页面 body 是灰色、白卡片从 y=120 开始，这里贴顶并铺满
        private static let layoutJS = """
        (function(){
          document.body.style.background = '#ffffff';
          var panel = document.querySelector('.loginPanel');
          if (panel) { panel.style.marginTop = '-120px'; }
          document.documentElement.style.background = '#ffffff';
          // 锁死页面滚动：官方页在小视口里可滚，嵌进固定大小的框后
          // 用户一划就会把二维码拖出可视区。
          var css = document.createElement('style');
          css.textContent = 'html,body{overflow:hidden !important;' +
            'overscroll-behavior:none !important;touch-action:none !important;}';
          document.head.appendChild(css);
        })();
        """

        func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
            injected = false
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            if !injected {
                injected = true
                webView.evaluateJavaScript(Self.layoutJS, completionHandler: nil)
            }
            DispatchQueue.main.async { self.onLoaded?() }
        }

        /// 扫码后页面会跳到 redirect_uri（服务端靠这次请求记录扫码）。
        /// 该地址返回的是登录信息的原始 JSON，**绝不能让它渲染到二维码框里**。
        private static func isLoginRedirect(_ url: URL) -> Bool {
            let s = url.absoluteString
            return s.contains("/wework/user")
                || s.contains("wework%2Fuser")
                || s.contains("access/1.0/linux/json")
        }

        private static let logQueue = DispatchQueue(label: "com.alick.flame.qr.log", qos: .utility)

        /// 把每一次导航都记下来。原本靠日志才能知道扫码后到底跳到哪个地址——
        /// 拦截条件写错（路径/编码形态不符）时，JSON 就会直接显示在框里。
        private func logNav(_ tag: String, _ url: URL?) {
            let line = "[QR] \(tag) \(url?.absoluteString ?? "nil")\n"
            Self.logQueue.async {
                guard let url = SharedStore.dataDirectory?.appendingPathComponent("qr-nav.log") else { return }
                let path = url.path
                let data = Data(line.utf8)
                if let h = FileHandle(forWritingAtPath: path) {
                    h.seekToEndOfFile(); h.write(data); h.closeFile()
                } else {
                    try? data.write(to: url)
                }
            }
        }

        /// 在 action 阶段拦截：请求不发出去，页面保持二维码不动。
        /// （扫码记录由 Engine 轮询 `check` 接口完成，不依赖这次跳转。）
        func webView(_ webView: WKWebView,
                     decidePolicyFor navigationAction: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            let u = navigationAction.request.url
            logNav("action", u)
            if let u, Self.isLoginRedirect(u) {
                logNav("action → 拦截", u)
                decisionHandler(.cancel)
                DispatchQueue.main.async { self.onScanned?() }
                return
            }
            decisionHandler(.allow)
        }

        /// 兜底：若跳转以重定向形式在响应阶段到达，同样拦下。
        func webView(_ webView: WKWebView,
                     decidePolicyFor navigationResponse: WKNavigationResponse,
                     decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
            let u = navigationResponse.response.url
            logNav("response", u)
            if let u, Self.isLoginRedirect(u) {
                logNav("response → 拦截", u)
                decisionHandler(.cancel)
                DispatchQueue.main.async { self.onScanned?() }
                return
            }
            decisionHandler(.allow)
        }
    }
}
