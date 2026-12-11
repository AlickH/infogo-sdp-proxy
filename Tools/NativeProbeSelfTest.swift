import Foundation
import Network

/// 验证 DialerRegistry.probe（原生延迟探测）的运行时行为：
/// 本地 SOCKS5 服务端 + 占位目标，注册 SOCKS5 原生拨号器后测一次延迟。
@main
struct NativeProbeSelfTest {
    final class Box: @unchecked Sendable { var rtt: Double? }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== 原生延迟探测自检 ===")

        let registered = DialerRegistry.shared.register(
            policy: "probe",
            type: "socks5",
            config: ["server": "127.0.0.1", "port": "11085"]
        )
        guard registered else {
            print("FAIL 注册 SOCKS5")
            exit(1)
        }
        print("PASS 注册 SOCKS5")

        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        let started = DialerRegistry.shared.probe(
            policy: "probe",
            target: DialerRegistry.ProbeTarget(host: "127.0.0.1", port: 11086)
        ) { rtt in
            box.rtt = rtt
            sem.signal()
        }
        guard started else {
            print("FAIL probe 未启动")
            exit(1)
        }
        if sem.wait(timeout: .now() + 8) == .timedOut {
            print("FAIL 探测超时")
            exit(1)
        }
        guard let rtt = box.rtt else {
            print("FAIL 探测返回 nil")
            exit(1)
        }
        print(String(format: "PASS 原生探测 %.3f ms", rtt))
        DialerRegistry.shared.removeAll()
        exit(0)
    }
}
