import Foundation
import CoreFoundation
import Darwin

/// 与「佳影游戏厅2」的 SpringBoardService.dylib / ldysdaemon 通信。
///
/// 真实机制（逆向自 2.16.54）：
/// - SpringBoardService 通过 `CFNotificationCenterGetDistributedCenter()` 观察名为
///   `com.zjx.springboard.xpc.server` 的分布式通知，回调里把通知的 `object` 当 JSON 字符串解析，
///   取 `task` 字段分派：`ping` / `activate` / `startFunctioning` / `setCompatabilityMode` /
///   `replyActivationCode` / `lockKeyboardStatusChanged` / `switchWorkingMode` / `removeGame` / `resetAllSettings`。
/// - `ping` 会按请求里的 `replyServerName` 回一条 JSON（含 `tweakVersion`、`expireTime`、`pongSpringboard` 等），
///   随后若本地账户未登录，自动用 `apiHost` 请求 `POST /v3/user/login_or_register_with_id`。
/// - 该中心在 iOS 上是私有符号，必须 dlsym 获取。
final class DarwinNotifier {

    static let shared = DarwinNotifier()

    /// SpringBoardService 监听的任务入口名
    static let springBoardServer = "com.zjx.springboard.xpc.server"
    /// daemon 监听的任务入口名
    static let daemonServer = "com.zjx.ldysdaemon.xpc.server"
    /// 本工具专用回包名（写进请求的 replyServerName）
    static let replyChannel = "com.jy.vipmapper.reply"
    /// 厂家 App / tweak 使用的回包与广播名
    static let springBoardMessage = "com.zjx.springboard.message"

    private typealias GetDistributedCenterFn = @convention(c) () -> Unmanaged<CFNotificationCenter>?

    private let center: CFNotificationCenter?
    private var onMessage: ((String, [String: Any]) -> Void)?

    private init() {
        center = DarwinNotifier.loadDistributedCenter()
    }

    private static func loadDistributedCenter() -> CFNotificationCenter? {
        let handle = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY)
            ?? dlopen(nil, RTLD_LAZY)
        guard let h = handle, let sym = dlsym(h, "CFNotificationCenterGetDistributedCenter") else {
            return nil
        }
        let fn = unsafeBitCast(sym, to: GetDistributedCenterFn.self)
        return fn()?.takeUnretainedValue()
    }

    var available: Bool { center != nil }

    /// 注册分布式通知观察者。`handler` 在任意线程回调，参数为 (通知名, 解析后的 JSON 字典)。
    func startListening(_ handler: @escaping (String, [String: Any]) -> Void) {
        onMessage = handler
        guard let center = center else { return }

        let callback: CFNotificationCallback = { _, _, _, object, _ in
            guard let object = object else { return }
            let cf = Unmanaged<CFString>.fromOpaque(object).takeUnretainedValue()
            let text = cf as String
            guard let data = text.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data, options: []),
                  let dict = obj as? [String: Any] else {
                DarwinNotifier.shared.onMessage?("", ["raw": text])
                return
            }
            DarwinNotifier.shared.onMessage?("", dict)
        }

        CFNotificationCenterAddObserver(center,
                                        nil,
                                        callback,
                                        DarwinNotifier.replyChannel as CFString,
                                        nil,
                                        .deliverImmediately)
        CFNotificationCenterAddObserver(center,
                                        nil,
                                        callback,
                                        DarwinNotifier.springBoardMessage as CFString,
                                        nil,
                                        .deliverImmediately)
    }

    /// 把字典序列化成 JSON 字符串，作为 `object` 发给指定分布式通知名。
    @discardableResult
    func post(_ message: [String: Any], to name: String) -> Bool {
        guard let center = center,
              let data = try? JSONSerialization.data(withJSONObject: message, options: []),
              let json = String(data: data, encoding: .utf8) else {
            return false
        }
        let cfName = name as CFString
        let cfObject = json as CFString
        let rawObject = UnsafeRawPointer(Unmanaged.passUnretained(cfObject).toOpaque())
        CFNotificationCenterPostNotification(center,
                                             cfName,
                                             rawObject,
                                             nil,
                                             true)
        return true
    }

    /// 向 SpringBoardService 发 ping，请求它把 pong 回复到本工具的回包通道。
    @discardableResult
    func pingSpringBoard(extra: [String: Any] = [:]) -> Bool {
        var msg: [String: Any] = [
            "task": "ping",
            "replyServerName": DarwinNotifier.replyChannel
        ]
        for (k, v) in extra { msg[k] = v }
        return post(msg, to: DarwinNotifier.springBoardServer)
    }

    /// 向 ldysdaemon 发 ping（可选，仅用于状态显示）。
    @discardableResult
    func pingDaemon() -> Bool {
        return post(["task": "ping", "replyServerName": DarwinNotifier.replyChannel],
                    to: DarwinNotifier.daemonServer)
    }
}
