import Foundation
import SwiftUI
import UIKit

struct LogEntry: Identifiable {
    let id = UUID()
    let time: Date
    let text: String

    var line: String {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return "[\(f.string(from: time))] \(text)"
    }
}

final class AppModel: ObservableObject {

    @Published var logs: [LogEntry] = []
    @Published var isRoot = false
    @Published var jailbreakPresent = false
    @Published var dylibState: DylibPatcher.State = .missingFile
    @Published var apiHostValue: String = ""
    @Published var serverState: MockServer.State = .stopped
    @Published var springBoardStatus: String = "未连接"
    @Published var expireTime: Int64 = 0
    @Published var busy = false
    @Published var needRespring = false
    @Published var isVIP = false
    @Published var backgroundRemaining: String = ""

    private let server = MockServer()
    private let notifier = DarwinNotifier.shared
    private var bgTask: UIBackgroundTaskIdentifier = .invalid

    init() {
        server.onLog = { [weak self] msg in
            DispatchQueue.main.async { self?.append(msg) }
        }
        server.onStateChange = { [weak self] st in
            DispatchQueue.main.async { self?.serverState = st }
        }
        notifier.startListening { [weak self] _, dict in
            DispatchQueue.main.async { self?.handleIncoming(dict) }
        }
        refresh()
    }

    // MARK: Logging

    func append(_ text: String) {
        logs.append(LogEntry(time: Date(), text: text))
        if logs.count > 300 { logs.removeFirst(logs.count - 300) }
    }

    func clearLogs() {
        logs.removeAll()
    }

    // MARK: Status

    func refresh() {
        isRoot = SystemShell.isRoot
        jailbreakPresent = MapperPaths.jailbreakPresent
        dylibState = DylibPatcher.state()
        switch PlistPatcher.apiHostState() {
        case .fileMissing: apiHostValue = "<无配置文件>"
        case .ok(let v): apiHostValue = v.isEmpty ? "<未设置>" : v
        case .error(let e): apiHostValue = "错误: \(e)"
        }
        serverState = server.state
        isVIP = expireTime > MapperPaths.vipThreshold
    }

    private func handleIncoming(_ dict: [String: Any]) {
        if let task = dict["task"] as? String, task == "userInfoChanged" {
            if let n = dict["expireTime"] as? NSNumber {
                expireTime = n.int64Value
            }
            append("收到 userInfoChanged: \(dict)")
            refresh()
            return
        }

        if dict["pongSpringboard"] != nil || dict["pongDaemon"] != nil || dict["pongBackboardd"] != nil {
            if let n = dict["expireTime"] as? NSNumber {
                expireTime = n.int64Value
            }
            let version = (dict["tweakVersion"] as? String) ?? (dict["tweakVersion"] as? NSNumber).map { "\($0)" } ?? "?"
            if dict["pongSpringboard"] != nil {
                springBoardStatus = "在线 · tweak \(version) · expireTime \(expireTime)"
            }
            append("收到回包: \(dict)")
            refresh()
            return
        }

        if dict["raw"] != nil {
            append("收到非 JSON 通知: \(dict["raw"] ?? "")")
        } else if !dict.isEmpty {
            append("收到通知: \(dict)")
        }
    }

    // MARK: Actions

    private func validateEnvironment() -> Bool {
        guard SystemShell.isRoot else {
            append("错误: 当前不是 root（\(SystemShell.uidDescription)）。请用 TrollStore 安装本 App。")
            return false
        }
        guard MapperPaths.jailbreakPresent else {
            append("错误: 未检测到 /var/jb，本工具仅支持 Dopamine rootless 越狱。")
            return false
        }
        guard MapperPaths.dylibPresent else {
            append("错误: 未找到 \(MapperPaths.springBoardDylib)，请先安装「佳影游戏厅2」deb。")
            return false
        }
        guard notifier.available else {
            append("错误: 无法获取分布式通知中心（CFNotificationCenterGetDistributedCenter）。")
            return false
        }
        return true
    }

    /// 一键解锁：打公钥补丁 → 写 apiHost → 启动本地伪装服务 → ping 触发 SpringBoard 自动登录。
    func unlock() {
        guard !busy else { return }
        busy = true
        append("===== 开始解锁 =====")

        guard validateEnvironment() else {
            busy = false
            refresh()
            return
        }
        append("环境正常: root ✓  /var/jb ✓  dylib ✓  通知中心 ✓")

        // 1) 公钥补丁
        let currentDylibState = DylibPatcher.state()
        dylibState = currentDylibState
        do {
            switch currentDylibState {
            case .untouched:
                let count = try DylibPatcher.apply()
                append("公钥补丁写入完成（原地替换 \(count) 处，已备份到 \(MapperPaths.springBoardDylibBackup)）")
                needRespring = true
            case .patched:
                append("公钥补丁已存在，跳过写入")
            case .missingFile:
                append("错误: dylib 不存在")
                busy = false; refresh(); return
            case .unknown, .error:
                append("错误: dylib 状态无法识别（可能不是 2.16.54 版本）")
                busy = false; refresh(); return
            }
        } catch {
            append("公钥补丁失败: \(error)")
            busy = false; refresh(); return
        }

        // 2) apiHost
        do {
            append(try PlistPatcher.writeApiHost(MapperPaths.apiHostValue))
        } catch {
            append("写入 apiHost 失败: \(error)")
            busy = false; refresh(); return
        }

        // 3) 伪装服务
        server.start()

        // 4) 等监听就绪后 ping，触发 SpringBoard 自动登录
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) { [weak self] in
            self?.pingSpringBoard()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.2) { [weak self] in
            self?.pingSpringBoard()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3.8) { [weak self] in
            self?.evaluateResult()
            self?.busy = false
            self?.refresh()
        }
    }

    func pingSpringBoard() {
        guard notifier.available else {
            append("分布式通知不可用，无法 ping")
            return
        }
        let ok = notifier.pingSpringBoard()
        append(ok ? "ping → \(DarwinNotifier.springBoardServer)（replyServerName=\(DarwinNotifier.replyChannel)）"
                  : "ping 发送失败")
    }

    private func evaluateResult() {
        refresh()
        if expireTime > MapperPaths.vipThreshold {
            append("✅ 解锁成功：expireTime=\(expireTime)（\(formatDate(expireTime))），SpringBoard 已进入已登录状态")
            return
        }
        let served = server.loginServedCount
        if served == 0 && !needRespring {
            append("未收到登录请求：请确认「佳影游戏厅2」deb 已安装并启用 SpringBoardService.dylib，或尝试手动点一次「ping」")
        } else if needRespring {
            append("登录请求已到达本地服务(\(served) 次)，但 SpringBoard 进程仍在使用旧公钥。请先点「重启 SpringBoard」，重新打开本 App 再点「一键解锁」")
        } else {
            append("登录请求已到达(\(served) 次) 但未生效：可尝试重启 SpringBoard 后再解锁")
        }
    }

    /// 注销 SpringBoard，让 ellekit 重新加载打过补丁的 SpringBoardService.dylib。
    func respring() {
        append("执行 killall -9 SpringBoard（注销）…")
        let r = SystemShell.run(MapperPaths.killallPath, ["-9", "SpringBoard"])
        append("killall 返回 \(r.status) \(r.output)")
        needRespring = false
        append("注销完成。若本 App 被关闭，请重新打开后点「一键解锁」。")
    }

    /// 还原：恢复原版 dylib 与 apiHost 配置。
    func restore() {
        guard !busy else { return }
        busy = true
        append("===== 开始还原 =====")
        server.stop()
        do {
            append(try DylibPatcher.restore())
        } catch {
            append("还原 dylib 失败: \(error)")
        }
        do {
            append(try PlistPatcher.restoreApiHost())
        } catch {
            append("还原配置失败: \(error)")
        }
        refresh()
        append("还原完成，点「重启 SpringBoard」使原版 dylib 生效。")
        busy = false
    }

    // MARK: Background keep-alive

    func beginBackgroundTaskIfNeeded() {
        guard bgTask == .invalid else { return }
        bgTask = UIApplication.shared.beginBackgroundTask(withName: "JYVIPMapperServer") { [weak self] in
            DispatchQueue.main.async {
                self?.endBackgroundTask()
                self?.append("后台保活到期，服务已挂起（回到前台会自动继续）")
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            self?.refreshBackgroundRemaining()
        }
    }

    private func refreshBackgroundRemaining() {
        let left = UIApplication.shared.backgroundTimeRemaining
        backgroundRemaining = left.isFinite ? String(format: "%.0fs", left) : "∞"
        if bgTask != .invalid { DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in self?.refreshBackgroundRemaining() } }
    }

    func endBackgroundTask() {
        guard bgTask != .invalid else { return }
        UIApplication.shared.endBackgroundTask(bgTask)
        bgTask = .invalid
        backgroundRemaining = ""
    }

    private func formatDate(_ ts: Int64) -> String {
        let d = Date(timeIntervalSince1970: TimeInterval(ts))
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f.string(from: d)
    }
}
