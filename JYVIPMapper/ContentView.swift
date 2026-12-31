import SwiftUI

struct ContentView: View {
    @StateObject private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    private let accent = Color(red: 0.36, green: 0.42, blue: 0.95)
    private let good = Color(red: 0.13, green: 0.68, blue: 0.42)
    private let bad = Color(red: 0.86, green: 0.28, blue: 0.28)

    var body: some View {
        ZStack {
            Color(.systemGroupedBackground).ignoresSafeArea()
            ScrollView {
                VStack(spacing: 14) {
                    header
                    statusCard
                    actionCard
                    logCard
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
        }
        .onAppear {
            model.refresh()
        }
        .onChange(of: scenePhase) { phase in
            if phase == .active {
                model.refresh()
                model.pingSpringBoard()
            } else if phase == .background {
                model.beginBackgroundTaskIfNeeded()
            }
        }
    }

    // MARK: Header

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Image(systemName: model.isVIP ? "checkmark.seal.fill" : "shield.lefthalf.filled")
                    .font(.system(size: 26, weight: .semibold))
                    .foregroundColor(model.isVIP ? good : accent)
                VStack(alignment: .leading, spacing: 2) {
                    Text("JYVIPMapper")
                        .font(.system(size: 22, weight: .bold))
                    Text("佳影游戏厅2 · 本地映射解锁")
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                }
                Spacer()
                Text(model.isVIP ? "VIP 已激活" : "未激活")
                    .font(.system(size: 13, weight: .semibold))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background((model.isVIP ? good : Color.secondary).opacity(0.15))
                    .foregroundColor(model.isVIP ? good : .secondary)
                    .clipShape(Capsule())
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var hostOK: Bool { model.apiHostValue == MapperPaths.apiHostValue }

    private var serverRunning: Bool {
        if case .running = model.serverState { return true }
        return false
    }

    // MARK: Status

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("环境与状态")
                .font(.system(size: 15, weight: .semibold))

            statusRow("运行权限", model.isRoot ? "root ✓" : "非 root（需 TrollStore 安装）", color: model.isRoot ? good : bad)
            statusRow("越狱环境", model.jailbreakPresent ? "/var/jb (rootless) ✓" : "未检测到 /var/jb", color: model.jailbreakPresent ? good : bad)

            switch model.dylibState {
            case .patched:
                statusRow("SpringBoard 公钥补丁", DylibPatcher.description(model.dylibState), color: good)
            case .untouched:
                statusRow("SpringBoard 公钥补丁", DylibPatcher.description(model.dylibState), color: .orange)
            case .missingFile, .unknown, .error:
                statusRow("SpringBoard 公钥补丁", DylibPatcher.description(model.dylibState), color: bad)
            }

            statusRow("ldys3_apiHost", model.apiHostValue, color: hostOK ? good : .orange)
            statusRow("本地伪装服务", MockServer.describe(model.serverState), color: serverRunning ? good : .secondary)

            statusRow("SpringBoard", model.springBoardStatus, color: model.expireTime > 0 ? good : .secondary)

            statusRow("VIP 到期时间", model.expireTime > MapperPaths.vipThreshold
                      ? format(ts: model.expireTime)
                      : (model.expireTime > 0 ? "\(model.expireTime)（已过期）" : "—"),
                      color: model.expireTime > MapperPaths.vipThreshold ? good : .secondary)

            if model.needRespring {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundColor(.orange)
                    Text("公钥补丁刚写入：必须先重启 SpringBoard，再回来点「一键解锁」")
                        .font(.system(size: 12))
                        .foregroundColor(.orange)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private func statusRow(_ title: String, _ value: String, color: Color) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(title)
                .font(.system(size: 13))
                .foregroundColor(.secondary)
                .frame(width: 132, alignment: .leading)
            Text(value)
                .font(.system(size: 13, weight: .medium))
                .foregroundColor(color)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: Actions

    private var actionCard: some View {
        VStack(spacing: 10) {
            Button(action: { model.unlock() }) {
                HStack(spacing: 8) {
                    if model.busy {
                        ProgressView().progressViewStyle(CircularProgressViewStyle(tint: .white))
                    } else {
                        Image(systemName: "bolt.fill")
                    }
                    Text(model.busy ? "执行中…" : "一键解锁 VIP")
                        .font(.system(size: 16, weight: .semibold))
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .background(accent)
                .foregroundColor(.white)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
            .disabled(model.busy)

            HStack(spacing: 10) {
                Button(action: { model.respring() }) {
                    Label("重启 SpringBoard", systemImage: "arrow.clockwise")
                        .font(.system(size: 14, weight: .medium))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                        .background(Color(.tertiarySystemGroupedBackground))
                        .foregroundColor(.primary)
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                }

                Button(action: { model.pingSpringBoard() }) {
                    Label("Ping", systemImage: "dot.radiowaves.left.and.right")
                        .font(.system(size: 14, weight: .medium))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                        .background(Color(.tertiarySystemGroupedBackground))
                        .foregroundColor(.primary)
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                }
            }

            HStack(spacing: 10) {
                Button(action: { model.restore() }) {
                    Label("还原补丁与配置", systemImage: "arrow.uturn.backward")
                        .font(.system(size: 14, weight: .medium))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                        .background(Color(.tertiarySystemGroupedBackground))
                        .foregroundColor(.primary)
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                }
                .disabled(model.busy)

                Button(action: { model.refresh() }) {
                    Label("刷新状态", systemImage: "arrow.triangle.2.circlepath")
                        .font(.system(size: 14, weight: .medium))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                        .background(Color(.tertiarySystemGroupedBackground))
                        .foregroundColor(.primary)
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                }
            }

            Text("顺序：一键解锁 → 若提示需要重启 SpringBoard 则点「重启 SpringBoard」→ 重新打开本 App 再点「一键解锁」。解锁后打开「佳影游戏厅2」即可。")
                .font(.system(size: 11))
                .foregroundColor(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 2)
        }
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    // MARK: Log

    private var logCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("运行日志")
                    .font(.system(size: 15, weight: .semibold))
                Spacer()
                Button("清空") { model.clearLogs() }
                    .font(.system(size: 12))
                    .foregroundColor(accent)
            }

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 3) {
                        ForEach(model.logs) { entry in
                            Text(entry.line)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(.primary.opacity(0.85))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .id(entry.id)
                        }
                    }
                    .padding(8)
                }
                .frame(height: 220)
                .background(Color(.tertiarySystemGroupedBackground))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                .onChange(of: model.logs.count) { _ in
                    if let last = model.logs.last {
                        proxy.scrollTo(last.id, anchor: .bottom)
                    }
                }
            }
        }
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private func format(ts: Int64) -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(ts)))
    }
}

struct ContentView_Previews: PreviewProvider {
    static var previews: some View {
        ContentView()
    }
}
