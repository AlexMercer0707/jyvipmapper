import Foundation
import Darwin

/// 目标环境路径与常量（Dopamine rootless，iOS 15.0.1）
enum MapperPaths {
    static let jailbreakRoot = "/var/jb"
    static let springBoardDylib = "/var/jb/Library/MobileSubstrate/DynamicLibraries/SpringBoardService.dylib"
    static let springBoardDylibBackup = "/var/jb/Library/MobileSubstrate/DynamicLibraries/SpringBoardService.dylib.jyvip.bak"
    static let settingsPlist = "/var/mobile/Library/Preferences/ldys3Settings.plist"
    static let mobileUID: uid_t = 501
    static let mobileGID: gid_t = 501

    /// SpringBoardService 通过 `UserSettingsManager.apiHost` 读取该 key，默认 https://wkwk.xor.moe
    static let apiHostKey = "ldys3_apiHost"
    static let apiHostValue = "http://127.0.0.1:1203"
    static let defaultApiHost = "https://wkwk.xor.moe"

    /// 本工具伪装服务监听端口（与原始 1203 端口一致）
    static let mockPort: UInt16 = 1203

    /// SpringBoardService 判定 VIP 的时间阈值：expireTime > 0x66ac1394 (2024-08-02)
    static let vipThreshold: Int64 = 0x66ac1394

    static let killallPath = "/usr/bin/killall"

    static var jailbreakPresent: Bool {
        FileManager.default.fileExists(atPath: jailbreakRoot)
    }

    static var dylibPresent: Bool {
        FileManager.default.fileExists(atPath: springBoardDylib)
    }
}

enum PatchError: Error, CustomStringConvertible {
    case message(String)

    var description: String {
        switch self {
        case .message(let m): return m
        }
    }
}

extension Data {
    func ranges(of pattern: Data) -> [Range<Data.Index>] {
        guard !pattern.isEmpty, pattern.count <= count else { return [] }
        var result: [Range<Data.Index>] = []
        var searchStart = startIndex
        while searchStart < endIndex {
            guard let r = range(of: pattern, options: [], in: searchStart..<endIndex) else { break }
            result.append(r)
            searchStart = r.upperBound
        }
        return result
    }
}

/// `ldys3Settings`（NSUserDefaults suite，用户 mobile）读写器。
/// SpringBoardService 与 daemon 通过 `settingsUserDefaults` 读取该域。
enum PlistPatcher {

    enum ApiHostState: Equatable {
        case fileMissing
        case ok(String)          // 当前值
        case error(String)
    }

    static func readRaw() -> [String: Any] {
        guard let data = FileManager.default.contents(atPath: MapperPaths.settingsPlist),
              let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = plist as? [String: Any] else {
            return [:]
        }
        return dict
    }

    static func apiHostState() -> ApiHostState {
        guard FileManager.default.fileExists(atPath: MapperPaths.settingsPlist) else {
            return .fileMissing
        }
        let dict = readRaw()
        return .ok((dict[MapperPaths.apiHostKey] as? String) ?? "")
    }

    /// 写入 `ldys3_apiHost`，必要时创建 plist，修正属主为 mobile，然后杀掉 cfprefsd 让改动立刻从磁盘重新加载。
    @discardableResult
    static func writeApiHost(_ value: String) throws -> String {
        var dict = readRaw()
        dict[MapperPaths.apiHostKey] = value

        let data: Data
        do {
            data = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
        } catch {
            throw PatchError.message("序列化 ldys3Settings 失败: \(error.localizedDescription)")
        }

        let dir = (MapperPaths.settingsPlist as NSString).deletingLastPathComponent
        if !FileManager.default.fileExists(atPath: dir) {
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o755])
        }

        do {
            try data.write(to: URL(fileURLWithPath: MapperPaths.settingsPlist), options: .atomic)
        } catch {
            throw PatchError.message("写入 \(MapperPaths.settingsPlist) 失败: \(error.localizedDescription)")
        }

        fixOwnership()

        let kill = SystemShell.run(MapperPaths.killallPath, ["-9", "cfprefsd"])
        let verify = readRaw()[MapperPaths.apiHostKey] as? String ?? ""
        guard verify == value else {
            throw PatchError.message("写入后校验失败，当前值: \(verify.isEmpty ? "<空>" : verify)")
        }
        return "apiHost = \(verify)（cfprefsd 已刷新: \(kill.ok ? "ok" : kill.output)）"
    }

    static func restoreApiHost() throws -> String {
        if FileManager.default.fileExists(atPath: MapperPaths.settingsPlist) {
            var dict = readRaw()
            dict.removeValue(forKey: MapperPaths.apiHostKey)
            let data = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
            try data.write(to: URL(fileURLWithPath: MapperPaths.settingsPlist), options: .atomic)
            fixOwnership()
            _ = SystemShell.run(MapperPaths.killallPath, ["-9", "cfprefsd"])
            return "已移除 \(MapperPaths.apiHostKey)，恢复默认 \(MapperPaths.defaultApiHost)"
        }
        return "ldys3Settings.plist 不存在，无需还原"
    }

    private static func fixOwnership() {
        chown(MapperPaths.settingsPlist, MapperPaths.mobileUID, MapperPaths.mobileGID)
        chmod(MapperPaths.settingsPlist, 0o644)
    }
}

/// SpringBoardService.dylib 公钥补丁器：
/// 把内嵌的厂家 RS256 公钥（406 字节，两个 slice 各一处）原地替换为工具自己的公钥（同长度 406 字节），
/// 文件长度与布局不变，无需重签名（MobileSubstrate dylib 由 ellekit 注入）。
enum DylibPatcher {

    enum State: Equatable {
        case missingFile
        case untouched          // 还是厂家公钥
        case patched            // 已是工具公钥
        case unknown            // 两种都找不到（版本不匹配）
        case error(String)
    }

    static func state() -> State {
        guard let data = FileManager.default.contents(atPath: MapperPaths.springBoardDylib) else {
            return .missingFile
        }
        let vendor = Data(KeyMaterial.vendorPublicKey.utf8)
        let mapper = Data(KeyMaterial.mapperPublicKey.utf8)
        let hasVendor = !data.ranges(of: vendor).isEmpty
        let hasMapper = !data.ranges(of: mapper).isEmpty
        if hasMapper && !hasVendor { return .patched }
        if hasVendor && !hasMapper { return .untouched }
        if hasVendor && hasMapper { return .unknown }
        return .unknown
    }

    /// 首次补丁前备份原始 dylib；已存在备份则保留最早的那份。
    static func ensureBackup() throws {
        let fm = FileManager.default
        if fm.fileExists(atPath: MapperPaths.springBoardDylibBackup) { return }
        guard fm.fileExists(atPath: MapperPaths.springBoardDylib) else {
            throw PatchError.message("找不到 \(MapperPaths.springBoardDylib)")
        }
        do {
            try fm.copyItem(atPath: MapperPaths.springBoardDylib, toPath: MapperPaths.springBoardDylibBackup)
        } catch {
            throw PatchError.message("备份 dylib 失败: \(error.localizedDescription)")
        }
    }

    /// 原地替换所有厂家公钥出现位置。返回替换处数；已经是工具公钥时返回 0。
    @discardableResult
    static func apply() throws -> Int {
        guard KeyMaterial.sanityCheck else {
            throw PatchError.message("内置公钥常量长度异常（应为 406 字节）")
        }
        let path = MapperPaths.springBoardDylib
        guard let data = NSMutableData(contentsOfFile: path) else {
            throw PatchError.message("读取 \(path) 失败")
        }

        let vendor = Data(KeyMaterial.vendorPublicKey.utf8)
        let mapper = Data(KeyMaterial.mapperPublicKey.utf8)
        precondition(vendor.count == mapper.count)

        let ranges = (data as Data).ranges(of: vendor)
        if ranges.isEmpty {
            if !(data as Data).ranges(of: mapper).isEmpty {
                return 0
            }
            throw PatchError.message("dylib 内未找到厂家公钥，可能版本不匹配（期望 2.16.54）")
        }

        try ensureBackup()

        let bytes = data.mutableBytes
        for r in ranges {
            mapper.withUnsafeBytes { src in
                memcpy(bytes.advanced(by: r.lowerBound), src.baseAddress!, mapper.count)
            }
        }

        do {
            try (data as Data).write(to: URL(fileURLWithPath: path), options: .atomic)
        } catch {
            throw PatchError.message("写回 dylib 失败: \(error.localizedDescription)")
        }

        let check = state()
        guard check == .patched else {
            throw PatchError.message("写入后校验失败: \(check)")
        }
        return ranges.count
    }

    /// 用备份还原原始 dylib。
    @discardableResult
    static func restore() throws -> String {
        let fm = FileManager.default
        guard fm.fileExists(atPath: MapperPaths.springBoardDylibBackup) else {
            throw PatchError.message("没有备份文件 \(MapperPaths.springBoardDylibBackup)，无法还原")
        }
        do {
            if fm.fileExists(atPath: MapperPaths.springBoardDylib) {
                try fm.removeItem(atPath: MapperPaths.springBoardDylib)
            }
            try fm.copyItem(atPath: MapperPaths.springBoardDylibBackup, toPath: MapperPaths.springBoardDylib)
        } catch {
            throw PatchError.message("还原 dylib 失败: \(error.localizedDescription)")
        }
        let st = state()
        guard st == .untouched else {
            throw PatchError.message("还原后状态异常: \(st)")
        }
        return "已从备份还原 SpringBoardService.dylib"
    }

    static func description(_ s: State) -> String {
        switch s {
        case .missingFile: return "未找到 dylib"
        case .untouched: return "未打补丁（厂家公钥）"
        case .patched: return "已打补丁（工具公钥）"
        case .unknown: return "未识别（可能版本不匹配）"
        case .error(let e): return "错误: \(e)"
        }
    }
}
