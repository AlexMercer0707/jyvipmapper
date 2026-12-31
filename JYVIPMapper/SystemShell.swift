import Foundation
import Darwin

struct ShellResult {
    let status: Int32
    let output: String

    var ok: Bool { status == 0 }
}

/// 以 root 身份通过 posix_spawn 调用系统命令（仅 TrollStore 安装、以 root 运行的 App 有效）。
enum SystemShell {

    static var isRoot: Bool { getuid() == 0 }

    static var uidDescription: String { "uid=\(getuid()) euid=\(geteuid())" }

    /// 同步执行命令并返回 (退出码, 合并后的 stdout/stderr)。
    @discardableResult
    static func run(_ launchPath: String, _ arguments: [String] = [], timeout: TimeInterval = 8) -> ShellResult {
        guard FileManager.default.isExecutableFile(atPath: launchPath) else {
            return ShellResult(status: -2, output: "可执行文件不存在: \(launchPath)")
        }

        var fds: [Int32] = [0, 0]
        guard pipe(&fds) == 0 else {
            return ShellResult(status: -1, output: "pipe() 失败")
        }

        var fileActions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fileActions)
        posix_spawn_file_actions_adddup2(&fileActions, fds[1], STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&fileActions, fds[1], STDERR_FILENO)
        posix_spawn_file_actions_addclose(&fileActions, fds[0])
        posix_spawn_file_actions_addclose(&fileActions, fds[1])

        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)

        var argv: [UnsafeMutablePointer<CChar>?] = ([launchPath] + arguments).map { strdup($0) }
        argv.append(nil)

        let env = [
            "PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME=/var/mobile",
            "USER=mobile",
            "LANG=en_US.UTF-8"
        ]
        var envp: [UnsafeMutablePointer<CChar>?] = env.map { strdup($0) }
        envp.append(nil)

        var pid: pid_t = 0
        let rc = posix_spawn(&pid, launchPath, &fileActions, &attr, argv, envp)

        argv.forEach { if let p = $0 { free(p) } }
        envp.forEach { if let p = $0 { free(p) } }
        posix_spawn_file_actions_destroy(&fileActions)
        posix_spawnattr_destroy(&attr)

        guard rc == 0 else {
            close(fds[0])
            close(fds[1])
            return ShellResult(status: rc, output: "posix_spawn 失败 rc=\(rc)")
        }

        close(fds[1])

        var output = Data()
        let fd = fds[0]
        let deadline = Date().addingTimeInterval(timeout)
        var buf = [UInt8](repeating: 0, count: 4096)

        while true {
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 { break }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = poll(&pfd, 1, Int32(max(1, remaining * 1000)))
            if ready <= 0 { break }
            let n = read(fd, &buf, buf.count)
            if n > 0 {
                output.append(buf, count: n)
            } else {
                break
            }
        }
        close(fd)

        var status: Int32 = 0
        waitpid(pid, &status, 0)

        let text = String(data: output, encoding: .utf8) ?? ""
        return ShellResult(status: status, output: text.trimmingCharacters(in: .whitespacesAndNewlines))
    }
}
