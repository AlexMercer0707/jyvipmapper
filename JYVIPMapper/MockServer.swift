import Foundation
import Network
import Security

// MARK: - JWT (RS256)

/// 用内置 2096-bit RSA 私钥签发 RS256 JWT，payload 结构与 SpringBoardService 校验的字段一致。
final class JWTIssuer {

    private let privateKey: SecKey?

    init() {
        guard let der = Data(base64Encoded: KeyMaterial.privateKeyPKCS1Base64, options: []) else {
            privateKey = nil
            return
        }
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 2096
        ]
        var error: Unmanaged<CFError>?
        privateKey = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, &error)
        if privateKey == nil, let error = error {
            NSLog("[JYVIPMapper] load private key failed: %@", String(describing: error.takeRetainedValue()))
        }
    }

    var isReady: Bool { privateKey != nil }

    func makeToken(payload: [String: Any]) -> String? {
        guard let key = privateKey else { return nil }
        let header: [String: Any] = ["alg": "RS256", "typ": "JWT"]
        guard let headerData = try? JSONSerialization.data(withJSONObject: header, options: []),
              let payloadData = try? JSONSerialization.data(withJSONObject: payload, options: []) else {
            return nil
        }
        let signingInput = JWTIssuer.base64URL(headerData) + "." + JWTIssuer.base64URL(payloadData)
        guard let message = signingInput.data(using: .utf8) else { return nil }
        var error: Unmanaged<CFError>?
        guard let rawSignature = SecKeyCreateSignature(key,
                                                       .rsaSignatureMessagePKCS1v15SHA256,
                                                       message as CFData,
                                                       &error) else {
            if let error = error {
                NSLog("[JYVIPMapper] sign failed: %@", String(describing: error.takeRetainedValue()))
            }
            return nil
        }
        let signature = rawSignature as Data
        return signingInput + "." + JWTIssuer.base64URL(signature)
    }

    static func base64URL(_ data: Data) -> String {
        return data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

// MARK: - Mock API Server

/// 监听 127.0.0.1:1203，伪装「佳影游戏厅2」后端接口。
///
/// 逆向得到的接口与响应约定：
/// - `POST /v3/user/login_or_register_with_id`、`POST /v3/user/login_with_session_token`、
///   `POST /v3/user/deposit`：响应 `{ "t": "<RS256 JWT>" }`，
///   JWT payload 需含 `success: true`、`sessionToken`、`expireTime`（Unix 秒，long）。
/// - `POST /v2/login_or_register?using_user_login_token=true`：响应 `{ "t": JWT }`，
///   JWT payload 需含 `success: true`、`sessionToken`、`type`、`expire_time`。
/// - `GET /v2/ce`（带 `Login-Token` 头）：响应 `{ "t": JWT }`，JWT payload 含 `success`、`e`。
/// - `GET /v3/app/update_info`：响应 `has_update` / `update_content` / `force_update`。
/// - `GET /v2/bundle/app/message`：响应 `success` / `has_message` / `message`。
/// - `POST /f`（ldysdaemon 的后门轮询）：返回 `{"has": false}`，不下发任何命令。
final class MockServer {

    enum State: Equatable {
        case stopped
        case starting
        case running
        case failed(String)
    }

    private(set) var state: State = .stopped {
        didSet {
            guard state != oldValue else { return }
            onLog?("服务状态: \(MockServer.describe(state))")
            onStateChange?(state)
        }
    }

    var onLog: ((String) -> Void)?
    var onStateChange: ((State) -> Void)?

    /// 已收到多少次登录类请求（用于判断 SpringBoard 是否真的打到了本服务）
    private(set) var loginServedCount = 0

    private let queue = DispatchQueue(label: "com.jy.vipmapper.server")
    private var listener: NWListener?
    private let issuer = JWTIssuer()

    private let expireUnix: Int64 = 4_102_444_800      // 2100-01-01 00:00:00 UTC
    private let expireString = "2099-12-31 23:59:59"
    private let vipType = "svip"
    private let userName = "JYVIP"

    private var sessionToken: String = MockServer.newToken()

    private static func newToken() -> String {
        return "jyvip-" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    }

    static func describe(_ s: State) -> String {
        switch s {
        case .stopped: return "已停止"
        case .starting: return "启动中"
        case .running: return "运行中 (127.0.0.1:\(MapperPaths.mockPort))"
        case .failed(let e): return "失败: \(e)"
        }
    }

    var issuerReady: Bool { issuer.isReady }

    // MARK: Lifecycle

    func start() {
        queue.async { [weak self] in
            guard let self = self else { return }
            if case .running = self.state { return }
            self.startLocked()
        }
    }

    private func startLocked() {
        guard issuer.isReady else {
            state = .failed("RSA 私钥加载失败，无法签发 JWT")
            return
        }
        stopListenerLocked()
        state = .starting

        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        let port = NWEndpoint.Port(rawValue: MapperPaths.mockPort)!

        var created: NWListener?
        // 首选：只绑定 127.0.0.1
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: port)
        created = try? NWListener(using: params)
        if created == nil {
            let fallback = NWParameters.tcp
            fallback.allowLocalEndpointReuse = true
            created = try? NWListener(using: fallback, on: port)
        }
        guard let listener = created else {
            state = .failed("无法在端口 \(MapperPaths.mockPort) 启动监听（端口可能被占用）")
            return
        }

        listener.newConnectionHandler = { [weak self] connection in
            self?.handle(connection)
        }
        listener.stateUpdateHandler = { [weak self] newState in
            guard let self = self else { return }
            switch newState {
            case .ready:
                self.state = .running
            case .failed(let error):
                self.state = .failed(error.localizedDescription)
                self.listener?.cancel()
                self.listener = nil
            case .waiting(let error):
                self.onLog?("服务等待中: \(error.localizedDescription)")
            default:
                break
            }
        }
        listener.start(queue: queue)
        self.listener = listener
    }

    private func stopListenerLocked() {
        listener?.cancel()
        listener = nil
    }

    func stop() {
        queue.async { [weak self] in
            guard let self = self else { return }
            self.stopListenerLocked()
            self.state = .stopped
        }
    }

    // MARK: Connection handling

    private func handle(_ connection: NWConnection) {
        connection.start(queue: queue)
        readRequest(connection: connection, buffer: Data())
    }

    private func readRequest(connection: NWConnection, buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            guard let self = self else { connection.cancel(); return }
            var buf = buffer
            if let data = data, !data.isEmpty { buf.append(data) }

            if error != nil {
                connection.cancel()
                return
            }

            if let parsed = MockServer.tryParse(buf) {
                self.respond(connection: connection, method: parsed.method, path: parsed.path, body: parsed.body)
                return
            }

            if isComplete {
                connection.cancel()
                return
            }
            self.readRequest(connection: connection, buffer: buf)
        }
    }

    private static func tryParse(_ buffer: Data) -> (method: String, path: String, body: Data)? {
        let sep = Data("\r\n\r\n".utf8)
        guard let headerRange = buffer.range(of: sep) else { return nil }
        let headData = buffer.subdata(in: buffer.startIndex..<headerRange.lowerBound)
        let head = String(decoding: headData, as: UTF8.self)
        let lines = head.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]).uppercased()
        let fullPath = String(parts[1])

        var contentLength = 0
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                if key == "content-length" {
                    let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    contentLength = Int(value) ?? 0
                }
            }
        }

        let bodyStart = headerRange.upperBound
        let available = buffer.endIndex - bodyStart
        guard available >= contentLength else { return nil }
        let body = buffer.subdata(in: bodyStart..<(bodyStart + contentLength))
        return (method, fullPath, body)
    }

    private func respond(connection: NWConnection, method: String, path: String, body: Data) {
        let bodyString = String(data: body, encoding: .utf8) ?? ""
        let brief = bodyString.count > 200 ? String(bodyString.prefix(200)) + "…" : bodyString
        onLog?("\(method) \(path)" + (brief.isEmpty ? "" : "  body=\(brief)"))

        let payload = route(method: method, path: path, body: bodyString)
        let jsonData: Data
        do {
            jsonData = try JSONSerialization.data(withJSONObject: payload, options: [])
        } catch {
            jsonData = Data("{\"success\":false}".utf8)
        }

        let header = "HTTP/1.1 200 OK\r\n"
            + "Content-Type: application/json; charset=utf-8\r\n"
            + "Content-Length: \(jsonData.count)\r\n"
            + "Connection: close\r\n"
            + "Server: nginx\r\n\r\n"
        var response = Data(header.utf8)
        response.append(jsonData)
        connection.send(content: response, completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    // MARK: Routing

    private func route(method: String, path: String, body: String) -> [String: Any] {
        let pathOnly = path.components(separatedBy: "?").first ?? path
        if pathOnly.contains("login_or_register") || pathOnly.contains("login_with_session_token") {
            loginServedCount += 1
        }

        // 1) ldysdaemon 的后门轮询：绝不下发命令
        if pathOnly == "/f" || pathOnly.hasSuffix("/f") {
            return ["has": false]
        }

        // 2) 账户 / 登录类接口：返回 RS256 JWT
        if pathOnly.contains("/v2/login_or_register") {
            let payload: [String: Any] = [
                "success": true,
                "username": userName,
                "type": vipType,
                "sessionToken": newSession(),
                "expire_time": expireString,
                "expireTime": expireUnix
            ]
            return jwtEnvelope(payload)
        }
        if pathOnly.contains("/v3/user/login_or_register_with_id")
            || pathOnly.contains("/v3/user/login_with_session_token")
            || pathOnly.contains("/v3/user/deposit") {
            let payload: [String: Any] = [
                "success": true,
                "username": userName,
                "type": vipType,
                "sessionToken": newSession(),
                "expire_time": expireString,
                "expireTime": expireUnix
            ]
            return jwtEnvelope(payload)
        }
        if pathOnly.contains("/v2/ce") {
            let payload: [String: Any] = [
                "success": true,
                "e": expireString,
                "expire_time": expireString,
                "expireTime": expireUnix
            ]
            return jwtEnvelope(payload)
        }

        // 3) 厂家 App 的更新 / 公告接口
        if pathOnly.contains("/v3/app/update_info") {
            return [
                "success": true,
                "has_update": false,
                "update_content": "",
                "force_update": false,
                "version_code": "2.16.54"
            ]
        }
        if pathOnly.contains("/v2/bundle/app/message") {
            return [
                "success": true,
                "has_message": false,
                "message": "",
                "has_update": false,
                "update_content": "",
                "force_update": false
            ]
        }

        // 4) 其它扩展接口（键位/分享等）：统一返回成功空壳
        if pathOnly.contains("/v2/keymap") || pathOnly.contains("/v2/share") || pathOnly.contains("/v3/") {
            return ["success": true, "reason": ""]
        }

        // 5) 默认
        return ["success": true, "ok": 1]
    }

    private func newSession() -> String {
        sessionToken = MockServer.newToken()
        return sessionToken
    }

    private func jwtEnvelope(_ payload: [String: Any]) -> [String: Any] {
        guard let token = issuer.makeToken(payload: payload) else {
            onLog?("JWT 签发失败")
            return ["success": false, "reason": "sign failed"]
        }
        return ["success": true, "t": token]
    }
}
