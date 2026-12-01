// SPDX-License-Identifier: MIT
import Foundation
import CryptoKit

enum ClientUpdateError: LocalizedError {
    case invalidDocument, invalidResponse, accessEnded, network, localChanges(String), versionChoiceRequired(String), activeVPN, busy
    var errorDescription: String? {
        switch self {
        case .invalidDocument: return "Документ обновления повреждён или не относится к VPN013. Существующие конфигурации сохранены."
        case .invalidResponse: return "Не удалось проверить полный ответ сервера обновлений. Существующие конфигурации сохранены."
        case .accessEnded: return "Доступ к обновлению заявки закончился или отозван. Откройте «Мои заявки» в боте."
        case .network: return "Сервис обновлений недоступен. Проверьте интернет и повторите позже."
        case .localChanges(let name): return "Профиль «\(name)» изменён вручную. Обновление остановлено, чтобы сохранить ваши настройки."
        case .versionChoiceRequired(let name): return "Для профиля «\(name)» нужно уточнить версию AmneziaWG. Повторно импортируйте ZIP заявки и выберите версию. Существующие профили сохранены."
        case .activeVPN: return "Обновление загружено. Оно применится после отключения VPN и автоподключения, когда приложение открыто."
        case .busy: return "Обновление уже выполняется."
        }
    }
}

enum ClientUpdateProtocol {
    // A previous client could commit a renamed snapshot while keeping the old local label.
    static func lithuanianDefault(serverID: String, offered: String, current: String, order: String) -> String? {
        guard serverID == "ma_ge", ["Lithuania", "Литва"].contains(offered) else { return nil }
        for previous in ["Georgia", "Грузия"] {
            if current == previous { return offered }
            let prefix = previous + " · " + order.prefix(4) + "-"
            guard current.hasPrefix(prefix) else { continue }
            let suffix = String(current.dropFirst(prefix.count))
            if let number = Int(suffix), number > 0, String(number) == suffix {
                return offered + " · " + order.prefix(4) + "-" + suffix
            }
        }
        return nil
    }
    static let manifestName = "VPN013-Access"
    static let origins = ["https://connect.vpn555.shop:8443", "https://connect.vpn555.shop:8444"]
    static let releasePath = "/client/releases/vpn013-wg/ios"
    static let releaseCatalog = "https://vpn013.com/miniapp/releases/vpn013-wg/ios"
    static let maximumResponseBytes = 1_048_576
    // Existing profiles keep their actual mode; new ambiguous profiles require
    // a per-server explicit choice before any profile or registry mutation.
    static func legacyChoice(ambiguous: Bool, explicit: Bool?, existing: Bool?, name: String) throws -> Bool? {
        guard ambiguous else { return nil }
        if let explicit = explicit { return explicit }
        if let existing = existing { return existing }
        throw ClientUpdateError.versionChoiceRequired(name)
    }
    static func digest(_ value: String) -> String { SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined() }
    static func validID(_ value: String) -> Bool { value.range(of: "^[a-f0-9]{12}$", options: .regularExpression) != nil }
    static func validHash(_ value: String) -> Bool { value.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil }
    static func validToken(_ value: String) -> Bool { value.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil }
}

struct ClientServer: Codable, Equatable {
    let id: String
    let name: String
    let config: String
    func validate() throws {
        guard id.range(of: "^[A-Za-z0-9_-]{1,64}$", options: .regularExpression) != nil,
              !name.isEmpty, name.count <= 128, !name.contains(where: { $0.isNewline || $0.isASCII && $0.asciiValue! < 32 }),
              !config.isEmpty, config.utf8.count <= 65_536 else { throw ClientUpdateError.invalidDocument }
    }
}

struct ClientSnapshot: Codable {
    let schema: Int
    let kind: String
    let orderID: String
    let expiry: Int64
    let revision: String
    let complete: Bool
    let servers: [ClientServer]
    func validate(orderID expected: String? = nil) throws {
        guard schema == 1, kind == "vpn013-awg", ClientUpdateProtocol.validID(orderID), expected == nil || expected == orderID,
              complete, (1...50).contains(servers.count), ClientUpdateProtocol.validHash(revision), expiry > 0,
              Set(servers.map { $0.id }).count == servers.count, Set(servers.map { $0.name }).count == servers.count else { throw ClientUpdateError.invalidDocument }
        try servers.forEach { try $0.validate() }
        // The digest binds the authoritative roster, names and exact configuration bytes.
        let expectedDigest = ClientUpdateProtocol.digest(servers.map { $0.id + "\n" + $0.name + "\n" + $0.config + "\n" }.joined())
        guard revision == expectedDigest else { throw ClientUpdateError.invalidDocument }
    }
}

struct ClientAccessDocument: Codable {
    let schema: Int
    let kind: String
    let capability: String
    let snapshot: ClientSnapshot
    var trial: ClientTrialMetadata? = nil
    func validate() throws {
        guard schema == 1, kind == "vpn013-access", ClientUpdateProtocol.validToken(capability) else { throw ClientUpdateError.invalidDocument }
        try snapshot.validate()
        try trial?.validate()
    }
    static func decode(_ data: Data) throws -> Self {
        guard data.count <= ClientUpdateProtocol.maximumResponseBytes else { throw ClientUpdateError.invalidDocument }
        let value = try JSONDecoder().decode(Self.self, from: data)
        try value.validate()
        return value
    }
}

struct ClientTrialMetadata: Codable {
    let durationSeconds: Int64
    let renewalURL: String
    func validate() throws {
        guard durationSeconds == 259200, Self.validRenewalURL(renewalURL) else { throw ClientUpdateError.invalidDocument }
    }
    static func validRenewalURL(_ value: String) -> Bool {
        value.range(of: "^https://t\\.me/vpn013_com_bot\\?start=trial_[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil
    }
}

struct ClientNativeTrialInfo: Codable {
    let schema: Int
    let kind: String
    let app: String
    let orderID: String
    let state: String
    let issuedAt: Int64
    let expiresAt: Int64
    let serverTime: Int64
    let durationSeconds: Int64
    let isTrial: Bool
    let renewalURL: String
    var ticket: String? = nil
    func validate(previous: Self? = nil) throws {
        guard schema == 1, kind == "vpn013-native-trial", app == "vpn013-wg", ClientUpdateProtocol.validID(orderID),
              ["provisioning", "active", "revoking", "revoked", "expired"].contains(state),
              issuedAt > 0, expiresAt > 0, serverTime > 0, durationSeconds == 259200,
              !isTrial || expiresAt.subtractingReportingOverflow(issuedAt) == (259200000, false),
              ClientTrialMetadata.validRenewalURL(renewalURL), ticket == nil || ClientUpdateProtocol.validToken(ticket!),
              previous == nil || (previous!.orderID == orderID && previous!.renewalURL == renewalURL) else { throw ClientUpdateError.invalidResponse }
    }
}

struct ClientNativeTrialState: Codable {
    var requestID: String
    var ticket: String? = nil
    var info: ClientNativeTrialInfo? = nil
    var serverOffset: Int64 = 0
    static func fresh() -> Self {
        let random = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        return .init(requestID: random.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: ""))
    }
}

struct ClientAppRelease: Codable {
    let schema: Int
    let app: String
    let platform: String
    let version: String
    let build: Int
    let downloadURL: String
    let sha256: String
    let notes: String
    private static func validDownloadPath(_ url: URL) -> Bool {
        let prefix = "/2njz45z86r-commits/vpn013-wg-ios/releases/download/"
        guard url.path.hasPrefix(prefix),
              URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath == url.path else { return false }
        let parts = url.path.dropFirst(prefix.count).split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, parts.allSatisfy({ (1...128).contains($0.utf8.count) }) else { return false }
        let asciiLettersAndDigits = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        let safeCharacters = asciiLettersAndDigits.union(CharacterSet(charactersIn: "._-"))
        return parts.allSatisfy { part in
            guard let first = part.unicodeScalars.first, asciiLettersAndDigits.contains(first) else { return false }
            return part.unicodeScalars.allSatisfy { safeCharacters.contains($0) }
        } && parts[1].hasSuffix(".ipa")
    }
    func validate() throws {
        guard schema == 1, app == "vpn013-wg", platform == "ios", build > 0,
              version.range(of: "^[0-9]+[.][0-9]+[.][0-9]+$", options: .regularExpression) != nil,
              ClientUpdateProtocol.validHash(sha256), notes.count <= 2000,
              let url = URL(string: downloadURL), url.scheme == "https", url.host == "github.com", url.user == nil, url.password == nil,
              url.port == nil || url.port == 443, url.query == nil, url.fragment == nil,
              Self.validDownloadPath(url) else { throw ClientUpdateError.invalidResponse }
    }
    func isNewer(version current: String, build currentBuild: Int) -> Bool {
        let comparison = version.compare(current, options: .numeric)
        return comparison == .orderedDescending || comparison == .orderedSame && build > currentBuild
    }
}

/// Only bound profile IDs are eligible for deletion. Names never confer ownership.
struct ClientRosterPlan {
    let added: [ClientServer]
    let retained: [ClientServer]
    let removedIDs: [String]
    static func mappingComplete(_ profileIDs: [String: String], snapshot: ClientSnapshot, availableProfileIDs: Set<String>) -> Bool {
        let expected = Set(snapshot.servers.map { $0.id })
        let actual = Set(profileIDs.values)
        return Set(profileIDs.keys) == expected && actual.count == profileIDs.count && actual.isSubset(of: availableProfileIDs)
    }
    init(previousIDs: Set<String>, snapshot: ClientSnapshot) throws {
        try snapshot.validate()
        let current = Set(snapshot.servers.map { $0.id })
        added = snapshot.servers.filter { !previousIDs.contains($0.id) }
        retained = snapshot.servers.filter { previousIDs.contains($0.id) }
        removedIDs = previousIDs.subtracting(current).sorted()
    }
}

/// Bounded response, ephemeral session, strict system TLS, no redirects or cookies.
final class ClientHTTPTask: NSObject, URLSessionDataDelegate {
    private var session: URLSession?
    private var contents = Data()
    private var response: HTTPURLResponse?
    private var failed = false
    private let maximumBytes: Int
    private let mimeType: String
    private let acceptedStatuses: Set<Int>
    private let completion: (Result<Data, Error>) -> Void
    init(request: URLRequest, maximumBytes: Int = ClientUpdateProtocol.maximumResponseBytes, mimeType: String = "application/json", acceptedStatuses: Set<Int> = [200], publicCatalog: Bool = false, completion: @escaping (Result<Data, Error>) -> Void) {
        self.maximumBytes = maximumBytes; self.mimeType = mimeType; self.acceptedStatuses = acceptedStatuses
        self.completion = completion
        super.init()
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = publicCatalog ? 8 : 95
        config.timeoutIntervalForResource = publicCatalog ? 12 : 100
        config.httpShouldSetCookies = false
        config.urlCache = nil
        session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        session?.dataTask(with: request).resume()
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse, completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        self.response = response as? HTTPURLResponse
        guard response.expectedContentLength <= maximumBytes else { failed = true; completionHandler(.cancel); return }
        completionHandler(.allow)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard data.count <= maximumBytes - contents.count else { failed = true; dataTask.cancel(); return }
        contents.append(data)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        defer { session.finishTasksAndInvalidate(); self.session = nil }
        let result: Result<Data, Error>
        if failed { result = .failure(ClientUpdateError.invalidResponse) }
        else if let error = error { result = .failure(error) }
        else if let response = response, [401, 403, 410].contains(response.statusCode) { result = .failure(ClientUpdateError.accessEnded) }
        else if let response = response, acceptedStatuses.contains(response.statusCode), response.mimeType == mimeType { result = .success(contents) }
        else { result = .failure(ClientUpdateError.invalidResponse) }
        DispatchQueue.main.async { self.completion(result) }
    }
    func cancel() { session?.invalidateAndCancel() }
    static func request(path: String, capability: String? = nil, body: Data? = nil, originIndex: Int = 0, completion: @escaping (Result<Data, Error>) -> Void) {
        let publicCatalog = path == ClientUpdateProtocol.releasePath
        guard !publicCatalog || (capability == nil && body == nil) else { completion(.failure(ClientUpdateError.invalidDocument)); return }
        let serviceURLs = ClientUpdateProtocol.origins.map { $0 + path }
        let targets = publicCatalog ? [ClientUpdateProtocol.releaseCatalog] + serviceURLs : serviceURLs
        guard targets.indices.contains(originIndex), path.hasPrefix("/client/"), let url = URL(string: targets[originIndex]) else { completion(.failure(ClientUpdateError.network)); return }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let capability = capability {
            guard ClientUpdateProtocol.validToken(capability) else { completion(.failure(ClientUpdateError.invalidDocument)); return }
            request.httpMethod = "POST"
            request.setValue("Bearer " + capability, forHTTPHeaderField: "Authorization")
            request.httpBody = body ?? Data()
            if body != nil { request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        }
        _ = ClientHTTPTask(request: request, publicCatalog: publicCatalog) { result in
            let checked = result.flatMap { data -> Result<Data, Error> in
                guard publicCatalog else { return .success(data) }
                do {
                    try JSONDecoder().decode(ClientAppRelease.self, from: data).validate()
                    return .success(data)
                } catch {
                    return .failure(ClientUpdateError.invalidResponse)
                }
            }
            if case .failure(let error) = checked, (publicCatalog || !(error is ClientUpdateError)), originIndex + 1 < targets.count {
                Self.request(path: path, capability: capability, body: body, originIndex: originIndex + 1, completion: completion)
            } else { completion(checked) }
        }
    }
}
