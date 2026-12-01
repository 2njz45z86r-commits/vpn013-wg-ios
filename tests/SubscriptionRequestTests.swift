// No actual network or live subscription. URLProtocol intercepts every request.
import Foundation
import Dispatch

final class SyntheticSubscriptionProtocol: URLProtocol {
    static let lock = NSLock()
    static var requests: [URLRequest] = []
    static var scenario = 0
    static var fullPublisherResponse = Data()
    static let compatibilityResponse = Data("synthetic-uri-list".utf8)
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.lock(); Self.requests.append(request); let scenario = Self.scenario; let index = Self.requests.count; Self.lock.unlock()
        let status = scenario == 1 && index == 1 ? 406 : scenario == 2 ? 403 : 200
        let headers = scenario == 3 ? ["Content-Length": String(ProxyImport.maximumBytes + 1)] : [:]
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        let compatibility = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?.queryItems?.contains(URLQueryItem(name: "format", value: "uri")) == true
        client?.urlProtocol(self, didLoad: compatibility ? Self.compatibilityResponse : Self.fullPublisherResponse)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func reset(_ scenario: Int) { lock.lock(); self.scenario = scenario; requests = []; lock.unlock() }
    static func snapshot() -> [URLRequest] { lock.lock(); defer { lock.unlock() }; return requests }
}

@main struct SubscriptionRequestTests {
    static var checks = 0
    static var retained: ProxySubscriptionDownload?
    static var identity = ""
    static let directory = FileManager.default.temporaryDirectory.appendingPathComponent("VPN013-subscription-test-" + UUID().uuidString, isDirectory: true)
    static let original = URL(string: "https://connect.vpn555.shop:8443/sub/" + String(repeating: "A", count: 43))!
    static func expect(_ value: Bool) { checks += 1; precondition(value, "Subscription request invariant") }
    static func main() throws {
        guard CommandLine.arguments.count == 2 else { preconditionFailure("Missing synthetic full publisher response") }
        SyntheticSubscriptionProtocol.fullPublisherResponse = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        let wrapped = "blacktemple://import/" + original.absoluteString + "?client=a%2Bb"
        expect(try VPN013SubscriptionRequest.importText(wrapped) == original.absoluteString + "?client=a%2Bb")
        let encoded = original.absoluteString.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        expect(try VPN013SubscriptionRequest.importText("BLACKTEMPLE://IMPORT/" + encoded) == original.absoluteString)
        expect(try VPN013SubscriptionRequest.importText("vless://synthetic") == "vless://synthetic")
        for payload in ["http://example.invalid/a", "https://user:pass@example.invalid/a", "file:///tmp/a", "blacktemple://import/https://example.invalid/a"] {
            do { _ = try VPN013SubscriptionRequest.importText("blacktemple://import/" + payload); preconditionFailure("Unsafe wrapped URL accepted") }
            catch { checks += 1 }
        }
        for kind in [VPN013ConnectionKind.happ, .incy, .blacktemple] {
            let target = original.absoluteString + "?key=a%2Bb&format=uri"
            let payload = target.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
            let handoff = try VPN013ImportLink.parse(URL(string: "vpn013://import/" + kind.rawValue + "#" + payload)!)
            expect(handoff.kind == kind && handoff.text == target)
        }
        expect(try VPN013ImportLink.parse(URL(string: "vpn013://import/amneziawg")!).kind == .amneziawg)
        for link in ["vpn013://import/unknown", "vpn013://import/happ", "vpn013://import/happ#http%3A%2F%2Fexample.invalid", "vpn013://user@import/happ#https%3A%2F%2Fexample.invalid", "vpn013://import/amneziawg#https%3A%2F%2Fexample.invalid", "vpn013://import/happ?extra=1#https%3A%2F%2Fexample.invalid"] {
            do { _ = try VPN013ImportLink.parse(URL(string: link)!); preconditionFailure("Invalid handoff accepted") }
            catch { checks += 1 }
        }
        for prefix in ["happ://add/", "incy://import/"] {
            expect(try VPN013SubscriptionRequest.importText(prefix + original.absoluteString + "?key=a%2Bb") == original.absoluteString + "?key=a%2Bb")
        }
        identity = try VPN013SubscriptionIdentity.identifier(for: "Publisher.example.invalid", directory: directory)
        let repeated = try VPN013SubscriptionIdentity.identifier(for: "publisher.example.invalid", directory: directory)
        let other = try VPN013SubscriptionIdentity.identifier(for: "another.example.invalid", directory: directory)
        expect(UUID(uuidString: identity) != nil && identity == repeated && identity != other)
        let file = directory.appendingPathComponent("subscription-device-v1")
        let permissions = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber
        expect(permissions?.intValue == 0o600)
        let request = VPN013SubscriptionRequest.make(original, kind: .incy, identifier: identity, version: "1.7.0")
        expect(request.value(forHTTPHeaderField: "X-HWID") == identity)
        expect(request.value(forHTTPHeaderField: "User-Agent") == "VPN013/1.7.0 (iOS; source=INCY)")
        expect(VPN013SubscriptionRequest.compatibilityURL(original).query == "format=uri")
        let requestedFormat = URL(string: original.absoluteString + "?format=json&label=a%2Bb")!
        expect(VPN013SubscriptionRequest.compatibilityURL(requestedFormat) == requestedFormat)
        expect(request.value(forHTTPHeaderField: "X-Client") == "VPN013" && request.value(forHTTPHeaderField: "X-Device-OS") == "ios")
        let external = URL(string: "https://publisher.example.invalid/subscription")!
        expect(VPN013SubscriptionRequest.compatibilityURL(external) == external)
        expect(!VPN013SubscriptionRequest.isSecure(URL(string: "http://publisher.example.invalid/")!))
        expect(!VPN013SubscriptionRequest.isSecure(URL(string: "https://user:password@publisher.example.invalid/")!))
        DispatchQueue.main.async { run(0) }
        dispatchMain()
    }
    static func run(_ scenario: Int) {
        SyntheticSubscriptionProtocol.reset(scenario)
        let downloader = ProxySubscriptionDownload(configuration: { let config = URLSessionConfiguration.ephemeral; config.protocolClasses = [SyntheticSubscriptionProtocol.self]; return config })
        retained = downloader
        let requested = scenario == 4 ? VPN013SubscriptionRequest.compatibilityURL(original) : original
        downloader.start(requested, kind: .incy, identifier: identity) { result in
            let requests = SyntheticSubscriptionProtocol.snapshot()
            expect(requests.allSatisfy { $0.value(forHTTPHeaderField: "X-HWID") == identity && $0.url?.host == original.host })
            switch scenario {
            case 0:
                guard case .success(let bytes) = result else { preconditionFailure("Missing successful response") }
                expect(requests.count == 1 && requests.first?.url == original)
                guard let profiles = try? ProxyImport.profiles(bytes, source: .incy) else { preconditionFailure("Publisher response did not import") }
                expect(profiles.count == 34)
                let groups = profiles.filter { $0.panelAlternatives != nil }
                expect(groups.count == 3 && groups.map { $0.panelCandidates.count } == [13, 13, 5])
                expect(groups.map { Set($0.panelCandidates.map { $0.protocolName }) } == [Set(["vless"]), Set(["hysteria"]), Set(["vless"])])
            case 1:
                guard case .success(let bytes) = result else { preconditionFailure("Missing requested URI fallback") }
                expect(bytes == SyntheticSubscriptionProtocol.compatibilityResponse)
                expect(requests.count == 2 && requests[0].url == original && requests[1].url?.query == "format=uri")
            case 2:
                guard case .failure(.http(403)) = result else { preconditionFailure("Authorization error hidden") }
                expect(requests.count == 1)
            case 3:
                guard case .failure(.tooLarge) = result else { preconditionFailure("Oversized response accepted") }
                expect(requests.count == 1)
            default:
                guard case .success(let bytes) = result else { preconditionFailure("Explicit format was not honored") }
                expect(bytes == SyntheticSubscriptionProtocol.compatibilityResponse && requests.count == 1 && requests[0].url == requested)
            }
            retained = nil
            if scenario < 4 { run(scenario + 1) }
            else {
                // Only this random owned directory is removed.
                try! FileManager.default.removeItem(at: directory)
                print("Subscription identity/HTTP: \(checks) checks passed; synthetic URLProtocol only, no real network")
                exit(0)
            }
        }
    }
}
