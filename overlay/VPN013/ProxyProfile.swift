// SPDX-License-Identifier: MIT
import Foundation
#if canImport(CoreFoundation)
import CoreFoundation
#endif

private func isBoolean(_ value: NSNumber) -> Bool {
#if canImport(CoreFoundation)
    return CFGetTypeID(value) == CFBooleanGetTypeID()
#else
    return value === NSNumber(value: true) || value === NSNumber(value: false)
#endif
}
#if canImport(Darwin)
import Darwin
#elseif os(Windows)
import WinSDK
typealias UUID = Foundation.UUID
#else
import Glibc
#endif

private func validIPv6(_ value: String) -> Bool {
#if os(Windows)
    var address = IN6_ADDR()
    return inet_pton(INT32(AF_INET6), value, &address) == 1
#else
    var address = in6_addr()
    return inet_pton(AF_INET6, value, &address) == 1
#endif
}

enum VPN013ConnectionKind: String, Codable, CaseIterable {
    case happ, incy, amneziawg, blacktemple
    // Keep the original kind for saved profiles, subscription headers and routing.
    static let tabs: [Self] = [.happ, .amneziawg, .blacktemple]
    var tabKind: Self { self == .incy ? .happ : self }
    var tabTitle: String { tabKind == .happ ? "VLESS" : title }
    var tabID: String { tabKind == .happ ? "vless" : rawValue }
    var title: String {
        switch self {
        case .happ: return "Happ"
        case .incy: return "INCY"
        case .amneziawg: return "AmneziaWG"
        case .blacktemple: return "BlackTemple"
        }
    }
}

enum ProxyProfileError: LocalizedError {
    case invalid, unsupported, tooLarge, configurationTooLarge, insecureTLS
    var errorDescription: String? {
        switch self {
        case .invalid: return "Конфигурация повреждена. Проверьте исходную ссылку или файл."
        case .unsupported: return "Этот формат пока не поддерживается. Нужна совместимая ссылка, подписка или JSON Xray."
        case .tooLarge: return "Подписка слишком велика. Допустимо до 32 МБ исходного текста и 100 разных серверов."
        case .configurationTooLarge: return "Один JSON-профиль превышает 1 МБ. Используйте совместимую VLESS-подписку этого провайдера."
        case .insecureTLS: return "Конфигурация отключает проверку TLS. Импортируйте вариант с действующим сертификатом."
        }
    }
}

/// Only fields required by a VLESS outbound are retained. Incoming listeners,
/// log paths, remote geodata, API listeners and arbitrary JSON are never executed.
struct ProxyProfile: Codable, Equatable {
    enum Transport: String, Codable { case tcp, ws, grpc, xhttp, httpupgrade, hysteria, tuic }
    enum Security: String, Codable { case tls, reality, none }
    enum Credentials: Codable, Equatable {
        case vmess(cipher: String), trojan(password: String), shadowsocks(method: String, password: String)
    }
    struct TUIC: Codable, Equatable {
        var password: String
        var congestionControl: String
        var udpRelayMode: String
    }
    var tuic: TUIC? = nil
    var credentials: Credentials? = nil
    var protocolName: String {
        if transport == .tuic { return "tuic" }
        if transport == .hysteria { return "hysteria" }
        switch credentials { case .vmess?: return "vmess"; case .trojan?: return "trojan"; case .shadowsocks?: return "shadowsocks"; case nil: return "vless" }
    }
    var protocolTitle: String {
        switch protocolName {
        case "vmess": return "VMess"
        case "trojan": return "Trojan"
        case "shadowsocks": return "Shadowsocks"
        case "hysteria": return "Hysteria 2"
        case "tuic": return "TUIC v5"
        default: return "VLESS"
        }
    }
    private static let ssMethods = ["aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305","xchacha20-ietf-poly1305",
                                    "2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305"]
    private static let vmessCiphers = ["auto","aes-128-gcm","chacha20-poly1305"]
    var id: UUID
    var source: VPN013ConnectionKind
    var name: String
    var host: String
    var port: UInt16
    var userID: UUID?
    var hysteriaAuth: String? = nil
    struct HysteriaOptions: Codable, Equatable {
        var pins: [String] = []
        var verifyNames: [String] = []
        var ech: String? = nil
        var maskPassword: String? = nil
        var hopPorts: String? = nil
        var minimumPacket: Int? = nil
        var maximumPacket: Int? = nil
    }
    var hysteriaOptions: HysteriaOptions? = nil
    var transport: Transport
    var security: Security
    var serverName: String
    var fingerprint: String
    var publicKey: String
    var shortID: String
    var flow: String
    var path: String
    var httpHost: String
    var serviceName: String
    var mode: String
    var alpn: [String]
    var grpcAuthority: String? = nil
    var grpcMultiMode: Bool? = nil
    var realitySpiderX: String? = nil
    var realityVerify: String? = nil
    // Canonical allow-listed transport fields only; never a raw executable config.
    var xhttpOptions: Data? = nil

    // The panel publishes one row per group. Only the group's own selected
    // outbounds may take part in its transport selection.
    var panelAlternatives: [ProxyProfile]? = nil
    static let placeholderID = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!

    var panelCandidates: [ProxyProfile] {
        var primary = self
        primary.panelAlternatives = nil
        return [primary] + (panelAlternatives ?? []).enumerated().map { index, saved in
            var candidate = saved
            var bytes = id.uuid
            bytes.15 ^= UInt8(truncatingIfNeeded: index + 1)
            candidate.id = UUID(uuid: bytes)
            return candidate
        }
    }

    var endpoint: String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }

    func validate() throws {
        func clean(_ value: String, maximum: Int) -> Bool {
            value.utf8.count <= maximum && !value.contains { $0.isNewline || $0.asciiValue.map { $0 < 32 || $0 == 127 } == true }
        }
        func validHost(_ value: String) -> Bool {
            if value.contains(":") {
                return validIPv6(value)
            }
            let labels = value.split(separator: ".", omittingEmptySubsequences: false)
            return !labels.isEmpty && labels.allSatisfy { label in
                (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
            }
        }
        guard source != .amneziawg, !name.isEmpty, clean(name, maximum: 128),
              !host.isEmpty, clean(host, maximum: 253), !host.contains(where: { $0.isWhitespace }),
              validHost(host), port > 0,
              clean(serverName, maximum: 253), !serverName.isEmpty,
              validHost(serverName),
              clean(path, maximum: 2048), clean(httpHost, maximum: 253),
              clean(serviceName, maximum: 256), clean(mode, maximum: 32),
              ["", "chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized"].contains(fingerprint),
              ["", "xtls-rprx-vision"].contains(flow),
              flow.isEmpty || transport == .tcp,
              ["", "auto", "packet-up", "stream-up", "stream-one"].contains(mode),
              clean(grpcAuthority ?? "", maximum: 253), clean(realitySpiderX ?? "", maximum: 2048),
              clean(realityVerify ?? "", maximum: 4096),
              security != .reality || transport != .ws,
              alpn.count <= 8, alpn.allSatisfy({ value in
                  if transport != .tuic { return ["h2", "http/1.1", "h3"].contains(value) }
                  return !value.isEmpty && value.utf8.count <= 255 && value.utf8.allSatisfy { (33...126).contains($0) }
              })
        else { throw ProxyProfileError.invalid }
        guard (transport == .tuic) == (tuic != nil) else { throw ProxyProfileError.invalid }
        if let options = tuic {
            guard security == .tls, credentials == nil, hysteriaAuth == nil, userID != nil, flow.isEmpty,
                  xhttpOptions == nil, !options.password.isEmpty, clean(options.password, maximum: 4096),
                  ["bbr", "cubic", "new_reno"].contains(options.congestionControl),
                  ["native", "quic"].contains(options.udpRelayMode), !alpn.isEmpty, userID != Self.placeholderID else { throw ProxyProfileError.invalid }
        } else if transport == .hysteria {
            guard security == .tls, userID == nil, credentials == nil, let password = hysteriaAuth, !password.isEmpty,
                  clean(password, maximum: 4096), alpn == ["h3"], xhttpOptions == nil,
                  flow.isEmpty else { throw ProxyProfileError.invalid }
        } else {
            guard hysteriaAuth == nil else { throw ProxyProfileError.invalid }
            switch credentials {
            case .vmess(let cipher)?:
                guard userID != nil, flow.isEmpty, Self.vmessCiphers.contains(cipher) else { throw ProxyProfileError.invalid }
            case .trojan(let password)?:
                guard userID == nil, flow.isEmpty, !password.isEmpty, clean(password, maximum: 4096), security != .none else { throw ProxyProfileError.invalid }
            case .shadowsocks(let method, let password)?:
                guard userID == nil, flow.isEmpty, Self.ssMethods.contains(method), !password.isEmpty,
                      clean(password, maximum: 4096) else { throw ProxyProfileError.invalid }
                if method.hasPrefix("2022-") {
                    let keys = password.split(separator: ":", omittingEmptySubsequences: false)
                    let length = method == "2022-blake3-aes-128-gcm" ? 16 : 32
                    guard (1...8).contains(keys.count), keys.allSatisfy({ Data(base64Encoded: String($0))?.count == length }) else { throw ProxyProfileError.invalid }
                }
            case nil: guard userID != nil, security != .none else { throw ProxyProfileError.unsupported }
            }
        }
        if let members = panelAlternatives {
            guard members.count < 50 else { throw ProxyProfileError.tooLarge }
            for member in members {
                guard member.panelAlternatives == nil, member.source == source,
                      member.protocolName == protocolName else { throw ProxyProfileError.invalid }
                try member.validate()
            }
        }
        if let options = hysteriaOptions {
            guard transport == .hysteria, options.pins.count <= 8, options.pins.allSatisfy({
                $0.utf8.count == 64 && $0.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
            }), options.verifyNames.count <= 8, options.verifyNames.allSatisfy({ $0.utf8.count <= 253 && validHost($0) }) else { throw ProxyProfileError.invalid }
            if let ech = options.ech {
                guard !ech.isEmpty, ech.utf8.count <= 8192, Data(base64Encoded:ech) != nil else { throw ProxyProfileError.invalid }
            }
            if let ports = options.hopPorts {
                let segments = ports.components(separatedBy:",")
                guard !segments.isEmpty, segments.count <= 64, ports.utf8.count <= 512,
                      segments.allSatisfy({ part in
                          let limits = part.components(separatedBy:"-")
                          guard (1...2).contains(limits.count),
                                let low = limits.first.flatMap(UInt16.init), let high = limits.last.flatMap(UInt16.init) else { return false }
                          return low > 0 && high >= low
                      }) else { throw ProxyProfileError.invalid }
            }
            if let password = options.maskPassword { guard !password.isEmpty, clean(password,maximum:1024) else { throw ProxyProfileError.invalid } }
            if options.minimumPacket != nil || options.maximumPacket != nil {
                guard options.maskPassword != nil, let low = options.minimumPacket, let high = options.maximumPacket,
                      low > 0, high >= low, high <= 2048 else { throw ProxyProfileError.invalid }
            }
        }
        if let options = xhttpOptions {
            guard transport == .xhttp, options.count <= 16_384,
                  let object = try JSONSerialization.jsonObject(with: options) as? [String: Any] else { throw ProxyProfileError.invalid }
            _ = try ProxyXHTTPOptions.canonical(object, source: source)
        }
        if security == .reality {
            let normalized = publicKey.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            guard normalized.count == 43, Data(base64Encoded: normalized + "=")?.count == 32,
                  shortID.count <= 16, shortID.count % 2 == 0,
                  shortID.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { throw ProxyProfileError.invalid }
        }
    }

    private static func hysteria(host: String, port: Int, auth: String, sni: String?, name: String?, source: VPN013ConnectionKind, parameters: [String:String] = [:]) throws -> Self {
        guard let port = UInt16(exactly: port), port > 0 else { throw ProxyProfileError.invalid }
        let host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        var value = Self(id: UUID(), source: source, name: name.flatMap { $0.isEmpty ? nil : $0 } ?? host,
                         host: host, port: port, userID: nil, hysteriaAuth: auth, transport: .hysteria, security: .tls,
                         serverName: sni ?? host, fingerprint: "", publicKey: "", shortID: "", flow: "",
                         path: "", httpHost: "", serviceName: "", mode: "", alpn: ["h3"])
        var options = HysteriaOptions()
        for pin in parameters["pinSHA256"]?.components(separatedBy:",") ?? [] {
            let hash = pin.trimmingCharacters(in:.whitespaces)
            let hex = hash.replacingOccurrences(of:":",with:"").lowercased()
            if hex.utf8.count == 64, hex.allSatisfy({ $0.isASCII && $0.isHexDigit }) { options.pins.append(hex) }
            else if let bytes = Data(base64Encoded:hash), bytes.count == 32 { options.pins.append(bytes.map { String(format:"%02x",$0) }.joined()) }
            else { throw ProxyProfileError.invalid }
        }
        options.verifyNames = parameters["vcn"]?.components(separatedBy:",").map { $0.trimmingCharacters(in:.whitespaces) } ?? []
        options.ech = parameters["ech"]
        options.hopPorts = parameters["mport"]
        value.fingerprint = parameters["fp"] ?? ""
        if let obfs = parameters["obfs"] {
            guard ["salamander","gecko"].contains(obfs), let mask = parameters["obfs-password"] else { throw ProxyProfileError.unsupported }
            options.maskPassword = mask
            if obfs == "gecko" {
                guard let low = parameters["minPacketSize"].flatMap(Int.init),
                      let high = parameters["maxPacketSize"].flatMap(Int.init) else { throw ProxyProfileError.invalid }
                options.minimumPacket = low; options.maximumPacket = high
            }
        }
        guard parameters["obfs-password"] == nil || options.maskPassword != nil,
              parameters["minPacketSize"] == nil || options.minimumPacket != nil,
              parameters["maxPacketSize"] == nil || options.maximumPacket != nil else { throw ProxyProfileError.invalid }
        if options != HysteriaOptions() { value.hysteriaOptions = options }
        try value.validate()
        return value
    }

    private static func fromHysteriaURI(_ text: String, source: VPN013ConnectionKind) throws -> Self {
        guard text.utf8.count <= 16_384, let uri = URLComponents(string: text), let host = uri.host,
              let user = uri.user, uri.path.isEmpty || uri.path == "/" else { throw ProxyProfileError.invalid }
        var q: [String: String] = [:]
        for item in uri.queryItems ?? [] {
            guard let v = item.value, q[item.name] == nil else { throw ProxyProfileError.invalid }
            switch item.name {
            case "allowInsecure", "insecure": guard ["0", "false"].contains(v.lowercased()) else { throw ProxyProfileError.insecureTLS }
            case "security": guard v == "tls" else { throw ProxyProfileError.unsupported }
            case "alpn": guard v == "h3" else { throw ProxyProfileError.unsupported }
            case "sni","fp","vcn","ech","pinSHA256","obfs","obfs-password","minPacketSize","maxPacketSize","mport": break
            default: throw ProxyProfileError.unsupported
            }
            q[item.name] = v
        }
        return try hysteria(host: host, port: uri.port ?? 443, auth: user + (uri.password.map { ":" + $0 } ?? ""),
                            sni: q["sni"], name: uri.fragment, source: source, parameters:q)
    }

    private static func fromHysteriaOutbound(_ out: [String: Any], name: String, source: VPN013ConnectionKind) throws -> Self {
        func integer(_ value: Any?) -> Int? {
            guard let n = value as? NSNumber, !isBoolean(n), n.doubleValue == Double(n.intValue) else { return nil }
            return n.intValue
        }
        guard Set(out.keys).isSubset(of: ["tag", "protocol", "settings", "streamSettings"]),
              let cfg = out["settings"] as? [String: Any], Set(cfg.keys) == ["version", "address", "port"],
              integer(cfg["version"]) == 2, let host = cfg["address"] as? String, let port = integer(cfg["port"]),
              let stream = out["streamSettings"] as? [String: Any], Set(stream.keys).isSubset(of:["network","security","tlsSettings","hysteriaSettings","finalmask"]),
              stream["network"] as? String == "hysteria", stream["security"] as? String == "tls",
              let tls = stream["tlsSettings"] as? [String: Any], Set(tls.keys).isSubset(of: ["serverName","alpn","allowInsecure","pinnedPeerCertSha256","verifyPeerCertByName","echConfigList","fingerprint"]),
              tls["serverName"] == nil || tls["serverName"] is String,
              tls["alpn"] == nil || tls["alpn"] as? [String] == ["h3"],
              let hy = stream["hysteriaSettings"] as? [String: Any], Set(hy.keys) == ["version","auth"],
              integer(hy["version"]) == 2, let auth = hy["auth"] as? String else { throw ProxyProfileError.unsupported }
        if let flag = tls["allowInsecure"] {
            guard let b = flag as? NSNumber, isBoolean(b), !b.boolValue else { throw ProxyProfileError.insecureTLS }
        }
        var fields: [String:String] = [:]
        for (engine,share) in [("pinnedPeerCertSha256","pinSHA256"),("verifyPeerCertByName","vcn"),("echConfigList","ech"),("fingerprint","fp")] {
            if let value = tls[engine] { guard let text = value as? String else { throw ProxyProfileError.invalid }; fields[share] = text }
        }
        if let mask = stream["finalmask"] {
            guard let object = mask as? [String:Any], Set(object.keys).isSubset(of:["udp","quicParams"]) else { throw ProxyProfileError.unsupported }
            if let params = object["quicParams"] {
                guard let quic = params as? [String:Any], Set(quic.keys) == ["udpHop"],
                      let hop = quic["udpHop"] as? [String:Any], Set(hop.keys) == ["ports"],
                      let ports = hop["ports"] as? String else { throw ProxyProfileError.unsupported }
                fields["mport"] = ports
            }
            if let value = object["udp"] {
                guard let rows = value as? [[String:Any]], rows.count <= 2 else { throw ProxyProfileError.unsupported }
                for row in rows {
                    guard Set(row.keys) == ["type","settings"], let options = row["settings"] as? [String:Any] else { throw ProxyProfileError.unsupported }
                    if row["type"] as? String == "udphop" {
                        guard Set(options.keys) == ["remotePorts"], fields["mport"] == nil, let ports = options["remotePorts"] as? String else { throw ProxyProfileError.unsupported }
                        fields["mport"] = ports
                        continue
                    }
                    guard row["type"] as? String == "salamander", fields["obfs"] == nil,
                          Set(options.keys).isSubset(of:["password","packetSize"]),let password = options["password"] as? String else { throw ProxyProfileError.unsupported }
                    fields["obfs"] = "salamander"; fields["obfs-password"] = password
                    if let size = options["packetSize"] {
                        guard let range = size as? String else { throw ProxyProfileError.invalid }
                        let limits = range.components(separatedBy:"-")
                        guard (1...2).contains(limits.count) else { throw ProxyProfileError.invalid }
                        fields["obfs"] = "gecko"; fields["minPacketSize"] = limits.first; fields["maxPacketSize"] = limits.last
                    }
                }
            }
        }
        return try hysteria(host:host,port:port,auth:auth,sni:tls["serverName"] as? String,name:name,source:source,parameters:fields)
    }

    private struct TUICServer {
        let host: String
        let port: Int
        let userID: UUID
        let serverName: String?
        let alpn: [String]
    }

    private static func makeTUIC(server: TUICServer, options: TUIC, name: String, source: VPN013ConnectionKind) throws -> Self {
        guard let port = UInt16(exactly: server.port), port > 0 else { throw ProxyProfileError.invalid }
        let host = server.host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let result = Self(tuic: options, id: UUID(), source: source, name: name,
                          host: host, port: port, userID: server.userID, transport: .tuic, security: .tls,
                          serverName: server.serverName ?? host, fingerprint: "", publicKey: "", shortID: "", flow: "",
                          path: "", httpHost: "", serviceName: "", mode: "", alpn: server.alpn)
        try result.validate()
        return result
    }

    static func fromURI(_ text: String, source: VPN013ConnectionKind) throws -> Self {
        if ["hysteria2", "hy2"].contains(text.prefix(while: { $0 != ":" }).lowercased()) {
            return try fromHysteriaURI(text, source: source)
        }
        guard text.utf8.count <= 16_384 else { throw ProxyProfileError.tooLarge }
        if text.prefix(8).lowercased() == "vmess://" { return try fromVMess(String(text.dropFirst(8)), source: source) }
        guard let uri = URLComponents(string: text), let scheme = uri.scheme?.lowercased(), let raw = uri.user,
              uri.path.isEmpty || uri.path == "/" else { throw ProxyProfileError.invalid }
        let auth: Credentials?
        let userID: UUID?
        switch scheme {
        case "tuic":
            guard let id = UUID(uuidString:raw), let password = uri.password, let host = uri.host,
                  let port = uri.port else { throw ProxyProfileError.invalid }
            var fields: [String:String] = [:]
            for item in uri.queryItems ?? [] {
                guard let value = item.value, fields[item.name] == nil,
                      ["sni", "alpn", "congestion_control", "udp_relay_mode", "allow_insecure"].contains(item.name) else { throw ProxyProfileError.unsupported }
                fields[item.name] = value
            }
            if let flag = fields["allow_insecure"], !["0","false"].contains(flag.lowercased()) { throw ProxyProfileError.insecureTLS }
            let server = TUICServer(host: host, port: port, userID: id, serverName: fields["sni"],
                                    alpn: fields["alpn"]?.components(separatedBy: ",") ?? ["h3"])
            let options = TUIC(password: password, congestionControl: fields["congestion_control"] ?? "bbr",
                               udpRelayMode: fields["udp_relay_mode"] ?? "native")
            return try makeTUIC(server: server, options: options, name: uri.fragment ?? host, source: source)
        case "vless":
            guard uri.password == nil, let id = UUID(uuidString: raw) else { throw ProxyProfileError.invalid }
            auth = nil; userID = id
        case "trojan":
            auth = .trojan(password: raw + (uri.password.map { ":" + $0 } ?? "")); userID = nil
        case "ss":
            let decoded = uri.password.map { raw + ":" + $0 } ?? decoded64(raw)
            guard let value = decoded, let colon = value.firstIndex(of: ":") else { throw ProxyProfileError.invalid }
            auth = .shadowsocks(method: String(value[..<colon]), password: String(value[value.index(after: colon)...])); userID = nil
        default: throw ProxyProfileError.unsupported
        }
        return try fromEndpoint(uri, source: source, userID: userID, credentials: auth)
    }

    private static func decoded64(_ raw: String) -> String? {
        let s = raw.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let padded = s + String(repeating: "=", count: (4 - s.utf8.count % 4) % 4)
        return Data(base64Encoded: padded).flatMap { String(data: $0, encoding: .utf8) }
    }

    private static func fromVMess(_ encoded: String, source: VPN013ConnectionKind) throws -> Self {
        guard let plain = decoded64(encoded), let m = try JSONSerialization.jsonObject(with: Data(plain.utf8)) as? [String: Any],
              Set(m.keys).isSubset(of: ["v","ps","add","port","id","aid","scy","net","type","host","path","tls","sni","fp","alpn","authority","serviceName","mode","pbk","sid","spx"]),
              let host = m["add"] as? String, let id = (m["id"] as? String).flatMap(UUID.init(uuidString:)) else { throw ProxyProfileError.unsupported }
        func field(_ key: String, _ fallback: String = "") throws -> String {
            guard let value = m[key] else { return fallback }
            if let text = value as? String { return text }
            guard ["port","v","aid"].contains(key), let n = value as? NSNumber, !isBoolean(n),
                  Double(n.intValue) == n.doubleValue else { throw ProxyProfileError.invalid }
            return String(n.intValue)
        }
        let network = try field("net", "tcp"), type = try field("type", "none")
        guard try field("v","2") == "2", try field("aid","0") == "0",
              let port = Int(try field("port")), (1...65535).contains(port) else { throw ProxyProfileError.unsupported }
        var q = ["type": network, "security": try field("tls","none")]
        if q["security"] == "" { q["security"] = "none" }
        for k in ["sni", "fp", "pbk", "sid", "spx", "alpn"] { let v = try field(k); if !v.isEmpty { q[k] = v } }
        if network == "grpc" {
            q["serviceName"] = try field("serviceName", field("path")); q["authority"] = try field("authority", field("host"))
            q["mode"] = try field("mode", type == "none" ? "gun" : type)
        } else if ["ws","httpupgrade","xhttp","splithttp"].contains(network) {
            q["path"] = try field("path","/"); q["host"] = try field("host")
            if ["xhttp","splithttp"].contains(network) { q["mode"] = try field("mode", type == "none" ? "auto" : type) }
            else if type != "none" && !type.isEmpty { throw ProxyProfileError.unsupported }
        } else if type != "none" && !type.isEmpty { throw ProxyProfileError.unsupported }
        var uri = URLComponents(); uri.scheme = "vmess"; uri.host = host; uri.port = port; uri.fragment = try field("ps",host)
        uri.queryItems = q.map { URLQueryItem(name: $0.key, value: $0.value) }
        return try fromEndpoint(uri, source: source, userID: id, credentials: .vmess(cipher: try field("scy","auto")))
    }

    private static func fromEndpoint(_ uri: URLComponents, source: VPN013ConnectionKind, userID: UUID?, credentials: Credentials?) throws -> Self {
        guard let host = uri.host, let rawPort = uri.port, (1...65535).contains(rawPort) else { throw ProxyProfileError.invalid }
        var query = [String: String]()
        for item in uri.queryItems ?? [] {
            guard query[item.name] == nil, let value = item.value else { throw ProxyProfileError.invalid }
            query[item.name] = value
        }
        guard query["encryption", default: "none"] == "none" else { throw ProxyProfileError.unsupported }
        for key in ["allowInsecure", "insecure", "skipTLSVerify"] where query[key] != nil {
            guard ["0", "false"].contains(query[key]!.lowercased()) else { throw ProxyProfileError.insecureTLS }
        }
        let transportName = query["type", default: "tcp"].lowercased()
        guard let transport = Transport(rawValue: transportName == "raw" ? "tcp" : transportName == "splithttp" ? "xhttp" : transportName),
              let security = Security(rawValue: query["security", default: uri.scheme == "ss" ? "none" : "tls"].lowercased()) else { throw ProxyProfileError.unsupported }
        let common: Set<String> = ["type", "security", "encryption", "flow", "sni", "fp", "pbk", "sid", "spx", "pqv", "alpn", "allowInsecure", "insecure", "skipTLSVerify", "support-x25519mlkem768"]
        let specific: Set<String> = transport == .xhttp ? ["host", "path", "mode", "extra", "x_padding_bytes"] : transport == .grpc ? ["serviceName", "authority", "mode"] : [.ws, .httpupgrade].contains(transport) ? ["host", "path"] : ["headerType"]
        guard transport != .hysteria, Set(query.keys).isSubset(of: common.union(specific)), query["headerType", default: "none"] == "none",
              transport != .grpc || ["", "gun", "multi"].contains(query["mode", default: "gun"]) else { throw ProxyProfileError.unsupported }
        var value = Self(credentials: credentials, id: UUID(), source: source, name: uri.fragment.flatMap { $0.isEmpty ? nil : $0 } ?? source.title,
            host: host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")), port: UInt16(rawPort), userID: userID,
            transport: transport, security: security, serverName: query["sni"] ?? host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")),
            fingerprint: query["fp", default: security == .reality ? "chrome" : ""],
            publicKey: query["pbk", default: ""], shortID: query["sid", default: ""], flow: query["flow", default: ""],
            path: query["path", default: "/"], httpHost: query["host", default: ""],
            serviceName: query["serviceName", default: ""], mode: transport == .xhttp ? query["mode", default: "auto"] : "auto",
            alpn: query["alpn"].map { $0.split(separator: ",").map(String.init) } ?? [])
        value.grpcAuthority = query["authority"]; value.grpcMultiMode = transport == .grpc ? query["mode"] == "multi" : nil
        value.realitySpiderX = query["spx"]; value.realityVerify = query["pqv"]
        if transport == .xhttp {
            var extra: [String: Any] = [:]
            if let raw = query["extra"], !raw.isEmpty {
                guard let data = raw.data(using: .utf8), data.count <= 16_384,
                      let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw ProxyProfileError.invalid }
                extra = object
            }
            // Issuers may repeat these transport fields inside `extra`. Move
            // them into the typed model, accepting only an identical alias.
            // Unknown extras still pass through the strict option validator.
            for field in ["mode", "path", "host"] {
                if let supplied = extra[field] {
                    guard let text = supplied as? String,
                          query[field] == nil || query[field] == text else { throw ProxyProfileError.invalid }
                    switch field {
                    case "mode": value.mode = text
                    case "path": value.path = text
                    default: value.httpHost = text
                    }
                    extra.removeValue(forKey: field)
                }
            }
            if let padding = query["x_padding_bytes"] {
                if let existing = extra["xPaddingBytes"] {
                    let sameText = (existing as? String) == padding
                    let number = existing as? NSNumber
                    let sameInteger = number.map {
                        !isBoolean($0) && $0.doubleValue.isFinite &&
                        $0.doubleValue >= 0 && $0.doubleValue <= 65_536 &&
                        $0.doubleValue.rounded(.towardZero) == $0.doubleValue && String($0.intValue) == padding
                    } ?? false
                    guard sameText || sameInteger else { throw ProxyProfileError.invalid }
                }
                extra["xPaddingBytes"] = padding
            }
            value.xhttpOptions = try ProxyXHTTPOptions.canonical(extra, source: source)
        }
        try value.validate()
        return value
    }

    static func fromOutbound(_ outbound: [String: Any], name: String, source: VPN013ConnectionKind) throws -> Self {
        if outbound["protocol"] as? String == "hysteria" { return try fromHysteriaOutbound(outbound, name: name, source: source) }
        if outbound["protocol"] as? String == "tuic" {
            guard Set(outbound.keys).isSubset(of:["protocol","tag","settings"]), let s = outbound["settings"] as? [String:Any],
                  Set(s.keys) == ["address","port","uuid","password","serverName","alpn","congestionControl","udpRelayMode"],
                  let host = s["address"] as? String, let n = s["port"] as? NSNumber, !isBoolean(n), Double(n.intValue) == n.doubleValue,
                  let id = (s["uuid"] as? String).flatMap(UUID.init(uuidString:)), let password = s["password"] as? String,
                  let sni = s["serverName"] as? String, let alpn = s["alpn"] as? [String],
                  let congestion = s["congestionControl"] as? String, let udp = s["udpRelayMode"] as? String else { throw ProxyProfileError.invalid }
            let server = TUICServer(host: host, port: n.intValue, userID: id, serverName: sni, alpn: alpn)
            let options = TUIC(password: password, congestionControl: congestion, udpRelayMode: udp)
            return try makeTUIC(server: server, options: options, name: name, source: source)
        }
        guard let proto = outbound["protocol"] as? String, ["vless","vmess","shadowsocks","trojan"].contains(proto),
              Set(outbound.keys).isSubset(of: ["tag","protocol","settings","streamSettings"]),
              let settings = outbound["settings"] as? [String: Any] else { throw ProxyProfileError.unsupported }
        let grouped = proto == "vless" || proto == "vmess"
        let container = grouped ? "vnext" : "servers"
        guard Set(settings.keys) == [container], let nodes = settings[container] as? [[String: Any]], nodes.count == 1,
              let node = nodes.first, let host = node["address"] as? String,
              let numericPort = node["port"] as? NSNumber, !isBoolean(numericPort),
              numericPort.doubleValue.rounded(.towardZero) == numericPort.doubleValue,
              (1...65535).contains(numericPort.intValue) else { throw ProxyProfileError.invalid }
        let user: [String: Any]
        let userID: UUID?
        let credentials: Credentials?
        if grouped {
            guard Set(node.keys).isSubset(of: ["address","port","users"]), let users = node["users"] as? [[String: Any]],
                  users.count == 1, let record = users.first, let id = (record["id"] as? String).flatMap(UUID.init(uuidString:))
                  else { throw ProxyProfileError.invalid }
            user = record; userID = id
            if proto == "vless" {
                guard Set(user.keys).isSubset(of: ["id","level","email","encryption","flow"]),
                      (user["encryption"] as? String ?? "none") == "none" else { throw ProxyProfileError.unsupported }
                credentials = nil
            } else {
                guard Set(user.keys).isSubset(of: ["id","level","email","security","alterId"]),
                      user["alterId"] == nil || user["alterId"] as? Int == 0 else { throw ProxyProfileError.unsupported }
                credentials = .vmess(cipher: user["security"] as? String ?? "auto")
            }
        } else {
            guard let password = node["password"] as? String else { throw ProxyProfileError.invalid }
            user = [:]; userID = nil
            if proto == "trojan" {
                guard Set(node.keys).isSubset(of: ["address","port","password","level","email"]) else { throw ProxyProfileError.unsupported }
                credentials = .trojan(password: password)
            } else {
                guard Set(node.keys).isSubset(of: ["address","port","password","method","level","email"]),
                      let method = node["method"] as? String else { throw ProxyProfileError.unsupported }
                credentials = .shadowsocks(method: method,password: password)
            }
        }
        let stream = outbound["streamSettings"] as? [String: Any] ?? [:]
        guard outbound["streamSettings"] == nil || outbound["streamSettings"] is [String:Any],
              let security = Security(rawValue: stream["security"] as? String ?? (proto == "shadowsocks" || proto == "vmess" ? "none" : "tls"))
              else { throw ProxyProfileError.invalid }
        let network = stream["network"] as? String ?? "tcp"
        let streamKeys: Set<String> = ["network", "security", "tlsSettings", "realitySettings", "xhttpSettings", "splithttpSettings", "wsSettings", "httpupgradeSettings", "grpcSettings", "tcpSettings", "rawSettings"]
        guard Set(stream.keys).isSubset(of: streamKeys) else { throw ProxyProfileError.unsupported }
        guard let transport = Transport(rawValue: network == "raw" ? "tcp" : network == "splithttp" ? "xhttp" : network) else { throw ProxyProfileError.unsupported }
        let tls = stream[security == .reality ? "realitySettings" : "tlsSettings"] as? [String: Any] ?? [:]
        for key in ["allowInsecure", "insecure", "skipTLSVerify"] where tls[key] != nil {
            guard let value = tls[key] as? NSNumber, isBoolean(value), !value.boolValue else { throw ProxyProfileError.insecureTLS }
        }
        let tlsKeys: Set<String> = ["serverName", "fingerprint", "alpn", "allowInsecure", "insecure", "skipTLSVerify", "publicKey", "shortId", "spiderX", "mldsa65Verify", "show"]
        guard Set(tls.keys).isSubset(of: tlsKeys), tls["show"] as? Bool != true else { throw ProxyProfileError.unsupported }
        for key in ["serverName", "fingerprint", "publicKey", "shortId", "spiderX", "mldsa65Verify"] where tls[key] != nil {
            guard tls[key] is String else { throw ProxyProfileError.invalid }
        }
        if let alpn = tls["alpn"] { guard alpn is [String] else { throw ProxyProfileError.invalid } }
        let http = stream[transport == .xhttp ? (stream["xhttpSettings"] != nil ? "xhttpSettings" : "splithttpSettings") : (transport == .httpupgrade ? "httpupgradeSettings" : "wsSettings")] as? [String: Any] ?? [:]
        let headers = http["headers"] as? [String: String] ?? [:]
        if transport == .ws {
            guard Set(http.keys).isSubset(of: ["path", "headers","host"]), Set(headers.keys).isSubset(of: ["Host"]) else { throw ProxyProfileError.unsupported }
        }
        if transport == .httpupgrade, !Set(http.keys).isSubset(of: ["host","path"]) { throw ProxyProfileError.unsupported }
        if let tcp = (stream["tcpSettings"] ?? stream["rawSettings"]) as? [String: Any], !tcp.isEmpty {
            guard Set(tcp.keys) == ["header"], let header = tcp["header"] as? [String: Any],
                  Set(header.keys) == ["type"], header["type"] as? String == "none" else { throw ProxyProfileError.unsupported }
        }
        let grpc = stream["grpcSettings"] as? [String: Any] ?? [:]
        guard Set(grpc.keys).isSubset(of: ["serviceName", "authority", "multiMode"]) else { throw ProxyProfileError.unsupported }
        if let flag = grpc["multiMode"] { guard let number = flag as? NSNumber, isBoolean(number) else { throw ProxyProfileError.invalid } }
        var value = Self(credentials: credentials, id: UUID(), source: source, name: name, host: host, port: UInt16(numericPort.intValue), userID: userID,
            transport: transport, security: security, serverName: tls["serverName"] as? String ?? host,
            fingerprint: tls["fingerprint"] as? String ?? (security == .reality ? "chrome" : ""),
            publicKey: tls["publicKey"] as? String ?? "", shortID: tls["shortId"] as? String ?? "",
            flow: user["flow"] as? String ?? "", path: http["path"] as? String ?? "/",
            httpHost: http["host"] as? String ?? headers["Host"] ?? "", serviceName: grpc["serviceName"] as? String ?? "",
            mode: http["mode"] as? String ?? "auto", alpn: tls["alpn"] as? [String] ?? [])
        value.grpcAuthority = grpc["authority"] as? String; value.grpcMultiMode = grpc["multiMode"] as? Bool
        value.realitySpiderX = tls["spiderX"] as? String; value.realityVerify = tls["mldsa65Verify"] as? String
        if transport == .xhttp {
            var extra = http; extra.removeValue(forKey: "path"); extra.removeValue(forKey: "host"); extra.removeValue(forKey: "mode")
            value.xhttpOptions = try ProxyXHTTPOptions.canonical(extra, source: source)
        }
        try value.validate()
        return value
    }

    var additionalEndpoints: [(host: String, port: UInt16)] {
        guard let data = xhttpOptions, let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let download = object["downloadSettings"] as? [String: Any], let host = download["address"] as? String,
              let port = download["port"] as? NSNumber else { return [] }
        return [(host, UInt16(port.intValue))]
    }

    func outbound(resolvedHost: String? = nil, additionalHosts: [String: String] = [:]) throws -> [String: Any] {
        try validate()
        if let options = tuic, let id = userID {
            return ["tag":"vpn013-proxy", "protocol":"tuic", "settings":["address":resolvedHost ?? host, "port":Int(port),
                    "uuid":id.uuidString.lowercased(), "password":options.password, "serverName":serverName, "alpn":alpn,
                    "congestionControl":options.congestionControl, "udpRelayMode":options.udpRelayMode]]
        }
        if transport == .hysteria, let auth = hysteriaAuth {
            var tls: [String:Any] = ["serverName":serverName,"alpn":alpn]
            if !fingerprint.isEmpty { tls["fingerprint"] = fingerprint }
            var stream: [String:Any] = ["network":"hysteria","security":"tls","hysteriaSettings":["version":2,"auth":auth]]
            if let options = hysteriaOptions {
                if !options.pins.isEmpty { tls["pinnedPeerCertSha256"] = options.pins.joined(separator:",") }
                if !options.verifyNames.isEmpty { tls["verifyPeerCertByName"] = options.verifyNames.joined(separator:",") }
                tls["echConfigList"] = options.ech
                var finalMask: [String:Any] = [:]
                if let ports = options.hopPorts { finalMask["quicParams"] = ["udpHop":["ports":ports]] }
                if let mask = options.maskPassword {
                    var fields: [String:Any] = ["password":mask]
                    if let low = options.minimumPacket, let high = options.maximumPacket { fields["packetSize"] = String(low) + "-" + String(high) }
                    finalMask["udp"] = [["type":"salamander","settings":fields]]
                }
                if !finalMask.isEmpty { stream["finalmask"] = finalMask }
            }
            stream["tlsSettings"] = tls
            return ["tag":"vpn013-proxy","protocol":"hysteria","settings":["version":2,"address":resolvedHost ?? host,"port":Int(port)],"streamSettings":stream]
        }
        var stream: [String: Any] = ["network": transport.rawValue, "security": security.rawValue]
        var tls: [String: Any] = ["serverName": serverName]
        if !fingerprint.isEmpty { tls["fingerprint"] = fingerprint }
        if !alpn.isEmpty { tls["alpn"] = alpn }
        if security == .reality {
            tls["publicKey"] = publicKey; tls["shortId"] = shortID
            if let value = realitySpiderX { tls["spiderX"] = value }
            if let value = realityVerify { tls["mldsa65Verify"] = value }
        }
        if security != .none { stream[security == .reality ? "realitySettings" : "tlsSettings"] = tls }
        if transport == .httpupgrade { stream["httpupgradeSettings"] = ["path": path, "host": httpHost] }
        if transport == .ws { stream["wsSettings"] = ["path": path, "headers": httpHost.isEmpty ? [:] : ["Host": httpHost]] }
        if transport == .xhttp {
            var http: [String: Any] = [:]
            if let data = xhttpOptions {
                guard let decoded = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw ProxyProfileError.invalid }
                http = decoded
            }
            if var download = http["downloadSettings"] as? [String: Any], let original = download["address"] as? String {
                if let resolved = additionalHosts[original] { download["address"] = resolved }
                http["downloadSettings"] = download
            }
            http["path"] = path; http["host"] = httpHost; http["mode"] = mode; stream["xhttpSettings"] = http
        }
        if transport == .grpc {
            var grpc: [String: Any] = ["serviceName": serviceName]
            if let authority = grpcAuthority { grpc["authority"] = authority }
            if let multi = grpcMultiMode { grpc["multiMode"] = multi }; stream["grpcSettings"] = grpc
        }
        var node: [String: Any] = ["address": resolvedHost ?? host, "port": Int(port)]
        let key: String
        switch credentials {
        case .trojan(let password)?: key = "servers"; node["password"] = password
        case let .shadowsocks(method,password)?: key = "servers"; node["method"] = method; node["password"] = password
        case .vmess(let cipher)?:
            guard let id = userID else { throw ProxyProfileError.invalid }
            key = "vnext"; node["users"] = [["id": id.uuidString.lowercased(), "security": cipher]]
        case nil:
            guard let id = userID else { throw ProxyProfileError.invalid }
            var user: [String: Any] = ["id": id.uuidString.lowercased(), "encryption": "none", "level": 0]
            if !flow.isEmpty { user["flow"] = flow }
            key = "vnext"; node["users"] = [user]
        }
        return ["tag": "vpn013-proxy", "protocol": protocolName, "settings": [key: [node]], "streamSettings": stream]
    }
}

/// Matches the pinned core's XHTTP client options. Unknown fields are refused,
/// not silently removed. Secondary downloads must explicitly select XHTTP:
/// the pinned core otherwise defaults to TCP, whose settings cannot be used by
/// its XHTTP download dialer. Nested downloads and local socket options are not
/// accepted. All executable configuration is rebuilt from validated fields.
private enum ProxyXHTTPOptions {
    static func canonical(_ input: [String: Any], source: VPN013ConnectionKind) throws -> Data {
        let ranges: Set<String> = ["xPaddingBytes", "scMaxEachPostBytes", "scMinPostsIntervalMs", "scStreamUpServerSecs", "uplinkChunkSize", "sessionIDLength"]
        let flags: Set<String> = ["noGRPCHeader", "noSSEHeader", "xPaddingObfsMode"]
        let numbers: Set<String> = ["scMaxBufferedPosts", "serverMaxHeaderBytes"]
        let strings: Set<String> = ["xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod", "sessionIDPlacement", "sessionIDKey", "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey", "sessionIDTable"]
        let permitted = ranges.union(flags).union(numbers).union(strings).union(["headers", "xmux", "downloadSettings"])
        guard Set(input.keys).isSubset(of: permitted) else { throw ProxyProfileError.unsupported }
        func integer(_ value: Any, signed: Bool = false) -> Bool {
            guard let number = value as? NSNumber, !isBoolean(number) else { return false }
            return number.doubleValue.isFinite && number.doubleValue.rounded(.towardZero) == number.doubleValue && number.doubleValue >= (signed ? -1 : 0) && number.doubleValue <= 1_000_000_000
        }
        func range(_ value: Any) -> Bool {
            if integer(value) { return true }
            guard let string = value as? String, string.count <= 24 else { return false }
            let parts = string.split(separator: "-", omittingEmptySubsequences: false)
            guard (1...2).contains(parts.count), let first = Int(parts[0]), first >= 0, first <= 1_000_000_000,
                  String(first) == parts[0] else { return false }
            if parts.count == 1 { return true }
            guard let last = Int(parts[1]) else { return false }; return last >= first && last <= 1_000_000_000 && String(last) == parts[1]
        }
        func upper(_ value: Any) -> Int {
            if let number = value as? NSNumber { return number.intValue }
            return Int((value as? String ?? "").split(separator: "-").last ?? "") ?? Int.max
        }
        // Local iOS resource budgets, not changes to provider settings. Refuse
        // excessive requests rather than clamping them or allocating unbounded
        // padding, buffers or simultaneous connections in the VPN extension.
        let limits = ["xPaddingBytes": 65_536, "scMaxEachPostBytes": 4_194_304, "scMinPostsIntervalMs": 600_000,
                      "scStreamUpServerSecs": 3_600, "uplinkChunkSize": 1_048_576, "sessionIDLength": 256]
        func text(_ value: Any, maximum: Int = 1024) -> Bool {
            guard let value = value as? String else { return false }
            return value.utf8.count <= maximum && !value.contains { $0.isNewline || $0.asciiValue.map { $0 < 32 || $0 == 127 } == true }
        }
        var result = input
        for (key, value) in input {
            if ranges.contains(key) { guard range(value) else { throw ProxyProfileError.invalid } }
            if numbers.contains(key) { guard integer(value) else { throw ProxyProfileError.invalid } }
            // Pinned SDK v1.260728.0 uses these limits only in the server's
            // splithttp/hub.go (upload queue and HTTP server). This app builds
            // client outbounds only; do not apply server caps to client memory.
            if key == "scMaxBufferedPosts" || key == "serverMaxHeaderBytes" {
                result.removeValue(forKey: key)
            }
            if let limit = limits[key], upper(value) > limit { throw ProxyProfileError.unsupported }
            if strings.contains(key) { guard text(value) else { throw ProxyProfileError.invalid } }
            if flags.contains(key) { guard let value = value as? NSNumber, isBoolean(value) else { throw ProxyProfileError.invalid } }
            if key == "headers" {
                guard let headers = value as? [String: String], headers.count <= 32,
                      headers.allSatisfy({ text($0.key, maximum: 128) && !$0.key.isEmpty && $0.key.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "-_.".contains($0)) } && $0.key.lowercased() != "host" && text($0.value) }) else { throw ProxyProfileError.invalid }
            }
            if key == "xmux" {
                guard var xmux = value as? [String: Any] else { throw ProxyProfileError.invalid }
                // This historical field is absent from the pinned SDK's
                // XmuxConfig. Only the inert legacy zero is recognized.
                if let legacy = xmux.removeValue(forKey: "cMaxLifetimeMs") {
                    guard let number = legacy as? NSNumber, !isBoolean(number),
                          number.doubleValue == 0 else { throw ProxyProfileError.unsupported }
                }
                guard Set(xmux.keys).isSubset(of: ["maxConcurrency", "maxConnections", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs", "hKeepAlivePeriod"]),
                      xmux.allSatisfy({ $0.key == "hKeepAlivePeriod" ? integer($0.value, signed: true) : range($0.value) }) else { throw ProxyProfileError.invalid }
                let budgets = ["maxConcurrency": 1_024, "maxConnections": 64, "cMaxReuseTimes": 1_000_000, "hMaxRequestTimes": 1_000_000, "hMaxReusableSecs": 86_400, "hKeepAlivePeriod": 3_600]
                guard xmux.allSatisfy({ upper($0.value) <= (budgets[$0.key] ?? 0) }) else { throw ProxyProfileError.unsupported }
                result[key] = xmux
            }
        }
        if let post = input["scMaxEachPostBytes"] {
            let lower = (post as? NSNumber)?.intValue ?? Int((post as? String ?? "").split(separator: "-").first ?? "") ?? 0
            guard lower > 0 else { throw ProxyProfileError.invalid }
        }
        if let raw = input["downloadSettings"] {
            guard var download = raw as? [String: Any],
                  Set(download.keys).isSubset(of: ["address", "port", "network", "security", "tlsSettings", "realitySettings", "xhttpSettings", "splithttpSettings"]),
                  let host = download["address"] as? String, let port = download["port"] as? NSNumber,
                  ["xhttp", "splithttp"].contains(download["network"] as? String ?? ""),
                  let http = (download["xhttpSettings"] ?? download["splithttpSettings"]) as? [String: Any],
                  http["downloadSettings"] == nil, http["extra"] == nil else { throw ProxyProfileError.unsupported }
            download.removeValue(forKey: "address"); download.removeValue(forKey: "port")
            let outbound: [String: Any] = ["protocol": "vless", "settings": ["vnext": [["address": host, "port": port, "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]], "streamSettings": download]
            let profile = try ProxyProfile.fromOutbound(outbound, name: "Download", source: source)
            guard var clean = try profile.outbound()["streamSettings"] as? [String: Any] else { throw ProxyProfileError.invalid }
            clean["address"] = profile.host; clean["port"] = Int(profile.port)
            result["downloadSettings"] = clean
        }
        let data = try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys])
        guard data.count <= 16_384 else { throw ProxyProfileError.tooLarge }; return data
    }
}

/// Conversions for the explicit import preview.
enum PanelNativeLink {
    private static func clean(_ s: String, _ limit: Int) -> Bool {
        !s.isEmpty && s.utf8.count <= limit && !s.unicodeScalars.contains { $0.value < 32 || $0.value == 127 }
    }
    private static func fields(_ url: URLComponents, allowed: Set<String>) throws -> [String:String] {
        var q: [String:String] = [:]
        for item in url.queryItems ?? [] {
            guard allowed.contains(item.name), q[item.name] == nil, let v = item.value, clean(v,2048) else { throw ProxyProfileError.invalid }
            q[item.name] = v
        }
        return q
    }
    private static func safeHost(_ host: String) -> Bool {
        let v = host.trimmingCharacters(in: CharacterSet(charactersIn:"[]"))
        if v.contains(":") {
            return validIPv6(v)
        }
        return !v.isEmpty && v.utf8.count <= 253 && v.split(separator:".",omittingEmptySubsequences:false).allSatisfy {
            (1...63).contains($0.utf8.count) && $0.first != "-" && $0.last != "-" &&
                $0.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
        }
    }
    static func wireguard(_ text: String) throws -> (name:String, config:String)? {
        let prefix = text.prefix(12).lowercased()
        if prefix.hasPrefix("vpn://") {
            guard text.utf8.count <= 65536 else { throw ProxyProfileError.tooLarge }
            let raw = String(text.dropFirst(6)).replacingOccurrences(of:"-",with:"+").replacingOccurrences(of:"_",with:"/")
            let padded = raw + String(repeating:"=",count:(4-raw.utf8.count%4)%4)
            guard let bytes = Data(base64Encoded:padded), let body = String(data:bytes,encoding:.utf8),
                  body.hasPrefix("[Interface]"), body.contains("[Peer]") else { throw ProxyProfileError.invalid }
            let remark = body.components(separatedBy:.newlines).first { $0.hasPrefix("# Name = ") }.map { String($0.dropFirst(9)) }
            return (remark.flatMap { clean($0,128) ? $0 : nil } ?? "AmneziaWG",body)
        }
        guard prefix.hasPrefix("wireguard://") else { return nil }
        guard text.utf8.count <= 16384, let uri = URLComponents(string:text), let host = uri.host, safeHost(host),
              let port = uri.port, (1...65535).contains(port), uri.password == nil, uri.path.isEmpty || uri.path == "/",
              let key = uri.user, Data(base64Encoded:key)?.count == 32 else { throw ProxyProfileError.invalid }
        let q = try fields(uri,allowed:["publickey","address","mtu","dns","presharedkey","keepalive"])
        guard let pub = q["publickey"], Data(base64Encoded:pub)?.count == 32, let ip = q["address"] else { throw ProxyProfileError.invalid }
        var config = ["[Interface]","PrivateKey = " + key,"Address = " + ip]
        if let m = q["mtu"] { guard let number=Int(m), (576...65535).contains(number) else { throw ProxyProfileError.invalid }; config.append("MTU = " + m) }
        if let dns = q["dns"] { config.append("DNS = " + dns) }
        let ipHost = host.trimmingCharacters(in:CharacterSet(charactersIn:"[]"))
        let endpoint = ipHost.contains(":") ? "[" + ipHost + "]" : ipHost
        config += ["[Peer]","PublicKey = " + pub,"Endpoint = " + endpoint + ":" + String(port),"AllowedIPs = 0.0.0.0/0, ::/0"]
        if let p = q["presharedkey"] { guard Data(base64Encoded:p)?.count == 32 else { throw ProxyProfileError.invalid };config.append("PresharedKey = " + p) }
        if let k = q["keepalive"] { guard UInt16(k) != nil else { throw ProxyProfileError.invalid };config.append("PersistentKeepalive = " + k) }
        let name = uri.fragment ?? host
        guard clean(name,128) else { throw ProxyProfileError.invalid }
        return (name,config.joined(separator:"\n"))
    }
    static func telegram(_ text:String) throws -> URL? {
        guard text.prefix(5).lowercased()=="tg://" else { return nil }
        guard text.utf8.count <= 8192, let uri = URLComponents(string:text), uri.host=="proxy", uri.user==nil, uri.password==nil, uri.port==nil, uri.path.isEmpty, uri.fragment==nil else { throw ProxyProfileError.invalid }
        let q = try fields(uri,allowed:["server","port","secret"])
        guard let host = q["server"], safeHost(host), let port = q["port"].flatMap(UInt16.init), port > 0,
              let secret = q["secret"], (32...1024).contains(secret.utf8.count), secret.utf8.count%2==0,
              secret.allSatisfy({ $0.isASCII && $0.isHexDigit }), let url=uri.url else { throw ProxyProfileError.invalid }
        return url
    }
}

enum ProxyImport {
    // Source-only budget. A full subscription repeats large routing tables in
    // every JSON object; only the small validated transport models are retained.
    // The encrypted profile and extension budgets remain unchanged at 1 MiB.
    static let maximumBytes = 32 * 1_048_576

    private static func panelGroup(name: String, config: [String: Any], outbounds: [[String: Any]], source: VPN013ConnectionKind) throws -> ProxyProfile? {
        guard let route = config["routing"] as? [String: Any], let balancers = route["balancers"] as? [[String: Any]],
              let rules = route["rules"] as? [[String: Any]], let selectedTag = rules.last?["balancerTag"] as? String,
              let selected = balancers.first(where: { $0["tag"] as? String == selectedTag }),
              let selectors = selected["selector"] as? [String], selectors.contains(name), selectors.count > 1 else { return nil }
        guard selectors.count <= 50, selectors.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 128 }) else { throw ProxyProfileError.invalid }
        let matches = outbounds.filter { node in
            guard let tag = node["tag"] as? String else { return false }
            return selectors.contains(where: { tag.hasPrefix($0) })
        }
        guard (1...50).contains(matches.count), let first = matches.first, first["tag"] as? String == name else { throw ProxyProfileError.invalid }
        var primary = try ProxyProfile.fromOutbound(first, name: name, source: source)
        primary.panelAlternatives = try matches.dropFirst().map { item in
            guard item["protocol"] as? String == primary.protocolName, let tag = item["tag"] as? String else { throw ProxyProfileError.invalid }
            var value = try ProxyProfile.fromOutbound(item, name: tag, source: source)
            value.id = ProxyProfile.placeholderID
            return value
        }
        try primary.validate()
        return primary
    }
    static func profiles(_ data: Data, source: VPN013ConnectionKind) throws -> [ProxyProfile] {
        guard data.count <= maximumBytes else { throw ProxyProfileError.tooLarge }
        guard source != .amneziawg, let raw = String(data: data, encoding: .utf8) else { throw ProxyProfileError.invalid }
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let prefix = text.prefix(12).lowercased()
        if text.first != "{" && text.first != "[" && !["vless://", "hysteria2://", "hy2://","tuic://","vmess://","trojan://","ss://"].contains(where: { prefix.hasPrefix($0) }) && !text.hasPrefix("#") {
            let compact = text.filter { !$0.isWhitespace }
            guard compact.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "+/=_-".contains($0)) }) else { throw ProxyProfileError.unsupported }
            let padded = compact.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + String(repeating: "=", count: (4 - compact.count % 4) % 4)
            guard let decoded = Data(base64Encoded: padded), let plain = String(data: decoded, encoding: .utf8) else { throw ProxyProfileError.invalid }
            text = plain.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        var result = [ProxyProfile]()
        if text.first == "{" || text.first == "[" {
            var ranked: [(profile: ProxyProfile, rank: Int)] = []
            var configCount = 0
            func add(_ profile: ProxyProfile, rank: Int) throws {
                func identity(_ value: ProxyProfile) -> ProxyProfile {
                    var value = value; value.id = ProxyProfile.placeholderID; if value.panelAlternatives == nil { value.name = "identity" }; return value
                }
                if let index = ranked.firstIndex(where: { identity($0.profile) == identity(profile) }) {
                    if rank >= ranked[index].rank { ranked[index] = (profile, rank) }
                } else {
                    guard ranked.count < 100 else { throw ProxyProfileError.tooLarge }
                    ranked.append((profile, rank))
                }
            }
            try ProxyJSONSource.forEachObject(Data(text.utf8)) { bytes in
                func decode() throws {
                guard let config = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else { throw ProxyProfileError.invalid }
                guard let outbounds = config["outbounds"] as? [[String: Any]] ?? (config["protocol"] is String ? [config] : nil) else { throw ProxyProfileError.invalid }
                let meta = config["meta"] as? [String: Any] ?? [:]
                let name = meta["serverName"] as? String ?? config["remarks"] as? String ?? source.title
                let automatic = name.lowercased().contains("авто") || name.lowercased().contains("auto")
                if automatic, let group = try panelGroup(name: name, config: config, outbounds: outbounds, source: source) {
                    try add(group, rank: 2)
                    configCount += 1
                    return
                }
                var first = true
                for outbound in outbounds where ["vless", "hysteria", "tuic", "vmess", "trojan", "shadowsocks"].contains(outbound["protocol"] as? String ?? "") {
                    let tag = outbound["tag"] as? String ?? ""
                    let reserve = ["backup-", "reserve-", "auto-", "lte-entry-"].contains(where: { tag.hasPrefix($0) })
                    let rank = reserve || automatic ? 0 : (first ? 2 : 1)
                    var value = try ProxyProfile.fromOutbound(outbound, name: first && !automatic ? name : (tag.isEmpty || reserve || automatic ? source.title : tag), source: source)
                    if rank == 0 { value.name = String(value.host.prefix(128)) }
                    try add(value, rank: rank); first = false
                }
                configCount += 1
                }
                #if canImport(ObjectiveC)
                try autoreleasepool(invoking: decode)
                #else
                try decode()
                #endif
            }
            // A multi-config subscription's primary entries define its visible
            // roster. Backup copies and its old Auto entry are not extra servers.
            // For a single standalone config all distinct VLESS candidates remain.
            let visible = ranked.filter { $0.rank > 0 }
            result = (configCount > 1 && !visible.isEmpty ? visible : ranked).map { $0.profile }
        } else {
            for line in text.split(whereSeparator: { $0.isNewline }) {
                let value = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if value.isEmpty || value.hasPrefix("#") { continue }
                result.append(try ProxyProfile.fromURI(value, source: source))
                if result.count > 100 { throw ProxyProfileError.tooLarge }
            }
        }
        guard !result.isEmpty else { throw ProxyProfileError.invalid }
        return result
    }
}

/// A bounded top-level JSON array scanner. Deserialize one object at a time so
/// repeated routing tables never accumulate as Foundation object graphs. Every
/// object's syntax is still checked by JSONSerialization; no JSON is executed.
private enum ProxyJSONSource {
    static func forEachObject(_ bytes: Data, visit: (Data) throws -> Void) throws {
        let count = bytes.count
        func whitespace(_ index: Int) -> Bool { [UInt8(9), 10, 13, 32].contains(bytes[index]) }
        var cursor = 0
        func skipSpace() { while cursor < count && whitespace(cursor) { cursor += 1 } }
        skipSpace(); guard cursor < count else { throw ProxyProfileError.invalid }
        if bytes[cursor] == 123 {
            guard count <= 1_048_576 else { throw ProxyProfileError.configurationTooLarge }
            try visit(bytes); return
        }
        guard bytes[cursor] == 91 else { throw ProxyProfileError.invalid }
        cursor += 1; var objects = 0
        while true {
            skipSpace()
            guard cursor < count, bytes[cursor] == 123, objects < 128 else { throw ProxyProfileError.invalid }
            let start = cursor; var depth = 0; var quoted = false; var escaped = false
            while cursor < count {
                let byte = bytes[cursor]; cursor += 1
                guard cursor - start <= 1_048_576 else { throw ProxyProfileError.configurationTooLarge }
                if quoted {
                    if escaped { escaped = false }
                    else if byte == 92 { escaped = true }
                    else if byte == 34 { quoted = false }
                } else if byte == 34 { quoted = true }
                else if byte == 123 || byte == 91 { depth += 1; guard depth <= 128 else { throw ProxyProfileError.invalid } }
                else if byte == 125 || byte == 93 { depth -= 1; if depth == 0 { break }; guard depth > 0 else { throw ProxyProfileError.invalid } }
            }
            guard depth == 0, !quoted else { throw ProxyProfileError.invalid }
            try visit(bytes.subdata(in: start..<cursor)); objects += 1
            skipSpace(); guard cursor < count else { throw ProxyProfileError.invalid }
            if bytes[cursor] == 93 { cursor += 1; skipSpace(); guard cursor == count else { throw ProxyProfileError.invalid }; return }
            guard bytes[cursor] == 44 else { throw ProxyProfileError.invalid }; cursor += 1
        }
    }
}
