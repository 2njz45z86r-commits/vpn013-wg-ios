// SPDX-License-Identifier: MIT
import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

struct ProxyRoutingPolicy: Codable, Equatable {
    enum Mode: String, Codable, CaseIterable {
        case all, bypass, only
        var title: String {
            switch self {
            case .all: return "Весь трафик через VPN"
            case .bypass: return "Выбранное — напрямую"
            case .only: return "Только выбранное — через VPN"
            }
        }
    }
    var mode: Mode = .all
    var domains: [String] = []
    var networks: [String] = []
    var serviceSelection: ServiceRoutingSelection? = nil

    var displayTitle: String {
        switch serviceSelection?.mode {
        case .only: return "VPN только для выбранных сервисов"
        case .bypass: return "Выбранные сервисы — без VPN"
        default: return mode.title
        }
    }

    func resolved() throws -> (mode: Mode, domains: [String], networks: [String]) {
        if let selection = serviceSelection,
           let plan = try ServiceRoutingCatalog.shared.get().resolve(selection) {
            return (plan.mode == .only ? .only : .bypass, plan.domains, plan.networks)
        }
        return (mode, domains, networks)
    }

    static func domain(_ raw: String) throws -> String {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard value.utf8.count <= 253, parts.count >= 2,
              parts.allSatisfy({ part in (1...63).contains(part.utf8.count) && part.first != "-" && part.last != "-" && part.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") } })
        else { throw ProxyProfileError.invalid }
        return value
    }
    static func validNetwork(_ value: String) -> Bool {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]), String(prefix) == parts[1] else { return false }
        var v4 = in_addr(); var v6 = in6_addr()
        return ((0...32).contains(prefix) && inet_pton(AF_INET, String(parts[0]), &v4) == 1) ||
            ((0...128).contains(prefix) && inet_pton(AF_INET6, String(parts[0]), &v6) == 1)
    }
    func validate() throws {
        guard domains.count <= 200, networks.count <= 200,
              try domains.allSatisfy({ try Self.domain($0) == $0 }),
              networks.allSatisfy(Self.validNetwork),
              mode == .all || !domains.isEmpty || !networks.isEmpty else { throw ProxyProfileError.invalid }
        _ = try resolved()
    }
}

struct ProxyTunnelPayload: Codable, Equatable {
    var profile: ProxyProfile
    var routing: ProxyRoutingPolicy = ProxyRoutingPolicy()
    var automaticCandidates: [ProxyProfile]? = nil
    var automaticEnabled: Bool? = nil
    var subscriptionID: UUID? = nil
    var candidates: [ProxyProfile] { automaticCandidates ?? profile.panelCandidates }
    func validate() throws {
        try profile.validate(); try routing.validate()
        guard (1...50).contains(candidates.count), Set(candidates.map { $0.id }).count == candidates.count,
              candidates.contains(where: { $0.id == profile.id }), candidates.allSatisfy({ $0.source == profile.source }) else { throw ProxyProfileError.invalid }
        for candidate in candidates { try candidate.validate() }
    }
    func selecting(_ index: Int) -> Self {
        var value = self; value.automaticCandidates = candidates; value.profile = candidates[index]; return value
    }
    private func checkAdditional(_ hosts: [String: String]) throws {
        for endpoint in profile.additionalEndpoints {
            guard let host = hosts[endpoint.host] else { throw ProxyProfileError.invalid }
            var v4 = in_addr(); var v6 = in6_addr()
            guard inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1 else { throw ProxyProfileError.invalid }
        }
    }
    func probeConfiguration(resolvedHost: String, additionalHosts: [String: String] = [:]) throws -> Data {
        try validate()
        try checkAdditional(additionalHosts)
        var v4 = in_addr(); var v6 = in6_addr()
        guard inet_pton(AF_INET, resolvedHost, &v4) == 1 || inet_pton(AF_INET6, resolvedHost, &v6) == 1 else { throw ProxyProfileError.invalid }
        return try JSONSerialization.data(withJSONObject: ["log": ["loglevel": "none"], "inbounds": [], "outbounds": [try profile.outbound(resolvedHost: resolvedHost, additionalHosts: additionalHosts)]], options: [.sortedKeys])
    }

    /// Construct our own bounded TUN configuration. Imported top-level JSON never
    /// becomes executable core configuration or a filesystem/log/API instruction.
    func configuration(resolvedHost: String, additionalHosts: [String: String] = [:]) throws -> Data {
        try validate()
        try checkAdditional(additionalHosts)
        var v4 = in_addr(); var v6 = in6_addr()
        guard inet_pton(AF_INET, resolvedHost, &v4) == 1 || inet_pton(AF_INET6, resolvedHost, &v6) == 1 else { throw ProxyProfileError.invalid }
        var rules: [[String: Any]] = [["type": "field", "port": "53", "outboundTag": "vpn013-proxy"]]
        let plan = try routing.resolved()
        let selectedTag = plan.mode == .bypass ? "vpn013-direct" : "vpn013-proxy"
        if plan.mode != .all {
            if !plan.domains.isEmpty { rules.append(["type": "field", "domain": plan.domains.map { "domain:" + $0 }, "outboundTag": selectedTag]) }
            if !plan.networks.isEmpty { rules.append(["type": "field", "ip": plan.networks, "outboundTag": selectedTag]) }
        }
        rules.append(["type": "field", "network": "tcp,udp", "outboundTag": plan.mode == .only ? "vpn013-direct" : "vpn013-proxy"])
        let object: [String: Any] = [
            "log": ["loglevel": "none"], "stats": [:],
            "policy": ["system": ["statsInboundUplink": true, "statsInboundDownlink": true], "levels": ["0": ["bufferSize": 64, "connIdle": 120]]],
            "inbounds": [["tag": "vpn013-tun", "protocol": "tun", "settings": ["name": "utun", "MTU": 1280, "userLevel": 0],
                          "sniffing": ["enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true]]],
            "outbounds": [try profile.outbound(resolvedHost: resolvedHost, additionalHosts: additionalHosts), ["tag": "vpn013-direct", "protocol": "freedom", "settings": [:]]],
            "routing": ["domainStrategy": "AsIs", "rules": rules]
        ]
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }
}

struct ProxyTraffic: Codable {
    let running: Bool
    var rx: Int64
    var tx: Int64
    var selectedName: String? = nil
    var selectedEndpoint: String? = nil
    var automatic: Bool? = nil
    var httpsMilliseconds: Double? = nil
    var httpsCheckedAt: Date? = nil
    var httpsResponded: Bool? = nil

    static func validated(_ data: Data, payload: ProxyTunnelPayload) -> Self? {
        guard data.count < 4096, let value = try? JSONDecoder().decode(Self.self, from: data),
              value.running, value.rx >= 0, value.tx >= 0,
              let name = value.selectedName, let endpoint = value.selectedEndpoint,
              payload.candidates.contains(where: { $0.name == name && $0.endpoint == endpoint }),
              (value.httpsCheckedAt == nil) == (value.httpsResponded == nil),
              value.httpsResponded != false || value.httpsMilliseconds == nil,
              value.httpsCheckedAt.map({ $0.timeIntervalSinceReferenceDate.isFinite }) ?? true,
              value.httpsMilliseconds.map({ $0.isFinite && $0 >= 0 && $0 <= 60_000 }) ?? true else { return nil }
        return value
    }
}
