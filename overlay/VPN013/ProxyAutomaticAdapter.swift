// SPDX-License-Identifier: MIT
import Foundation
import NetworkExtension
import Network

/// All state and scheduling live in the extension's main queue. Candidate probes
/// use a separate serial queue: no TUN ownership, no host app timer, no fake ping.
final class ProxyPacketAdapter {
    var onExhausted: (() -> Bool)?
    var onVerifiedTraffic: (() -> Void)?
    private weak var provider: NEPacketTunnelProvider?
    private let primary: ProxySinglePacketAdapter
    private let resolver = DispatchQueue(label: "VPN013.auto.resolve")
    private let probes = DispatchQueue(label: "VPN013.auto.probes", qos: .utility)
    private var epoch = UUID()
    private var probeGeneration = UUID()
    private var timer: DispatchWorkItem?
    private var deadline: DispatchWorkItem?
    private var pending: ((Error?) -> Void)?
    private var payload: ProxyTunnelPayload?
    private var resolved: [String?] = []
    private var additional: [[String: String]] = []
    private var selected = 0
    private var connectionRevision = UUID()
    private var trafficOverflow = false
    private var enabled = false
    private var monitor: NWPathMonitor?
    private var pathKind: Int?
    private var online = true
    private var applying = false
    private var failures = 0
    private var lastCheck: (at: Date, responded: Bool, latency: Double?)?
    private var lastSwitch: TimeInterval = 0
    private var nextComparison: TimeInterval = 0
    private var carriedRX: Int64 = 0
    private var carriedTX: Int64 = 0
    init(provider: NEPacketTunnelProvider) { self.provider = provider; primary = ProxySinglePacketAdapter(provider: provider) }

    func start(_ value: ProxyTunnelPayload, preResolved: [String: String] = [:], completion: @escaping (Error?) -> Void) {
        dispatchPrecondition(condition: .onQueue(.main))
        do { try value.validate() } catch { completion(PacketTunnelProviderError.savedProtocolConfigurationIsInvalid); return }
        let token = UUID(); epoch = token; payload = value; pending = completion; enabled = (value.automaticEnabled ?? false) || value.profile.panelAlternatives != nil
        let monitor = NWPathMonitor()
        self.monitor?.cancel(); self.monitor = monitor
        online = true; pathKind = nil
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self, self.epoch == token else { return }
            let kind = path.usesInterfaceType(.wifi) ? 1 : path.usesInterfaceType(.cellular) ? 2 :
                path.usesInterfaceType(.wiredEthernet) ? 3 : 0
            let available = path.status == .satisfied
            let changed = self.pathKind.map { $0 != kind } ?? false
            self.pathKind = kind
            if available != self.online || (available && changed) {
                self.online = available
                self.recheckNetwork()
            }
        }
        monitor.start(queue: .main)
        let timeout = DispatchWorkItem { [weak self] in
            guard let self = self, self.epoch == token, self.pending != nil else { return }
            let done = self.pending; self.pending = nil
            self.stop { }; done?(PacketTunnelProviderError.dnsResolutionFailure)
        }
        deadline = timeout; DispatchQueue.main.asyncAfter(deadline: .now() + 20, execute: timeout)
        resolver.async {
            var secondary: [[String: String]] = []
            let addresses = value.candidates.map { profile -> String? in
                var hosts: [String: String] = [:]
                for endpoint in profile.additionalEndpoints {
                    if let host = preResolved[endpoint.host] ?? ProxySinglePacketAdapter.resolve(endpoint.host, port: endpoint.port) { hosts[endpoint.host] = host }
                }
                secondary.append(hosts)
                guard hosts.count == profile.additionalEndpoints.count else { return nil }
                return preResolved[profile.host] ?? ProxySinglePacketAdapter.resolve(profile.host, port: profile.port)
            }
            DispatchQueue.main.async { [secondary] in
                guard self.epoch == token else { return }; self.resolved = addresses; self.additional = secondary
                let current = value.candidates.firstIndex { $0.id == value.profile.id } ?? 0
                guard value.profile.panelAlternatives != nil else {
                    self.install(current, token: token) { self.finish($0) }
                    return
                }
                let configurations = value.candidates.indices.compactMap { index -> (Int, String)? in
                    guard let host = addresses[index],
                          let data = try? value.selecting(index).probeConfiguration(resolvedHost: host, additionalHosts: secondary[index]),
                          let text = String(data:data,encoding:.utf8) else { return nil }
                    return (index,text)
                }
                guard let first = configurations.first else { self.finish(PacketTunnelProviderError.dnsResolutionFailure); return }
                let probeEpoch = R013ProxyProbeReset()
                self.probes.async {
                    // A shared entry IP cannot identify the fastest overseas exit.
                    // Give the initial pass a short budget, then compare the entire
                    // group in the extension while the tunnel is in service.
                    let cutoff = ProcessInfo.processInfo.systemUptime + 6
                    var samples: [AutomaticLatencySample] = []
                    for (index, text) in configurations {
                        guard ProcessInfo.processInfo.systemUptime < cutoff else { break }
                        let ms = text.withCString { R013ProxyProbe($0,probeEpoch) }
                        if ms.isFinite && ms >= 0 { samples.append(AutomaticLatencySample(index:index,milliseconds:ms,metric:.tunneledHTTP)) }
                    }
                    let best = AutomaticSelection.best(samples,count:value.candidates.count,metric:.tunneledHTTP)
                    DispatchQueue.main.async {
                        guard self.epoch == token else { return }
                        self.install(best?.index ?? first.0,token:token) { error in
                            if error == nil { self.nextComparison = ProcessInfo.processInfo.systemUptime }
                            self.finish(error)
                        }
                    }
                }
            }
        }
    }
    private func finish(_ error: Error?) {
        deadline?.cancel(); deadline = nil; let callback = pending; pending = nil; callback?(error)
    }
    private func install(_ index: Int, token: UUID, completion: @escaping (Error?) -> Void) {
        guard epoch == token, let value = payload, resolved.indices.contains(index), let host = resolved[index] else { completion(PacketTunnelProviderError.dnsResolutionFailure); return }
        applying = true; connectionRevision = UUID()
        primary.start(value.selecting(index), resolvedHost: host, additionalHosts: additional[index], excludedHosts: resolved.compactMap { $0 } + additional.flatMap { $0.values }) { error in
            guard self.epoch == token else { return }; self.applying = false
            if error == nil {
                self.selected = index; self.failures = 0; self.lastCheck = nil
                self.lastSwitch = ProcessInfo.processInfo.systemUptime; self.nextComparison = self.lastSwitch + AutomaticSelection.checkInterval
                self.schedule(after: 8)
            }
            completion(error)
        }
    }
    func recheckNetwork() {
        dispatchPrecondition(condition: .onQueue(.main))
        guard enabled, !applying, pending == nil, payload != nil else { return }
        lastCheck = nil; failures = 0; probeGeneration = UUID()
        timer?.cancel(); timer = nil
        _ = R013ProxyProbeReset()
        if online { schedule(after: 2) }
    }
    func setAutomaticEnabled(_ value: Bool) {
        dispatchPrecondition(condition: .onQueue(.main))
        let shouldSelect = value || payload?.profile.panelAlternatives != nil
        guard enabled != shouldSelect else { return }
        enabled = shouldSelect; lastCheck = nil; probeGeneration = UUID(); timer?.cancel(); timer = nil; _ = R013ProxyProbeReset()
        if shouldSelect { schedule(after: 1) }
    }
    private func schedule(after seconds: TimeInterval) {
        timer?.cancel(); timer = nil; guard enabled, !applying else { return }
        let token = epoch
        let item = DispatchWorkItem { [weak self] in guard let self = self, self.epoch == token else { return }; self.timer = nil; self.check(token) }
        timer = item; DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: item)
    }
    private func check(_ token: UUID) {
        guard enabled, online, !applying, epoch == token, let value = payload else { return }
        let current = selected; let comparisonDue = ProcessInfo.processInfo.systemUptime >= nextComparison
        let compare = comparisonDue || failures >= 1
        let order = [current] + (compare ? value.candidates.indices.filter { $0 != current } : [])
        let configurations: [(Int, String)] = order.compactMap { index in
            guard let host = resolved[index], let data = try? value.selecting(index).probeConfiguration(resolvedHost: host, additionalHosts: additional[index]), let text = String(data: data, encoding: .utf8) else { return nil }; return (index, text)
        }
        let probeEpoch = R013ProxyProbeReset()
        let generation = UUID(); probeGeneration = generation
        probes.async {
            var samples: [AutomaticLatencySample] = []
            var secondaryVerified = false
            for (index, text) in configurations {
                let ms = index == current ? R013ActiveProxyProbe(probeEpoch, 0) : text.withCString { R013ProxyProbe($0, probeEpoch) }
                if index == current {
                    // Timestamp only the active outbound, before comparing other candidates.
                    var measured = ms
                    if !(ms.isFinite && ms >= 0) {
                        measured = R013ActiveProxyProbe(probeEpoch, 1)
                        secondaryVerified = measured.isFinite && measured >= 0
                    }
                    let ok = measured.isFinite && measured >= 0
                    let sample = (at: Date(), responded: ok, latency: ok && measured <= 60_000 ? measured : nil)
                    DispatchQueue.main.async {
                        guard self.epoch == token, self.probeGeneration == generation, self.enabled,
                              !self.applying, self.selected == current else { return }
                        self.lastCheck = sample
                    }
                }
                if ms.isFinite && ms >= 0 { samples.append(AutomaticLatencySample(index: index, milliseconds: ms, metric: .tunneledHTTP)) }
            }
            DispatchQueue.main.async { [samples, secondaryVerified] in
                guard self.epoch == token, self.probeGeneration == generation, self.enabled, !self.applying else { return }
                let currentSample = samples.first { $0.index == current }
                let currentVerified = currentSample != nil || secondaryVerified
                if currentVerified { self.onVerifiedTraffic?() }
                self.failures = currentVerified ? 0 : self.failures + 1
                let now = ProcessInfo.processInfo.systemUptime
                if self.failures >= 2, samples.isEmpty, self.onExhausted?() == true { return }
                if comparisonDue { repeat { self.nextComparison += AutomaticSelection.checkInterval } while self.nextComparison <= now }
                if let replacement = AutomaticSelection.replacement(current: currentSample, candidates: samples, count: value.candidates.count, currentIndex: current, consecutiveFailures: self.failures, secondsSinceSwitch: now - self.lastSwitch) { self.switchTo(replacement, token: token) }
                else { self.schedule(after: 15) }
            }
        }
    }
    private func switchTo(_ index: Int, token: UUID) {
        guard epoch == token, enabled, !applying else { return }
        let previous = selected; applying = true; provider?.reasserting = true
        primary.statistics { data in
            DispatchQueue.main.async {
                guard self.epoch == token else { return }
                guard self.enabled else { self.applying = false; self.provider?.reasserting = false; return }
                if let data = data, let value = try? JSONDecoder().decode(ProxyTraffic.self, from: data), value.rx >= 0, value.tx >= 0 {
                    let rx = self.carriedRX.addingReportingOverflow(value.rx), tx = self.carriedTX.addingReportingOverflow(value.tx)
                    if rx.overflow || tx.overflow { self.trafficOverflow = true }
                    else { self.carriedRX = rx.partialValue; self.carriedTX = tx.partialValue }
                }
                self.primary.stop {
                    guard self.epoch == token else { return }
                    let destination = self.enabled ? index : previous
                    self.install(destination, token: token) { error in
                        guard self.epoch == token else { return }
                        if error == nil { self.provider?.reasserting = false; return }
                        self.install(previous, token: token) { recovery in
                            guard self.epoch == token else { return }; self.provider?.reasserting = false
                            if recovery != nil { self.provider?.cancelTunnelWithError(PacketTunnelProviderError.couldNotStartBackend) }
                        }
                    }
                }
            }
        }
    }
    func stop(completion: @escaping () -> Void) {
        dispatchPrecondition(condition: .onQueue(.main))
        monitor?.cancel(); monitor = nil
        epoch = UUID(); enabled = false; lastCheck = nil; timer?.cancel(); timer = nil
        _ = R013ProxyProbeReset(); finish(NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled))
        primary.stop(completion: completion)
    }
    func statistics(completion: @escaping (Data?) -> Void) {
        dispatchPrecondition(condition: .onQueue(.main))
        guard !applying, !trafficOverflow else { completion(nil); return }
        let token = epoch, revision = connectionRevision, index = selected
        primary.statistics { data in
            DispatchQueue.main.async {
                guard self.epoch == token, self.connectionRevision == revision, self.selected == index, !self.applying, !self.trafficOverflow,
                      let data = data, var value = try? JSONDecoder().decode(ProxyTraffic.self, from: data), value.running, value.rx >= 0, value.tx >= 0,
                      let profile = self.payload?.candidates[index] else { completion(nil); return }
                let rx = value.rx.addingReportingOverflow(self.carriedRX), tx = value.tx.addingReportingOverflow(self.carriedTX)
                guard !rx.overflow, !tx.overflow else { completion(nil); return }
                value.rx = rx.partialValue; value.tx = tx.partialValue
                value.selectedName = profile.name; value.selectedEndpoint = profile.endpoint; value.automatic = self.enabled
                value.httpsMilliseconds = self.lastCheck?.latency
                value.httpsResponded = self.lastCheck?.responded
                value.httpsCheckedAt = self.lastCheck?.at
                completion(try? JSONEncoder().encode(value))
            }
        }
    }
    #if R013_PROXY_AUTO_TESTING
    func checkForTesting(comparing: Bool, finished: @escaping () -> Void) {
        timer?.cancel(); timer = nil
        if comparing { nextComparison = ProcessInfo.processInfo.systemUptime }
        check(epoch)
        probes.async { DispatchQueue.main.async { finished() } }
    }
    var selectedForTesting: Int { selected }
    var checkingForTesting: Bool { timer != nil }
    func switchForTesting(_ index: Int) { switchTo(index, token: epoch) }
    #endif
}
