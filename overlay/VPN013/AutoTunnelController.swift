// SPDX-License-Identifier: MIT
import Foundation
import Network
import NetworkExtension

/// All mutable state lives on the main queue; callbacks carry an epoch to ignore stale work.
final class AutoTunnelController {
    var onExhausted: (() -> Bool)?
    var onVerifiedTraffic: (() -> Void)?
    private var cycleHadTraffic = false
    private weak var provider: NEPacketTunnelProvider?
    private let adapter: WireGuardAdapter
    private let candidates: [TunnelConfiguration]
    private let configuredCandidates: [TunnelConfiguration]
    private let hourly: HourlyProbeSupport?
    private var policy: AutoFailoverPolicy
    private var timer: DispatchWorkItem?
    private var pathMonitor: NWPathMonitor?
    private var probe: TunnelHTTPSProbe?
    private var epoch = 0
    private var networkAvailable = true
    private var pathKind: Int?
    private var installedIndex: Int
    private var applying = false
    private var enabled = true
    var automaticEnabled: Bool { enabled }
    private var pausePending = false
    private var phaseText = "Проверка соединения"
    private var latestCheck: VPN013TunnelCheck?
    private var retryText = ""
    private(set) var phase: String {
        get { latestCheck.map { $0.summary(at: Date()) + retryText } ?? phaseText }
        set { phaseText = newValue; latestCheck = nil }
    }
    var hasFreshResponse: Bool {
        enabled && !applying && networkAvailable && latestCheck?.verified(at: Date()) == true
    }
    var activeName: String { configuredCandidates[installedIndex].name ?? "Сервер" }
    var currentConfiguration: TunnelConfiguration? { applying ? nil : configuredCandidates[installedIndex] }
    var connectionRevision: Int { epoch }
    init(provider: NEPacketTunnelProvider, adapter: WireGuardAdapter, candidates: [TunnelConfiguration], initialIndex: Int, hourly: HourlyProbeSupport? = nil, configuredCandidates: [TunnelConfiguration]? = nil) {
        self.provider = provider; self.adapter = adapter; self.candidates = candidates
        // Numeric connection snapshots permit failover even when the old
        // tunnel's DNS is dead. UI identity always keeps the imported domain.
        if let configured = configuredCandidates, configured.count == candidates.count {
            self.configuredCandidates = configured
        } else { self.configuredCandidates = candidates }
        policy = AutoFailoverPolicy(count: candidates.count, initialIndex: initialIndex)
        installedIndex = initialIndex; self.hourly = hourly
    }
    func start() {
        dispatchPrecondition(condition: .onQueue(.main))
        let monitor = NWPathMonitor(); pathMonitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self, self.policy.running, self.enabled else { return }
            let available = path.status == .satisfied
            let kind = path.usesInterfaceType(.wifi) ? 1 : path.usesInterfaceType(.cellular) ? 2 :
                path.usesInterfaceType(.wiredEthernet) ? 3 : 0
            let changed = self.pathKind.map { $0 != kind } ?? false
            self.pathKind = kind
            if available != self.networkAvailable || (available && changed) {
                self.networkAvailable = available
                self.recheckNetwork()
            }
        }
        monitor.start(queue: .main)
        hourly?.start(candidates: candidates, current: { [weak self] in
            guard let self = self, self.policy.running, self.enabled, self.networkAvailable else { return nil }
            return self.currentConfiguration
        }, apply: { [weak self] index, permit, done in
            guard let self = self, self.policy.running, !self.applying else {
                _ = permit.commit(.unknown); done(); return
            }
            self.applyCandidate(index, probePermit: permit, hourlyDone: done)
        })
        schedule(after: 8)
    }
    /// Pause checks without stopping the installed backend. If a replacement is
    /// already committed, let it finish before draining probes; never cancel a
    /// restart between stop and start.
    func setEnabled(_ value: Bool) {
        dispatchPrecondition(condition: .onQueue(.main))
        enabled = value
        if applying { pausePending = !value; return }
        pausePending = false
        if value {
            guard pathMonitor == nil else { return }
            phase = "Проверка соединения"; start()
        } else {
            epoch += 1; timer?.cancel(); timer = nil; hourly?.stop()
            probe?.cancel(); probe = nil; pathMonitor?.cancel(); pathMonitor = nil
            phase = "Авто выключено · выбранный сервер"
        }
    }
    func recheckNetwork() {
        dispatchPrecondition(condition: .onQueue(.main))
        guard policy.running, enabled, !applying else { return }
        latestCheck = nil
        epoch += 1
        probe?.cancel(); probe = nil
        phase = networkAvailable ? "Проверка связи" : "Ожидание сети"
        schedule(after: networkAvailable ? 2 : 15)
    }
    func stop() {
        dispatchPrecondition(condition: .onQueue(.main))
        latestCheck = nil; epoch += 1; policy.stop(); timer?.cancel(); timer = nil; hourly?.stop()
        applying=false;provider?.reasserting=false
        probe?.cancel(); probe = nil; pathMonitor?.cancel(); pathMonitor = nil
    }
    private func schedule(after seconds: TimeInterval) {
        timer?.cancel()
        timer = nil
        guard policy.running, enabled, !applying else { return }
        let scheduledEpoch = epoch
        let item = DispatchWorkItem { [weak self] in
            guard let self = self, self.epoch == scheduledEpoch, !self.applying else { return }
            self.timer = nil
            self.check()
        }
        timer = item; DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: item)
    }
    private func check() {
        guard policy.running, enabled, !applying, let provider = provider else { return }
        guard networkAvailable else { phase = "Ожидание сети"; schedule(after: 15); return }
        if installedIndex != policy.current { applyCandidate(policy.current); return }
        let stamp = epoch
        probe = TunnelHTTPSProbe(provider: provider)
        probe?.run { [weak self] healthy, latency in
            guard let self = self, self.policy.running, self.enabled, self.epoch == stamp else { return }
            self.probe = nil
            if healthy { self.onVerifiedTraffic?() }
            if healthy, let latency = latency, latency.isFinite,
               latency > AutoFailoverPolicy.maximumLatencyMilliseconds { self.cycleHadTraffic = true }
            switch self.policy.record(healthy: healthy, networkAvailable: self.networkAvailable, latencyMilliseconds: latency) {
            case .stay:
                self.cycleHadTraffic = false
                self.retryText = ""
                self.latestCheck = VPN013TunnelCheck(checkedAt: Date(), responded: healthy, milliseconds: latency)
                self.schedule(after: 15)
            case .wait(let seconds):
                if seconds == 60 {
                    let failedCycle = !self.cycleHadTraffic; self.cycleHadTraffic = false
                    if failedCycle, self.onExhausted?() == true { return }
                }
                if !self.networkAvailable {
                    self.phase = "Ожидание сети"
                } else {
                    self.retryText = seconds == 60 ? " · Повтор через минуту" : " · Повторная проверка"
                    self.latestCheck = VPN013TunnelCheck(checkedAt: Date(), responded: healthy, milliseconds: latency)
                }
                self.schedule(after: seconds)
            case .switchTo(let index):
                self.applyCandidate(index)
            case .stopped: break
            }
        }
    }
    private func applyCandidate(_ index: Int, probePermit: R013PrimaryPermit? = nil, hourlyDone: (() -> Void)? = nil) {
        guard policy.running, enabled, !applying, candidates.indices.contains(index) else {
            if let permit = probePermit { _ = permit.commit(.unknown) }
            hourlyDone?(); return
        }
        let adopted: UInt64
        if let permit = probePermit {
            guard let ticket = permit.adoptForPrimary() else { _ = permit.commit(.unknown); hourlyDone?(); return }
            adopted = ticket; policy.selectMeasuredCandidate(index)
        } else { adopted = 0 }
        phase = "Переключение на " + (candidates[index].name ?? "сервер")
        applying = true; epoch += 1; let change = epoch
        timer?.cancel(); timer = nil
        probe?.cancel(); probe = nil
        wg_log(.info, message: "Auto failover: candidate index=\(index)")
        provider?.reasserting = true
        // The adopted choice is already drained. Restart inside the SAME packet
        // tunnel, retaining complete AWG settings and never editing source profiles.
        adapter.stop(primaryTransition: adopted) { [weak self] stopError in
            DispatchQueue.main.async {
                guard let self = self, self.policy.running, self.epoch == change else { hourlyDone?(); return }
                guard stopError == nil else {
                    self.applying = false; self.provider?.reasserting = false
                    self.phase = "Переключение отложено. Повторная проверка"
                    if self.pausePending { self.setEnabled(false) }
                    self.schedule(after: 5); hourlyDone?(); return
                }
                self.adapter.start(tunnelConfiguration: self.candidates[index]) { [weak self] error in
                    DispatchQueue.main.async {
                        guard let self = self, self.policy.running, self.epoch == change else { hourlyDone?(); return }
                        self.applying = false; self.provider?.reasserting = false
                        if error == nil {
                            self.installedIndex = index; self.phase = "Проверка нового сервера"; self.schedule(after: 8)
                        } else {
                            self.phase = "Не удалось подключиться. Повторная попытка"
                            switch self.policy.record(healthy: false, networkAvailable: true) {
                            case .switchTo(let next): self.applyCandidate(next)
                            case .wait(let seconds):
                                if seconds == 60, !self.cycleHadTraffic, self.onExhausted?() == true { break }
                                self.cycleHadTraffic = false; self.schedule(after: seconds)
                            default: self.schedule(after: 60)
                            }
                        }
                        hourlyDone?()
                        if self.pausePending { self.setEnabled(false) }
                    }
                }
            }
        }
    }

    #if R013_AUTO_LIFECYCLE_TESTING
    // Only the standalone native harness uses these; never a Release entry point.
    func applyForTesting(_ index: Int, permit: R013PrimaryPermit? = nil, done: (() -> Void)? = nil) {
        applyCandidate(index, probePermit: permit, hourlyDone: done)
    }
    func checkForTesting() { check() }
    func scheduleForTesting() { schedule(after: 60) }
    var pendingHealthForTesting: Bool { timer != nil }
    var applyingForTesting: Bool { applying }
    var installedForTesting: Int { installedIndex }
    #endif
}

/// Explicit through-tunnel API; a normal provider URLSession could bypass the VPN.
/// Two independent HTTPS origins, system TLS validation, no credentials or identifiers sent.
private final class TunnelHTTPSProbe {
    private weak var provider: NEPacketTunnelProvider?
    private var connection: NWTCPConnection?
    private var observation: NSKeyValueObservation?
    private var deadline: DispatchWorkItem?
    private var completion: ((Bool, Double?) -> Void)?
    private var endpointIndex = 0
    private var requestSent = false
    private var response = Data()
    private var requestStartedAt: TimeInterval?
    private var slowLatency: Double?
    private let endpoints = [("www.apple.com", "/library/test/success.html"), ("dns.google", "/resolve?name=example.com&type=A")]
    init(provider: NEPacketTunnelProvider) { self.provider = provider }
    func run(completion: @escaping (Bool, Double?) -> Void) { self.completion = completion; attempt() }
    func cancel() { completion = nil; cleanup() }
    private func cleanup() { deadline?.cancel(); deadline = nil; observation = nil; connection?.cancel(); connection = nil }
    private func finish(_ healthy: Bool, latency: Double? = nil) { let done = completion; completion = nil; cleanup(); done?(healthy, latency) }
    private func failed(_ item: NWTCPConnection) {
        guard completion != nil, connection === item else { return }
        cleanup(); endpointIndex += 1
        if endpointIndex < endpoints.count { attempt() }
        else if let latency = slowLatency { finish(true, latency: latency) }
        else { finish(false) }
    }
    private func attempt() {
        guard let provider = provider, completion != nil else { finish(false); return }
        requestSent = false; response = Data(); requestStartedAt = nil
        let target = endpoints[endpointIndex]
        let item = provider.createTCPConnectionThroughTunnel(to: NWHostEndpoint(hostname: target.0, port: "443"), enableTLS: true, tlsParameters: nil, delegate: nil)
        connection = item
        let timeout = DispatchWorkItem { [weak self, weak item] in if let item = item { self?.failed(item) } }
        deadline = timeout; DispatchQueue.main.asyncAfter(deadline: .now() + 4, execute: timeout)
        observation = item.observe(\.state, options: [.initial, .new]) { [weak self] item, _ in
            DispatchQueue.main.async {
                guard let self = self, self.connection === item, self.completion != nil else { return }
                if item.state == .connected && !self.requestSent {
                    self.requestSent = true
                    self.requestStartedAt = ProcessInfo.processInfo.systemUptime
                    let request = "GET \(target.1) HTTP/1.1\r\nHost: \(target.0)\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n"
                    item.write(Data(request.utf8)) { [weak self] error in
                        DispatchQueue.main.async { if error != nil { self?.failed(item) } else { self?.read(item) } }
                    }
                } else if item.state == .disconnected || item.state == .cancelled { self.failed(item) }
            }
        }
    }
    private func read(_ item: NWTCPConnection) {
        guard completion != nil, connection === item else { return }
        item.readMinimumLength(1, maximumLength: 1024) { [weak self] data, error in
            DispatchQueue.main.async {
                guard let self = self, self.connection === item, self.completion != nil else { return }
                guard error == nil, let data = data, !data.isEmpty else { self.failed(item); return }
                self.response.append(data)
                let text = String(decoding: self.response, as: UTF8.self)
                if text.contains("\r\n\r\n") {
                    let line = text.components(separatedBy: "\r\n").first ?? ""
                    if line.hasPrefix("HTTP/1.1 200 ") || line.hasPrefix("HTTP/1.0 200 ") {
                        guard let started = self.requestStartedAt else { self.failed(item); return }
                        let latency = (ProcessInfo.processInfo.systemUptime - started) * 1000
                        if latency > AutoFailoverPolicy.maximumLatencyMilliseconds {
                            // Confirm a slow origin against the other independent target before rotating.
                            self.slowLatency = min(self.slowLatency ?? latency, latency)
                            self.failed(item)
                        } else { self.finish(true, latency: latency) }
                    } else { self.failed(item) }
                } else if self.response.count >= 8192 { self.failed(item) } else { self.read(item) }
            }
        }
    }
}
