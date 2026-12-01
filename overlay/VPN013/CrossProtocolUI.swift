// SPDX-License-Identifier: MIT
import UIKit
import NetworkExtension

/// Foreground presentation only. Switching is owned by the VPN extension.
final class CrossProtocolObserver {
    var changed: ((CrossProtocolRuntime?, Bool) -> Void)?
    private var timer: Timer?
    private var busy = false
    private var generation = UUID()
    private var local: VPN013LocalStatisticsRead?
    private var manager: NETunnelProviderManager?
    #if targetEnvironment(simulator) && DEBUG
    private var fixtureStopped = false
    private let fixtureStarted = ProcessInfo.processInfo.systemUptime
    private var fixture: Bool { ProcessInfo.processInfo.arguments.contains("--vpn013-test-cross-runtime") }
    #endif
    func start() {
        guard timer == nil else { return }
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.refresh() }
        refresh()
    }
    func stop() { timer?.invalidate(); timer = nil; generation = UUID(); busy = false; local?.cancel(); local = nil }
    func refresh() {
        #if targetEnvironment(simulator) && DEBUG
        if fixture {
            let trafficFixture = ProcessInfo.processInfo.arguments.contains("--vpn013-test-cross-traffic")
            let elapsed = max(0, ProcessInfo.processInfo.systemUptime - fixtureStarted)
            let received = trafficFixture ? UInt64(2_000_000_000) + UInt64(elapsed * 250_000) : nil
            let sent = trafficFixture ? UInt64(1_250_000) + UInt64(elapsed * 62_500) : nil
            let runtime = CrossProtocolRuntime(schema: 1, kind: .happ, name: "Резервный профиль", endpoint: "reserve.example.invalid:443",
                phase: "Тестовые данные · VPN не запускается", received: received, sent: sent, handshake: nil,
                automaticEnabled: true, trafficVerified: false)
            changed?(fixtureStopped ? nil : runtime, !fixtureStopped); return
        }
        #endif
        guard !busy else { return }; busy = true
        let token = UUID(); generation = token
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            DispatchQueue.main.async {
                guard let self = self, self.generation == token else { return }
                guard let appID = Bundle.main.bundleIdentifier,
                      let manager = managers?.first(where: { item in
                          guard [.connected, .reasserting].contains(item.connection.status),
                                let proto = item.protocolConfiguration as? NETunnelProviderProtocol,
                                proto.providerBundleIdentifier == appID + ".network-extension",
                                let plan = try? proto.privatePayload()?.crossProtocol else { return false }
                          return (try? plan.validate()) != nil
                      }), let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
                      let envelope = proto.privateEnvelope,
                      let session = manager.connection as? NETunnelProviderSession else {
                    self.manager = nil; self.busy = false; self.changed?(nil, false); return
                }
                self.manager = manager
                var finished = false, fallbackStarted = false
                let finish: (Data?) -> Void = { data in
                    guard self.generation == token, !finished else { return }; finished = true
                    self.local?.cancel(); self.local = nil; self.busy = false
                    let same = [.connected, .reasserting].contains(manager.connection.status) &&
                        (manager.protocolConfiguration as? NETunnelProviderProtocol)?.privateEnvelope?.ciphertext == envelope.ciphertext
                    self.changed?(same ? data.flatMap(CrossProtocolRuntime.read) : nil, same)
                }
                let fallback = {
                    guard !finished, !fallbackStarted, self.generation == token else { return }; fallbackStarted = true
                    guard let secret = try? PrivateTunnelStore.current.key(for: envelope.id),
                          let credentials = try? VPN013LocalStatisticsCredentials(secret: secret, id: envelope.id, ciphertext: envelope.ciphertext),
                          let read = try? VPN013LocalStatisticsRead(credentials: credentials, operation: 11) else { finish(nil); return }
                    self.local = read; read.start { result in finish(try? result.get()) }
                }
                do { try session.sendProviderMessage(Data([11])) { data in
                    DispatchQueue.main.async { if let data = data, CrossProtocolRuntime.read(data) != nil { finish(data) } else { fallback() } }
                } } catch { fallback() }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.35, execute: fallback)
                DispatchQueue.main.asyncAfter(deadline: .now() + 3) { finish(nil) }
            }
        }
    }
    func stopConnection() {
        #if targetEnvironment(simulator) && DEBUG
        if fixture { fixtureStopped = true; refresh(); return }
        #endif
        manager?.connection.stopVPNTunnel(); refresh()
    }
}

final class CrossProtocolStatusView: UIView {
    private var trafficSampler = VPN013TrafficSampler()
    var stop: (() -> Void)?
    private let title = UILabel()
    private let detail = UILabel()
    private let power = UIButton(type: .system)
    override init(frame: CGRect) {
        super.init(frame: frame); backgroundColor = VPN013Theme.selected; layer.cornerRadius = 14
        title.font = .preferredFont(forTextStyle: .headline); title.textColor = VPN013Theme.text
        detail.font = .preferredFont(forTextStyle: .footnote); detail.textColor = VPN013Theme.secondaryText
        for label in [title, detail] { label.numberOfLines = 0; label.adjustsFontForContentSizeCategory = true }
        title.numberOfLines = 0
        title.accessibilityIdentifier = "vpn013.cross.kind"; detail.accessibilityIdentifier = "vpn013.cross.current"
        power.setTitle("Выключить VPN", for: .normal); power.tintColor = VPN013Theme.accent
        power.titleLabel?.font = .preferredFont(forTextStyle: .headline)
        power.titleLabel?.adjustsFontForContentSizeCategory = true; power.titleLabel?.numberOfLines = 0
        power.accessibilityIdentifier = "vpn013.cross.stop"
        power.addTarget(self, action: #selector(stopTapped), for: .touchUpInside)
        let scroll = UIScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        addSubview(scroll)
        let stack = UIStackView(arrangedSubviews: [title, detail, power]); stack.axis = .vertical; stack.spacing = 6
        stack.translatesAutoresizingMaskIntoConstraints = false; scroll.addSubview(stack)
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: topAnchor), scroll.bottomAnchor.constraint(equalTo: bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: leadingAnchor), scroll.trailingAnchor.constraint(equalTo: trailingAnchor),
            stack.topAnchor.constraint(equalTo: scroll.contentLayoutGuide.topAnchor, constant: 12),
            stack.bottomAnchor.constraint(equalTo: scroll.contentLayoutGuide.bottomAnchor, constant: -12),
            stack.leadingAnchor.constraint(equalTo: scroll.contentLayoutGuide.leadingAnchor, constant: 14),
            stack.trailingAnchor.constraint(equalTo: scroll.contentLayoutGuide.trailingAnchor, constant: -14),
            stack.widthAnchor.constraint(equalTo: scroll.frameLayoutGuide.widthAnchor, constant: -28),
            power.heightAnchor.constraint(greaterThanOrEqualToConstant: 44)
        ])
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }
    func preferredHeight(width: CGFloat) -> CGFloat {
        let size = CGSize(width: max(1, width - 28), height: .greatestFiniteMagnitude)
        let heading = title.sizeThatFits(size).height
        let body = detail.sizeThatFits(size).height
        let button = max(44, (power.titleLabel?.sizeThatFits(size).height ?? 20) + 12)
        return ceil(heading + body + button + 36)
    }
    func update(_ value: CrossProtocolRuntime?) {
        title.text = value.map { ($0.automaticEnabled ? "Общее Авто · " : "VPN · ") + $0.kind.tabTitle } ?? "Общее подключение"
        if let value = value {
            var lines = [value.name, value.automaticEnabled ? value.phase : "Авто выключено · текущая конфигурация"]
            if let endpoint = value.endpoint { lines.append(endpoint) }
            let rate = trafficSampler.sample(identity: value.kind.rawValue + "|" + value.name + "|" + (value.endpoint ?? ""),
                time: ProcessInfo.processInfo.systemUptime, received: value.received, sent: value.sent)
            if value.received != nil || value.sent != nil {
                lines.append("Скорость: ↓ " + VPN013TrafficDisplay.speed(rate?.received) + " · ↑ " + VPN013TrafficDisplay.speed(rate?.sent))
                lines.append("Всего: ↓ " + VPN013TrafficDisplay.amount(value.received) + " · ↑ " + VPN013TrafficDisplay.amount(value.sent))
            }
            detail.text = lines.joined(separator: "\n")
        } else { trafficSampler.reset(); detail.text = "VPN запущен, но расширение пока не подтвердило текущую конфигурацию." }
    }
    @objc private func stopTapped() { stop?() }
}
