// SPDX-License-Identifier: MIT
import Foundation

/// One serial owner of the engine transition. Start callbacks are fenced by an
/// epoch; the next engine cannot start until the previous engine reports stop.
final class CrossProtocolCoordinator {
    enum Phase: Equatable { case idle, starting(Int), running(Int), switching(Int), stopped }
    private(set) var phase: Phase = .idle
    private(set) var selection: CrossProtocolSelection
    private(set) var trafficConfirmed = false
    var networkAvailable = true
    var changed: (() -> Void)?
    private let startEngine: (Int, Bool, @escaping (Error?) -> Void) -> Void
    private let stopEngine: (@escaping (Error?) -> Void) -> Void
    private let pauseEngine: (Bool) -> Void
    private let ended: (Error) -> Void
    private var established = false
    private var retry: DispatchWorkItem?
    private var retryDelay: TimeInterval = 15
    var scheduleRetry: (TimeInterval,DispatchWorkItem) -> Void = { delay,item in
        DispatchQueue.main.asyncAfter(deadline:.now()+delay,execute:item)
    }
    private var generation = 0
    var revision: Int { generation }
    private var pending: ((Error?) -> Void)?
    init(count: Int, enabled: Bool,
         start: @escaping (Int, Bool, @escaping (Error?) -> Void) -> Void,
         stop: @escaping (@escaping (Error?) -> Void) -> Void,
         pause: @escaping (Bool) -> Void, ended: @escaping (Error) -> Void) {
        selection = CrossProtocolSelection(count: count, enabled: enabled)
        startEngine = start; stopEngine = stop; pauseEngine = pause; self.ended = ended
    }
    func start(completion: @escaping (Error?) -> Void) {
        guard phase == .idle else { completion(NSError(domain: "VPN013.CrossProtocol", code: 1)); return }
        pending = completion; phase = .starting(0); changed?(); launch(0)
    }
    private func launch(_ index: Int) {
        let stamp = generation
        var answered = false
        startEngine(index, selection.enabled) { [weak self] error in
            guard let self = self, self.generation == stamp, !self.selection.stopped, !answered else { return }
            answered = true
            if let error = error {
                if !self.failed() { self.finish(error) }
            } else {
                self.established = true; self.phase = .running(index); self.pauseEngine(self.selection.enabled)
                let done = self.pending; self.pending = nil; done?(nil); self.changed?()
            }
        }
    }
    func verifiedTraffic() {
        guard case .running = phase else { return }; retry?.cancel(); retry = nil; retryDelay = 15
        selection.verifiedTraffic(); trafficConfirmed = true
    }
    /// False means the existing group must retain its normal retry schedule.
    @discardableResult func failed() -> Bool {
        guard phase != .idle, phase != .stopped else { return false }
        if case .switching = phase { return true }
        if established, selection.enabled, retry != nil { return false }
        let previous = selection.current
        switch selection.failed(networkAvailable: networkAvailable) {
        case .tryGroup(let index):
            trafficConfirmed = false; generation += 1; let stamp = generation; phase = .switching(index); changed?()
            stopEngine { [weak self] error in
                guard let self = self, self.generation == stamp, !self.selection.stopped else { return }
                if let error = error { self.finish(error); return }
                let next = self.selection.enabled ? index : previous
                if next != index { self.selection.resume(at:previous) }
                self.phase = .starting(next); self.changed?(); self.launch(next)
            }
            return true
        case .exhausted:
            if established {
                waitToRetry()
                return true
            }
            finish(NSError(domain: "VPN013.CrossProtocol", code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Ни одна загруженная конфигурация не подтвердила VPN-трафик. Проверьте интернет, срок доступа и обновите ключ в кабинете провайдера."]))
            return true
        case .waitForNetwork:
            if established {
                waitToRetry()
                return true
            }
            return false
        case .paused, .stopped: return false
        }
    }
    private func waitToRetry() {
        guard retry == nil, !selection.stopped, selection.enabled else { return }
        trafficConfirmed = false
        let stamp = generation
        let item = DispatchWorkItem { [weak self] in
            guard let self = self, self.generation == stamp, self.selection.enabled, !self.selection.stopped else { return }
            self.retry = nil
            guard self.networkAvailable else { self.waitToRetry(); return }
            self.selection.resume(at:self.selection.current)
            _ = self.failed()
        }
        retry = item; scheduleRetry(retryDelay,item); retryDelay = min(retryDelay * 2,120)
        changed?()
    }
    func setEnabled(_ enabled: Bool) {
        guard selection.enabled != enabled else { return }
        selection.enabled = enabled
        if !enabled { retry?.cancel(); retry = nil; retryDelay = 15 }
        if case .running = phase { pauseEngine(enabled) }
        changed?()
    }
    private func finish(_ error: Error) {
        guard phase != .stopped else { return }
        retry?.cancel(); retry = nil
        generation += 1; let stamp = generation; selection.stop(); phase = .stopped
        stopEngine { [weak self] _ in
            guard let self = self, self.generation == stamp else { return }
            let done = self.pending; self.pending = nil
            if let done = done { done(error) } else { self.ended(error) }
            self.changed?()
        }
    }
    func stop(completion: @escaping () -> Void) {
        retry?.cancel(); retry = nil
        generation += 1; selection.stop(); phase = .stopped
        let done = pending; pending = nil
        done?(NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled))
        stopEngine { _ in completion() }; changed?()
    }
}
