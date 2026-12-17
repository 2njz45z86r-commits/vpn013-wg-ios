// SPDX-License-Identifier: MIT
import Foundation

/// Display only. A successful probe must belong to the selected tunnel.
struct VPN013TunnelCheck {
    let checkedAt: Date?
    let responded: Bool?
    let milliseconds: Double?

    // Three normal 15-second probe intervals. Never drives failover.
    static let freshness: TimeInterval = 45

    private func age(at now: Date) -> TimeInterval? {
        guard let date = checkedAt, let responded = responded else { return nil }
        let age = now.timeIntervalSince(date)
        guard age.isFinite, age >= 0, age < 86400 else { return nil }
        if let ms = milliseconds, !responded || !ms.isFinite || !(0...60000).contains(ms) { return nil }
        return age
    }

    func verified(at now: Date) -> Bool {
        guard let age = age(at: now) else { return false }
        return responded == true && age <= Self.freshness
    }

    func summary(at now: Date) -> String {
        guard let age = age(at: now), let date = checkedAt else { return "Ожидаем проверку HTTPS" }
        let clock = DateFormatter()
        clock.locale = Locale(identifier: "ru_RU")
        clock.dateFormat = Calendar.current.isDate(date, inSameDayAs: now) ? "HH:mm:ss" : "dd.MM HH:mm:ss"
        let time = clock.string(from: date)
        guard age <= Self.freshness else { return "Проверка HTTPS устарела · " + time }
        guard responded == true else { return "HTTPS не подтверждён · " + time }
        let latency = milliseconds.map { " · \(Int($0.rounded())) мс" } ?? ""
        return "Трафик проверен · HTTPS" + latency + " · " + time
    }
}

enum VPN013TransferPolicy {
    static func accepts(size: Int, target: Int, control: Bool, validResponse: Bool, mime: String?) -> Bool {
        guard validResponse, target == 102_400 || target == 1_000_000 else { return false }
        if control {
            return (102_400...524_288).contains(size) &&
                ["text/javascript", "application/javascript"].contains(mime?.lowercased() ?? "")
        }
        return size == target && mime?.lowercased() != "text/html"
    }
}
