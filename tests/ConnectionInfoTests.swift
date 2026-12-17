// SPDX-License-Identifier: MIT
import Foundation

@main enum ConnectionInfoTests {
    static func main() {
        var count = 0
        func check(_ ok: Bool, _ message: String) {
            count += 1
            precondition(ok, message)
        }
        let a = UUID(uuidString: "00000000-0000-4000-8000-000000000001")!
        let b = UUID(uuidString: "00000000-0000-4000-8000-000000000002")!
        let ids: [UUID?] = [b, nil, a, b, nil]
        let choices = VPN013ProfileScope.options(for: ids)
        check(choices.map { $0.count } == [5, 1, 2, 2], "per-group counts")
        check(choices.map { $0.scope } == [.all, .subscription(a), .subscription(b), .manual], "group order")
        check(choices.map { $0.caption } == VPN013ProfileScope.options(for: ids.reversed()).map { $0.caption }, "stable on reorder")
        check(!choices.contains { $0.caption.contains(a.uuidString) || $0.caption.contains(b.uuidString) }, "do not show identifiers")
        for option in choices {
            check(ids.filter { option.scope.includes($0) }.count == option.count, "visible count")
            check(option.scope.resolved(in: choices) == option.scope, "selection remains valid")
        }
        check(VPN013ProfileScope.subscription(a).resolved(in: .init()) == .all, "empty")
        check(VPN013ProfileScope.subscription(a).resolved(in: VPN013ProfileScope.options(for: [b, nil])) == .all, "removed")
        check(VPN013ProfileScope.manual.resolved(in: VPN013ProfileScope.options(for: [nil, nil])) == .all, "single group")
        check(VPN013ProfileScope.subscription(a).includes(b) == false, "different subscription")
        check(!VPN013ProfileScope.manual.includes(a), "manual only")
        let now = Date(timeIntervalSince1970: 1700000000)
        func sample(_ age: TimeInterval, _ ok: Bool? = true, _ ms: Double? = 94.2) -> VPN013TunnelCheck {
            VPN013TunnelCheck(checkedAt: now.addingTimeInterval(-age), responded: ok, milliseconds: ms)
        }
        check(sample(0).verified(at: now), "fresh")
        check(sample(0).summary(at: now).contains("HTTPS · 94 мс"), "measured latency")
        check(sample(0).summary(at: now).split(separator: ":").count == 3, "local time")
        check(sample(45).verified(at: now), "third interval")
        check(sample(45.01).summary(at: now).contains("устарела"), "expire promptly")
        check(sample(3, false, nil).summary(at: now).contains("не подтверждён"), "failed active check")
        check(sample(3, true, nil).verified(at: now), "successful check with no latency")
        check(!sample(3, true, nil).summary(at: now).contains("мс"), "no fake latency")
        let legacy = VPN013TunnelCheck(checkedAt: nil, responded: nil, milliseconds: 30)
        let invalid = [legacy, sample(1, nil), sample(1, false, nil), sample(1, false), sample(46),
                       sample(-1), sample(86400), sample(1, true, .nan), sample(1, true, .infinity),
                       sample(1, true, -1), sample(1, true, 60001), sample(.nan)]
        for result in invalid {
            check(!result.verified(at: now), "untrusted state")
            check(!result.summary(at: now).hasPrefix("Трафик проверен"), "no green UI")
        }
        func body(_ n: Int, control: Bool = false, good: Bool = true, type: String = "text/javascript", target: Int = 102400) -> Bool {
            VPN013TransferPolicy.accepts(size: n, target: target, control: control, validResponse: good, mime: type)
        }
        check(body(102400) && body(1000000, target: 1000000), "only exact primary lengths")
        check(!body(16000) && !body(102401) && !body(900000, target: 1000000), "incomplete and oversized")
        check(!body(102400, good: false) && !body(102400, type: "text/html"), "no HTTP or captive errors")
        check(body(144026, control: true), "independent site transfer")
        check(!body(144026, control: true, good: false), "partial response rejected")
        check(!body(144026, control: true, type: "text/html"), "reject portals")
        check(!body(524289, control: true) && !body(102399, control: true), "site limits")
        print("Subscription filter and HTTPS status: \(count) checks passed")
    }
}
