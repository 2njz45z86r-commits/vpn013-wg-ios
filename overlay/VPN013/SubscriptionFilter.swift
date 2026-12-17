// SPDX-License-Identifier: MIT
import Foundation

/// A view-local filter. Never exposes subscription URLs or changes the route.
enum VPN013ProfileScope: Hashable {
    case all, manual, subscription(UUID)

    struct Option {
        let scope: VPN013ProfileScope
        let title: String
        let count: Int
        var caption: String { "\(title) · \(count)" }
    }

    func includes(_ id: UUID?) -> Bool {
        switch self {
        case .all: return true
        case .manual: return id == nil
        case .subscription(let selected): return id == selected
        }
    }

    static func options(for ids: [UUID?]) -> [Option] {
        let counts = Dictionary(grouping: ids.compactMap { $0 }, by: { $0 }).mapValues { $0.count }
        let manualCount = ids.filter { $0 == nil }.count
        var choices = [Option(scope: .all, title: "Все профили", count: ids.count)]
        for (index, id) in counts.keys.sorted(by: { $0.uuidString < $1.uuidString }).enumerated() {
            choices.append(Option(scope: .subscription(id), title: "Подписка \(index + 1)", count: counts[id] ?? 0))
        }
        if manualCount > 0 { choices.append(Option(scope: .manual, title: "Добавлены вручную", count: manualCount)) }
        return choices
    }

    func resolved(in choices: [Option]) -> Self {
        choices.count > 2 && choices.contains(where: { $0.scope == self }) ? self : .all
    }
}
