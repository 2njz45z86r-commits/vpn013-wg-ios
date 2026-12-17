// SPDX-License-Identifier: MIT
import UIKit
import NetworkExtension
import Darwin

// Only test the phone's current route. A split route may leave the tunnel.
// Never open a subscription link, load its credentials or change VPN state.
final class ConnectionDiagnosticsController: UITableViewController {
    private var rows = [String]()
    private var current: RouteSample?
    private var nonce = UUID()
    private var history: [String] = []
    private let button = UIButton(type: .system)

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "Проверка связи"
        tableView.tableFooterView = UIView()
        button.setTitle("Проверить соединение", for: .normal)
        button.titleLabel?.font = .preferredFont(forTextStyle: .headline)
        button.accessibilityIdentifier = "vpn013.connection.run"
        button.addTarget(self, action: #selector(run), for: .touchUpInside)
        button.frame.size.height = 58
        tableView.tableHeaderView = button
        navigationItem.rightBarButtonItem = UIBarButtonItem(barButtonSystemItem: .action, target: self, action: #selector(share))
        navigationItem.rightBarButtonItem?.isEnabled = false
        rows = ["Включите VPN013 и нажмите «Проверить соединение». Профиль останется прежним."]
    }
    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        if current != nil || !button.isEnabled {
            nonce = UUID()
            current?.cancel()
            reset(["Проверка остановлена"])
        }
    }
    private func reset(_ values: [String]) {
        current = nil
        button.isEnabled = true
        button.setTitle("Проверить соединение", for: .normal)
        rows = values
        tableView.reloadData()
    }
    @objc private func run() {
        guard button.isEnabled else { return }
        button.isEnabled = false
        button.setTitle("Проверяем…", for: .normal)
        rows = ["Ищем активное подключение VPN013…"]
        tableView.reloadData()
        let id = UUID()
        nonce = id
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            DispatchQueue.main.async {
                guard let self = self, self.nonce == id else { return }
                guard error == nil, let appID = Bundle.main.bundleIdentifier else {
                    self.reset(["Не удалось прочитать состояние VPN013."]); return
                }
                let active = (managers ?? []).filter {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == appID + ".network-extension" &&
                        $0.connection.status == .connected
                }
                guard active.count == 1, let manager = active.first, let since = manager.connection.connectedDate else {
                    self.reset(["Нужно одно активное подключение VPN013."]); return
                }
                self.rows = ["VPN013 включён", "Запрашиваем внешний IP и загружаем 100 КиБ…"]
                self.tableView.reloadData()
                let sample = RouteSample()
                self.current = sample
                sample.begin(valid: {
                    manager.connection.status == .connected && manager.connection.connectedDate == since
                }) { [weak self] reading in
                    guard let self = self, self.nonce == id else { return }
                    let time = DateFormatter.localizedString(from: Date(), dateStyle: .short, timeStyle: .medium)
                    self.history.insert(time + "\n" + reading.summary, at: 0)
                    self.history = Array(self.history.prefix(10))
                    self.navigationItem.rightBarButtonItem?.isEnabled = true
                    self.reset(reading.screen)
                }
            }
        }
    }
    @objc private func share() {
        guard !history.isEmpty else { return }
        let report = "VPN013 · Проверки маршрута телефона\n" + history.joined(separator: "\n\n")
        let view = UIActivityViewController(activityItems: [report], applicationActivities: nil)
        view.popoverPresentationController?.barButtonItem = navigationItem.rightBarButtonItem
        present(view, animated: true)
    }
    override func numberOfSections(in tableView: UITableView) -> Int { history.isEmpty ? 1 : 2 }
    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        section == 0 ? rows.count : history.count
    }
    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        section == 0 ? "Текущий маршрут iPhone" : "История на этом экране · без IP"
    }
    override func tableView(_ tableView: UITableView, titleForFooterInSection section: Int) -> String? {
        section == 0 ? "Проверка через Cloudflare. Если нет ответа, IP проверяется через ipify, а загрузка — на сайте VPN013. При раздельной маршрутизации запросы могут идти вне VPN. IP относится к службе определения адреса. При отправке отчёта IP и ключи не передаются." : nil
    }
    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = UITableViewCell(style: .default, reuseIdentifier: nil)
        cell.selectionStyle = .none
        cell.textLabel?.numberOfLines = 0
        cell.textLabel?.font = .preferredFont(forTextStyle: .body)
        cell.textLabel?.text = indexPath.section == 0 ? rows[indexPath.row] : history[indexPath.row]
        return cell
    }
}


// The current route is sampled only while the original session remains connected.
// A secondary transfer is explicitly labelled and never counted as a 1 MB speed test.
struct VPN013RouteReading {
    let ip: String?
    let addressStatus: String
    let latency: Int?
    let result: String
    let received: Int?
    let mbps: Double?
    var screen: [String] { [addressStatus, "Внешний IP · " + (ip ?? "не определён"), result] }
    var summary: String { addressStatus + "\n" + result }
}

final class RouteSample: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private enum Phase { case address, alternateAddress, body, control }
    private var phase: Phase = .address
    private var session: URLSession?
    private var valid: (() -> Bool)?
    private var completion: ((VPN013RouteReading) -> Void)?
    private var received = Data()
    private var started: TimeInterval = 0
    private var address: String?
    private var addressStatus = "Нет результата"
    private var latency: Int?
    private var badResponse = false
    private var firstFailure = ""
    private var remaining = 0
    private let sweep: Bool
    init(sweep: Bool = false) {
        self.sweep = sweep
        super.init()
    }
    private var target: Int { sweep ? 1_000_000 : 102_400 }
    private var limit: Int {
        switch phase {
        case .address, .alternateAddress: return 4096
        case .body: return target
        case .control: return 524_288
        }
    }

    func begin(valid: @escaping () -> Bool, completion: @escaping (VPN013RouteReading) -> Void) {
        self.valid = valid
        self.completion = completion
        remaining = sweep ? 1 : 0
        let config = URLSessionConfiguration.ephemeral
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil; config.httpCookieStorage = nil; config.urlCredentialStorage = nil
        config.timeoutIntervalForRequest = 7
        config.timeoutIntervalForResource = 12
        config.waitsForConnectivity = false
        session = URLSession(configuration: config, delegate: self, delegateQueue: .main)
        request()
    }
    func cancel() {
        completion = nil; valid = nil
        session?.invalidateAndCancel(); session = nil
    }
    private func request() {
        guard valid?() == true else { return changed() }
        received.removeAll(keepingCapacity: true); badResponse = false
        let url: String
        switch phase {
        case .address: url = "https://www.cloudflare.com/cdn-cgi/trace"
        case .alternateAddress: url = "https://api.ipify.org"
        case .body: url = "https://speed.cloudflare.com/__down?bytes=\(target)"
        case .control: url = "https://vpn013.com/miniapp/app.js"
        }
        var request = URLRequest(url: URL(string: url)!)
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        request.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
        started = ProcessInfo.processInfo.systemUptime
        session?.dataTask(with: request).resume()
    }
    private func changed() {
        completion?(VPN013RouteReading(ip: nil, addressStatus: "Подключение изменилось", latency: nil,
                                       result: "Повторите проверку.", received: nil, mbps: nil))
        cancel()
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        badResponse = (response as? HTTPURLResponse)?.statusCode != 200 ||
            response.url != dataTask.originalRequest?.url || response.expectedContentLength > Int64(limit)
        completionHandler(badResponse ? .cancel : .allow)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard data.count <= limit - received.count else { badResponse = true; dataTask.cancel(); return }
        received.append(data)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        guard session === self.session else { return }
        guard valid?() == true else { return changed() }
        let seconds = max(0.001, ProcessInfo.processInfo.systemUptime - started)
        let ms = Int((seconds * 1000).rounded())
        let http = (task.response as? HTTPURLResponse)?.statusCode
        let success = !badResponse && error == nil && http == 200
        let reason: String
        if let code = http, code != 200 { reason = "HTTP \(code)" }
        else if badResponse { reason = "Неверный ответ" }
        else {
            switch (error as? URLError)?.code {
            case .cannotFindHost, .dnsLookupFailed: reason = "Ошибка DNS"
            case .timedOut: reason = "Истекло время ожидания"
            case .notConnectedToInternet: reason = "Нет сети"
            case .networkConnectionLost: reason = "Сеть изменилась"
            default: reason = "HTTPS не подтверждён"
            }
        }
        if phase == .address || phase == .alternateAddress {
            if success, let text = String(data: received, encoding: .utf8) {
                let value = phase == .address ?
                    text.split(separator: "\n").first(where: { $0.hasPrefix("ip=") }).map { String($0.dropFirst(3)) } ?? "" :
                    text.trimmingCharacters(in: .whitespacesAndNewlines)
                var v4 = in_addr(), v6 = in6_addr()
                if !value.utf8.contains(0) && (inet_pton(AF_INET, value, &v4) == 1 || inet_pton(AF_INET6, value, &v6) == 1) {
                    address = value
                    latency = ms
                }
            }
            if address == nil {
                if phase == .address { phase = .alternateAddress; request(); return }
                if remaining > 0 {
                    remaining -= 1; phase = .address
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in self?.request() }
                    return
                }
            }
            let source = phase == .address ? "Cloudflare" : "ipify"
            addressStatus = address == nil ? "Внешний IP · " + (success ? "Неверный ответ" : reason) :
                "HTTPS · \(ms) мс · \(source)"
            phase = .body
            request()
            return
        }
        let count = received.count
        let control = phase == .control
        let accepted = VPN013TransferPolicy.accepts(size: count, target: target, control: control,
            validResponse: success, mime: task.response?.mimeType)
        if !accepted && !control {
            firstFailure = "Cloudflare · " + (success ? "Неполный ответ" : reason) + " · \(count) из \(target) байт"
            phase = .control
            request()
            return
        }
        let detail: String
        if control {
            let status = accepted ? "\(count) байт за \(ms) мс" : (success ? "Ответ не прошёл проверку" : reason)
            detail = firstFailure + "\nПовтор на сайте · " + status
        } else {
            detail = (sweep ? "1 МБ" : "100 КиБ") + " получено · \(ms) мс"
        }
        let speed = accepted && sweep && !control ? Double(count) * 8 / seconds / 1_000_000 : nil
        completion?(VPN013RouteReading(ip: address, addressStatus: addressStatus, latency: latency,
                                       result: detail, received: accepted ? count : nil, mbps: speed))
        cancel()
    }
}
