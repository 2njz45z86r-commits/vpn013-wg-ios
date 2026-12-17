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
                }) { [weak self] screen, redacted in
                    guard let self = self, self.nonce == id else { return }
                    let time = DateFormatter.localizedString(from: Date(), dateStyle: .short, timeStyle: .medium)
                    self.history.insert(time + "\n" + redacted, at: 0)
                    self.history = Array(self.history.prefix(10))
                    self.navigationItem.rightBarButtonItem?.isEnabled = true
                    self.reset(screen)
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
        section == 0 ? "Два запроса к Cloudflare. При раздельной маршрутизации они могут пройти вне VPN. Внешний IP относится к первому запросу. При отправке отчёта IP и ключи не передаются." : nil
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

private final class RouteSample: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private var session: URLSession?
    private var valid: (() -> Bool)?
    private var completion: (([String], String) -> Void)?
    private var stage = 0
    private var received = Data()
    private var started: TimeInterval = 0
    private var address: String?
    private var addressStatus = "Нет результата"
    private var badResponse = false
    private let size = 102400
    private var limit: Int { stage == 0 ? 4096 : size }

    func begin(valid: @escaping () -> Bool, completion: @escaping ([String], String) -> Void) {
        self.valid = valid
        self.completion = completion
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
        let url = stage == 0 ? "https://www.cloudflare.com/cdn-cgi/trace" : "https://speed.cloudflare.com/__down?bytes=102400"
        var request = URLRequest(url: URL(string: url)!)
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        started = ProcessInfo.processInfo.systemUptime
        session?.dataTask(with: request).resume()
    }
    private func changed() {
        completion?(["Подключение изменилось. Повторите проверку."], "Подключение изменилось")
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
        let ms = max(1, Int(((ProcessInfo.processInfo.systemUptime - started) * 1000).rounded()))
        let success = !badResponse && error == nil && (task.response as? HTTPURLResponse)?.statusCode == 200
        let reason: String
        if badResponse { reason = "Неверный ответ" }
        else {
            switch (error as? URLError)?.code {
            case .cannotFindHost, .dnsLookupFailed: reason = "Ошибка DNS"
            case .timedOut: reason = "Истекло время ожидания"
            case .notConnectedToInternet: reason = "Нет сети"
            case .networkConnectionLost: reason = "Сеть изменилась"
            default: reason = "HTTPS не подтверждён"
            }
        }
        if stage == 0 {
            if success, let text = String(data: received, encoding: .utf8),
               let line = text.split(separator: "\n").first(where: { $0.hasPrefix("ip=") }) {
                let value = String(line.dropFirst(3))
                var v4 = in_addr(), v6 = in6_addr()
                if !value.utf8.contains(0) && (inet_pton(AF_INET, value, &v4) == 1 || inet_pton(AF_INET6, value, &v6) == 1) {
                    address = value
                }
            }
            addressStatus = success ? "HTTPS · \(ms) мс" + (address == nil ? " · IP не получен" : "") : reason
            stage = 1
            request()
        } else {
            let count = received.count
            let result = (success && count == size) ? "100 КиБ получено · \(ms) мс" :
                "\(count) из \(size) байт · " + (success ? "Неполный ответ" : reason)
            completion?([addressStatus, "Внешний IP · " + (address ?? "не определён"), result], addressStatus + "\n" + result)
            cancel()
        }
    }
}
