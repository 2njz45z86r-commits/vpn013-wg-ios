// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import UIKit
import os.log

class SettingsTableViewController: UITableViewController {

    enum SettingsFields {
        case iosAppVersion
        case goBackendVersion
        case exportZipArchive
        case viewLog
        case inviteFriend
        case routing
        case refreshConfigurations
        case updateApplication
        case checkConnection
        case checkConfigurations

        var localizedUIString: String {
            switch self {
            case .iosAppVersion: return "VPN013"
            case .goBackendVersion: return tr("settingsVersionKeyWireGuardGoBackend")
            case .exportZipArchive: return tr("settingsExportZipButtonTitle")
            case .viewLog: return tr("settingsViewLogButtonTitle")
            case .inviteFriend: return "Пригласить друга"
            case .routing: return "Маршрутизация"
            case .refreshConfigurations: return "Обновить конфигурации"
            case .updateApplication: return "Проверить обновление приложения"
            case .checkConnection: return "Проверить соединение"
            case .checkConfigurations: return "Проверить все конфигурации"
            }
        }
    }

    let settingsFieldsBySection: [[SettingsFields]] = [
        [.iosAppVersion, .goBackendVersion, .updateApplication],
        [.routing, .refreshConfigurations, .checkConnection, .checkConfigurations],
        [.exportZipArchive],
        [.viewLog],
        [.inviteFriend]
    ]

    let tunnelsManager: TunnelsManager?
    private let connectionKind: VPN013ConnectionKind?
    private var refreshingConfigurations = false
    var wireguardCaptionedImage: (view: UIView, size: CGSize)?

    init(tunnelsManager: TunnelsManager?, connectionKind: VPN013ConnectionKind? = nil) {
        self.tunnelsManager = tunnelsManager
        self.connectionKind = connectionKind
        super.init(style: .grouped)
    }

    required init?(coder aDecoder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        navigationItem.largeTitleDisplayMode = .never
        tableView.backgroundColor = VPN013Theme.background
        title = tr("settingsViewTitle")
        navigationItem.rightBarButtonItem = UIBarButtonItem(barButtonSystemItem: .done, target: self, action: #selector(doneTapped))
        navigationItem.rightBarButtonItem?.accessibilityIdentifier = "vpn013.settings.done"

        tableView.estimatedRowHeight = 44
        tableView.rowHeight = UITableView.automaticDimension
        tableView.allowsSelection = false

        tableView.register(KeyValueCell.self)
        tableView.register(ButtonCell.self)

        let brand = UIImageView(image: UIImage(named: "VPN013WordmarkNoDomain"))
        brand.contentMode = .scaleAspectFit
        brand.isAccessibilityElement = true
        brand.accessibilityLabel = "VPN013"
        brand.accessibilityIdentifier = "vpn013.settings-wordmark"
        tableView.tableFooterView = brand
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        guard let logo = tableView.tableFooterView else { return }

        let bottomPadding = max(tableView.layoutMargins.bottom, 10)
        let fullHeight = max(tableView.contentSize.height, tableView.bounds.size.height - tableView.layoutMargins.top - bottomPadding)

        let imageAspectRatio = logo.intrinsicContentSize.width / logo.intrinsicContentSize.height

        var height = tableView.estimatedRowHeight * 1.5
        var width = height * imageAspectRatio
        let maxWidth = view.bounds.size.width - max(tableView.layoutMargins.left + tableView.layoutMargins.right, 20)
        if width > maxWidth {
            width = maxWidth
            height = width / imageAspectRatio
        }

        let needsReload = height != logo.frame.height

        logo.frame = CGRect(x: (view.bounds.size.width - width) / 2, y: fullHeight - height, width: width, height: height)

        if needsReload {
            tableView.tableFooterView = logo
        }
    }

    @objc func doneTapped() {
        dismiss(animated: true, completion: nil)
    }

    func exportConfigurationsAsZipFile(sourceView: UIView) {
        PrivateDataConfirmation.confirmAccess(to: tr("iosExportPrivateData")) { [weak self] in
            guard let self = self else { return }
            guard let tunnelsManager = self.tunnelsManager else { return }
            guard let destinationDir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else { return }

            let destinationURL = destinationDir.appendingPathComponent("amneziawg-export.zip")
            _ = FileManager.deleteFile(at: destinationURL)

            let count = tunnelsManager.numberOfTunnels()
            let tunnelConfigurations = (0 ..< count).compactMap { tunnelsManager.tunnel(at: $0).tunnelConfiguration }
            ZipExporter.exportConfigFiles(tunnelConfigurations: tunnelConfigurations, to: destinationURL) { [weak self] error in
                if let error = error {
                    ErrorPresenter.showErrorAlert(error: error, from: self)
                    return
                }

                let fileExportVC = UIDocumentPickerViewController(url: destinationURL, in: .exportToService)
                self?.present(fileExportVC, animated: true, completion: nil)
            }
        }
    }

    func presentLogView() {
        let logVC = LogViewController()
        navigationController?.pushViewController(logVC, animated: true)

    }

    private func showUpdateMessage(_ text: String) {
        let alert = UIAlertController(title: "Обновление конфигураций", message: text, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "Понятно", style: .default)); present(alert, animated: true)
    }

    private func refreshConfigurations() {
        guard !refreshingConfigurations else { return }
        guard !ClientUpdateCoordinator.shared.busy, !ProxyProfilesManager.shared.working else { showUpdateMessage("Дождитесь завершения текущего обновления."); return }
        // Profiles are only rewritten with every VPN off, so the button turns
        // off whatever is running first and then refreshes.
        let awgRunning = tunnelsManager?.mapTunnels { $0 }.filter { $0.status != .inactive || $0.isActivateOnDemandEnabled } ?? []
        let proxyRunning = ProxyProfilesManager.shared.entries.filter { $0.inOperation }
        if !awgRunning.isEmpty || !proxyRunning.isEmpty {
            refreshingConfigurations = true; tableView.reloadData()
            stopAllVPN(awg: awgRunning, proxies: proxyRunning) { [weak self] stopped in
                guard let self = self else { return }
                self.refreshingConfigurations = false
                guard stopped else {
                    self.tableView.reloadData()
                    self.showUpdateMessage("VPN не выключился за 20 секунд. Выключите его вручную и повторите обновление."); return
                }
                self.refreshConfigurations()
            }
            return
        }
        if let kind = connectionKind, kind != .amneziawg {
            refreshingConfigurations = true; tableView.reloadData()
            ProxyProfilesManager.shared.refreshSubscriptions(kind) { [weak self] error in
                guard let self = self else { return }
                self.refreshingConfigurations = false; self.tableView.reloadData()
                let known = error is ProxyProfileError || error is ProxyOperationError || error is ProxySubscriptionError || error is CrossProtocolError || error is ProxyRefreshPartialError
                self.showUpdateMessage(error.map { known ? $0.localizedDescription : ProxyOperationError.system.localizedDescription } ??
                    "Проверка подписок завершена. Отдельные ключи и файлы без ссылки на обновление сохранены; для них нужен свежий исходный файл.")
            }
        } else if let manager = tunnelsManager {
            // AmneziaWG: only the bound subscriptions, with the same busy label
            // as the proxy tabs; the result alert appears above Settings.
            refreshingConfigurations = true; tableView.reloadData()
            ClientUpdateCoordinator.shared.check(manager: manager, manual: true, scope: .configurations, resultPresenter: self) { [weak self] in
                self?.refreshingConfigurations = false; self?.tableView.reloadData()
            }
        } else { showUpdateMessage("Менеджер конфигураций ещё загружается. Повторите после его загрузки.") }
    }

    private func stopAllVPN(awg: [TunnelContainer], proxies: [ProxyProfilesManager.Entry], completion: @escaping (Bool) -> Void) {
        let manager = tunnelsManager
        for tunnel in awg {
            if tunnel.isActivateOnDemandEnabled, let manager = manager {
                // On-demand would start the tunnel again right after it stops.
                manager.setOnDemandEnabled(false, on: tunnel) { _ in if tunnel.status != .inactive { manager.startDeactivation(of: tunnel) } }
            } else if tunnel.status != .inactive { manager?.startDeactivation(of: tunnel) }
        }
        for entry in proxies { ProxyProfilesManager.shared.toggle(entry) }
        let deadline = Date().addingTimeInterval(20)
        func poll() {
            let proxies = ProxyProfilesManager.shared
            let idle = manager?.tunnelInOperation() == nil && !proxies.entries.contains { $0.inOperation } && !proxies.working
            if idle { DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { completion(true) }; return }
            if Date() >= deadline { completion(false); return }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5, execute: poll)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5, execute: poll)
    }

    private func checkApplicationUpdate() {
        guard !refreshingConfigurations, !ProxyProfilesManager.shared.working else { showUpdateMessage("Дождитесь завершения текущего обновления."); return }
        guard let manager = tunnelsManager else { showUpdateMessage("Менеджер конфигураций ещё загружается. Повторите после его загрузки."); return }
        let controller = ClientUpdatesViewController(manager: manager)
        navigationController?.pushViewController(controller, animated: true)
        ClientUpdateCoordinator.shared.presenter = controller
        ClientUpdateCoordinator.shared.check(manager: manager, manual: false, scope: .application)
    }
}

extension SettingsTableViewController {
    override func numberOfSections(in tableView: UITableView) -> Int {
        return settingsFieldsBySection.count
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return settingsFieldsBySection[section].count
    }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        switch section {
        case 0:
            return tr("settingsSectionTitleAbout")
        case 1:
            return "Конфигурации"
        case 2:
            return tr("settingsSectionTitleExportConfigurations")
        case 3:
            return tr("settingsSectionTitleTunnelLog")
        default:
            return nil
        }
    }

    override func tableView(_ tableView: UITableView, titleForFooterInSection section: Int) -> String? {
        // The same gesture contract applies to all four connection lists.
        section == 0 ? "Управление списком серверов: " + VPN013RowGestures.hint : nil
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let field = settingsFieldsBySection[indexPath.section][indexPath.row]
        if field == .iosAppVersion || field == .goBackendVersion {
            let cell: KeyValueCell = tableView.dequeueReusableCell(for: indexPath)
            cell.copyableGesture = false
            cell.key = field.localizedUIString
            if field == .iosAppVersion {
                var appVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Unknown version"
                if let appBuild = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String {
                    appVersion += " (\(appBuild))"
                }
                cell.value = appVersion
            }
//            else if field == .goBackendVersion {
//                cell.value = WIREGUARD_GO_VERSION
//            }
            return cell
        } else if field == .routing || field == .refreshConfigurations || field == .updateApplication {
            let cell: ButtonCell = tableView.dequeueReusableCell(for: indexPath)
            cell.buttonText = field == .refreshConfigurations && refreshingConfigurations ? "Проверяем…" : field.localizedUIString
            cell.button.accessibilityIdentifier = field == .routing ? "vpn013.settings.routing" : field == .refreshConfigurations ? "vpn013.settings.refresh-configurations" : "vpn013.settings.update-app"
            // ButtonCell is also reused by journal/export rows. Keep it enabled;
            // the operation guard above rejects repeated refresh taps.
            cell.button.isEnabled = true
            cell.onTapped = { [weak self] in
                guard let self = self else { return }
                if field == .routing {
                    if self.connectionKind == nil || self.connectionKind == .amneziawg {
                        guard let manager = self.tunnelsManager else { return }
                        self.navigationController?.pushViewController(WireGuardRoutingProfilesViewController(manager: manager), animated: true)
                    } else {
                        self.navigationController?.pushViewController(ProxyRoutingProfilesViewController(kind: self.connectionKind), animated: true)
                    }
                } else if field == .refreshConfigurations { self.refreshConfigurations() }
                else { self.checkApplicationUpdate() }
            }
            return cell
        } else if field == .checkConnection {
            let cell: ButtonCell = tableView.dequeueReusableCell(for: indexPath)
            cell.buttonText = field.localizedUIString
            cell.button.accessibilityIdentifier = "vpn013.settings.check-connection"
            cell.button.isEnabled = true
            cell.onTapped = { [weak self] in
                self?.navigationController?.pushViewController(ConnectionDiagnosticsController(style: .insetGrouped), animated: true)
            }
            return cell
        } else if field == .checkConfigurations {
            // Real start/stop of each saved configuration, one at a time.
            let cell: ButtonCell = tableView.dequeueReusableCell(for: indexPath)
            cell.buttonText = field.localizedUIString; cell.button.accessibilityIdentifier = "vpn013.settings.sweep"
            cell.button.isEnabled = true
            // Settings opened from a proxy tab may not have the AmneziaWG list loaded yet;
            // the sweep then checks the proxy configurations only.
            cell.onTapped = { [weak self] in
                guard let self = self else { return }
                self.navigationController?.pushViewController(ConfigurationSweepViewController(tunnels: self.tunnelsManager), animated: true)
            }
            return cell
        } else if field == .exportZipArchive {
            let cell: ButtonCell = tableView.dequeueReusableCell(for: indexPath)
            cell.buttonText = field.localizedUIString
            cell.onTapped = { [weak self] in
                self?.exportConfigurationsAsZipFile(sourceView: cell.button)
            }
            return cell
        } else if field == .inviteFriend {
            let cell: ButtonCell = tableView.dequeueReusableCell(for: indexPath)
            cell.buttonText = field.localizedUIString; cell.button.accessibilityIdentifier = "vpn013.invite"
            cell.onTapped = { [weak self] in self?.navigationController?.pushViewController(InvitationViewController(), animated: true) }
            return cell
        } else if field == .viewLog {
            let cell: ButtonCell = tableView.dequeueReusableCell(for: indexPath)
            cell.button.accessibilityIdentifier = "vpn013.view-log"
            cell.buttonText = field.localizedUIString
            cell.onTapped = { [weak self] in
                self?.presentLogView()
            }
            return cell
        }
        fatalError()
    }
}
