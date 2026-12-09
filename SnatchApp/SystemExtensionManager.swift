import Foundation
import NetworkExtension
import SystemExtensions
import os.log

enum ExtensionInstallState: Equatable {
    case idle
    case activating
    case needsUserApproval
    case active
    case failed(String)

    var label: String {
        switch self {
        case .idle: return "Not Installed"
        case .activating: return "Activating..."
        case .needsUserApproval: return "Approve in System Settings"
        case .active: return "Active"
        case .failed(let msg): return "Error: \(msg)"
        }
    }
}

final class SystemExtensionManager: NSObject, ObservableObject, OSSystemExtensionRequestDelegate {
    private let logger = Logger(subsystem: SharedConstants.appBundleID, category: "sysext")
    private var isDeactivating = false
    private var onDeactivationFinished: (() -> Void)?

    @Published var extensionState: ExtensionInstallState = .idle
    @Published var filterEnabled: Bool = false
    @Published var dnsProxyEnabled: Bool = false
    @Published var statusMessage: String = ""

    var onExtensionActivated: (() -> Void)?
    var onProviderEnabled: (() -> Void)?

    var isRunningFromApplications: Bool {
        Bundle.main.bundlePath.hasPrefix("/Applications/")
    }

    override init() {
        super.init()
        refreshProviderStates()
    }

    func activateSystemExtension() {
        guard isRunningFromApplications else {
            let msg = "Move Snatch.app to /Applications first (macOS requires it for System Extensions)."
            extensionState = .failed(msg)
            statusMessage = msg
            return
        }

        extensionState = .activating
        statusMessage = "Submitting System Extension activation request..."
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: SharedConstants.extensionBundleID,
            queue: .main
        )
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func deactivateSystemExtension(completion: (() -> Void)? = nil) {
        statusMessage = "Deactivating System Extension..."
        isDeactivating = true
        onDeactivationFinished = completion

        let group = DispatchGroup()
        group.enter()
        let filterMgr = NEFilterManager.shared()
        filterMgr.loadFromPreferences { _ in
            filterMgr.isEnabled = false
            filterMgr.removeFromPreferences { _ in
                group.leave()
            }
        }

        group.enter()
        let dnsMgr = NEDNSProxyManager.shared()
        dnsMgr.loadFromPreferences { _ in
            dnsMgr.isEnabled = false
            dnsMgr.removeFromPreferences { _ in
                group.leave()
            }
        }

        group.notify(queue: .main) { [weak self] in
            guard let self else { return }
            let request = OSSystemExtensionRequest.deactivationRequest(
                forExtensionWithIdentifier: SharedConstants.extensionBundleID,
                queue: .main
            )
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    func refreshProviderStates(autoUpgradeIfInstalled: Bool = false) {
        NEFilterManager.shared().loadFromPreferences { [weak self] error in
            DispatchQueue.main.async {
                if error == nil {
                    self?.filterEnabled = NEFilterManager.shared().isEnabled
                }
            }
        }
        NEDNSProxyManager.shared().loadFromPreferences { [weak self] error in
            DispatchQueue.main.async {
                if error == nil {
                    self?.dnsProxyEnabled = NEDNSProxyManager.shared().isEnabled
                }
            }
        }
        if autoUpgradeIfInstalled && isRunningFromApplications {
            checkAndUpgradeInstalledExtension()
        }
    }

    private func checkAndUpgradeInstalledExtension() {
        let req = OSSystemExtensionRequest.propertiesRequest(
            forExtensionWithIdentifier: SharedConstants.extensionBundleID,
            queue: .main
        )
        req.delegate = self
        OSSystemExtensionManager.shared.submitRequest(req)
    }

    func setFilterEnabled(_ enabled: Bool, completion: (() -> Void)? = nil) {
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { [weak self] loadError in
            if let loadError {
                DispatchQueue.main.async {
                    self?.statusMessage = "Filter load error: \(loadError.localizedDescription)"
                    completion?()
                }
                return
            }

            if enabled {
                let config = NEFilterProviderConfiguration()
                config.filterSockets = true
                config.filterPackets = false
                config.filterDataProviderBundleIdentifier = SharedConstants.extensionBundleID
                config.organization = "Snatch"
                manager.providerConfiguration = config
                manager.localizedDescription = "Snatch Application Firewall"
            }
            manager.isEnabled = enabled

            manager.saveToPreferences { saveError in
                DispatchQueue.main.async {
                    if let saveError {
                        self?.statusMessage = "Filter save error: \(saveError.localizedDescription)"
                    } else {
                        self?.filterEnabled = manager.isEnabled
                        self?.statusMessage = ""
                        if enabled {
                            self?.onProviderEnabled?()
                        }
                    }
                    completion?()
                }
            }
        }
    }

    func setDNSProxyEnabled(_ enabled: Bool) {
        let manager = NEDNSProxyManager.shared()
        manager.loadFromPreferences { [weak self] loadError in
            if let loadError {
                DispatchQueue.main.async {
                    self?.statusMessage = "DNS proxy load error: \(loadError.localizedDescription)"
                }
                return
            }

            if enabled {
                let proto = NEDNSProxyProviderProtocol()
                proto.providerBundleIdentifier = SharedConstants.extensionBundleID
                manager.providerProtocol = proto
                manager.localizedDescription = "Snatch Encrypted DNS Proxy"
            }
            manager.isEnabled = enabled

            manager.saveToPreferences { saveError in
                DispatchQueue.main.async {
                    if let saveError {
                        self?.statusMessage = "DNS proxy save error: \(saveError.localizedDescription)"
                    } else {
                        self?.dnsProxyEnabled = manager.isEnabled
                        self?.statusMessage = ""
                        if enabled {
                            self?.onProviderEnabled?()
                        }
                    }
                }
            }
        }
    }

    // MARK: - OSSystemExtensionRequestDelegate

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        guard let bundledVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String else {
            return
        }
        let hasActiveOlder = properties.contains { $0.isEnabled && $0.bundleVersion != bundledVersion }
        if hasActiveOlder {
            logger.info("Detected older active System Extension; upgrading to build \(bundledVersion, privacy: .public)")
            DispatchQueue.main.async {
                self.activateSystemExtension()
            }
        }
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        logger.info("Replacing System Extension \(existing.bundleShortVersion, privacy: .public) -> \(ext.bundleShortVersion, privacy: .public)")
        return .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        DispatchQueue.main.async {
            self.extensionState = .needsUserApproval
            self.statusMessage = "Open System Settings > General > Login Items & Extensions > Network Extensions and allow Snatch."
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        DispatchQueue.main.async {
            if self.isDeactivating {
                self.isDeactivating = false
                self.extensionState = .idle
                self.statusMessage = "System Extension deactivated."
                let done = self.onDeactivationFinished
                self.onDeactivationFinished = nil
                done?()
                return
            }
            switch result {
            case .completed:
                self.extensionState = .active
                self.statusMessage = "System Extension active. Enabling Firewall & Encrypted DNS..."
                self.setFilterEnabled(true) {
                    self.setDNSProxyEnabled(true)
                    self.onExtensionActivated?()
                }
            case .willCompleteAfterReboot:
                self.extensionState = .active
                self.statusMessage = "System Extension staged; will complete after reboot."
            @unknown default:
                self.extensionState = .active
            }
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        DispatchQueue.main.async {
            let wasDeactivating = self.isDeactivating
            self.isDeactivating = false
            self.extensionState = .failed(error.localizedDescription)
            self.statusMessage = "\(wasDeactivating ? "Deactivation" : "Activation") failed: \(error.localizedDescription)"
            if wasDeactivating {
                let done = self.onDeactivationFinished
                self.onDeactivationFinished = nil
                done?()
            }
        }
    }
}
