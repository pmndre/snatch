import Combine
import Foundation
import NetworkExtension

public struct WireGuardProfile: Identifiable, Hashable, Sendable {
    public var id: String { name }
    public let name: String
    public let path: String
    public let endpoint: String
    public let addresses: [String]
}

public enum WireGuardError: Error, LocalizedError {
    case noProfilesFound
    case unknownProfile(String)
    case tunnelUnavailable(String)
    case alreadyBusy
    case legacyWGQuickConflict([String])
    case commandFailed(String)

    public var errorDescription: String? {
        switch self {
        case .noProfilesFound:
            return "No WireGuard VPN profiles imported yet. Drop a .conf or .zip via Import… or call snatch_import_vpn_config."
        case .unknownProfile(let name):
            return "Unknown WireGuard profile '\(name)'."
        case .tunnelUnavailable(let msg):
            return msg
        case .alreadyBusy:
            return "A WireGuard VPN operation is already in progress."
        case .legacyWGQuickConflict(let ifaces):
            let list = ifaces.joined(separator: ", ")
            return "Legacy wg-quick tunnel (\(list)) is currently active. Stop it first (e.g. `sudo wg-quick down <profile>`) before starting Snatch's native WireGuard VPN."
        case .commandFailed(let msg):
            return msg
        }
    }
}

/// Manages Snatch's native embedded WireGuard VPN (`NEPacketTunnelProvider`) and
/// sanitized profile storage in `~/.config/snatch/vpn/`.
/// Zero external `wg-quick` / Homebrew / `sudo` / Touch ID prompts required.
public final class WireGuardManager: ObservableObject {
    public static let tunnelDescription = "Snatch WireGuard VPN"

    public static var defaultProfilesDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config", isDirectory: true)
            .appendingPathComponent("snatch", isDirectory: true)
            .appendingPathComponent("vpn", isDirectory: true)
    }

    @Published public private(set) var profiles: [WireGuardProfile] = []
    @Published public private(set) var activeProfile: String?
    @Published public private(set) var isConnected: Bool = false
    @Published public private(set) var isBusy: Bool = false
    @Published public private(set) var lastError: String?
    @Published public private(set) var rxBytes: UInt64 = 0
    @Published public private(set) var txBytes: UInt64 = 0
    @Published public private(set) var lastHandshakeSec: UInt64 = 0
    @Published public var selectedProfile: String?

    public var isAvailable: Bool {
        !profiles.isEmpty
    }

    private let profilesDirectory: URL
    private let enableSystemTunnel: Bool
    private let workQueue = DispatchQueue(label: "dev.drcmda.snatch.wireguard", qos: .userInitiated)
    private let stateLock = NSLock()

    private var cachedProfiles: [WireGuardProfile] = []
    private var cachedActive: String?
    private var cachedSelected: String?
    private var cachedBusy: Bool = false
    private var cachedError: String?
    private var cachedRxBytes: UInt64 = 0
    private var cachedTxBytes: UInt64 = 0
    private var cachedLastHandshakeSec: UInt64 = 0
    private var cachedManager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?

    public init(profilesDirectory: URL? = nil, enableSystemTunnel: Bool = true) {
        self.profilesDirectory = profilesDirectory ?? Self.defaultProfilesDirectory
        self.enableSystemTunnel = enableSystemTunnel

        let initial = Self.discoverProfiles(in: self.profilesDirectory)
        self.cachedProfiles = initial
        self.cachedSelected = initial.first?.name
        self.profiles = initial
        self.selectedProfile = initial.first?.name

        if enableSystemTunnel {
            self.statusObserver = NotificationCenter.default.addObserver(
                forName: .NEVPNStatusDidChange,
                object: nil,
                queue: nil
            ) { [weak self] notification in
                self?.handleVPNStatusNotification(notification)
            }
            refresh()
        }
    }

    deinit {
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    // MARK: - Profile Import & Removal

    /// Imports a `.conf` or `.zip` (e.g. Mullvad download) into `~/.config/snatch/vpn/<name>.conf` (mode `0600`),
    /// stripping `DNS =` and shell hooks (`PreUp`/`PostUp`/`PreDown`/`PostDown`) automatically.
    /// Never returns or logs private keys.
    public func importConfig(
        from rawPath: String,
        preferredEntry: String? = nil,
        customName: String? = nil
    ) throws -> [String: Any] {
        let (parsed, sourceEntry, allEntries) = try WireGuardConfigParser.loadFromFile(
            at: rawPath,
            preferredEntry: preferredEntry
        )

        let rawProfileName: String
        if let customName, !customName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            rawProfileName = customName
        } else {
            rawProfileName = ((sourceEntry as NSString).lastPathComponent as NSString).deletingPathExtension
        }
        let profileName = try WireGuardConfigParser.sanitizeProfileName(rawProfileName)
        let destURL = profilesDirectory.appendingPathComponent("\(profileName).conf")

        let sanitizedText = parsed.toSanitizedConfString()
        try WireGuardConfigParser.writePrivateConf(sanitizedText, to: destURL)

        let updatedProfiles = Self.discoverProfiles(in: profilesDirectory)
        stateLock.lock()
        cachedProfiles = updatedProfiles
        cachedSelected = profileName
        cachedError = nil
        stateLock.unlock()

        DispatchQueue.main.async {
            self.profiles = updatedProfiles
            self.selectedProfile = profileName
            self.lastError = nil
        }

        let meta = parsed.metadata(name: profileName)
        var result: [String: Any] = [
            "imported": true,
            "profile": profileName,
            "source_entry": (sourceEntry as NSString).lastPathComponent,
            "endpoint": meta.endpoint,
            "addresses": meta.addresses,
            "allowed_ips": meta.allowedIPs,
            "mtu": Int(meta.mtu),
            "peer_count": meta.peerCount,
            "stripped_dns": meta.strippedDNS,
            "stripped_scripts": meta.strippedScripts,
            "profiles": updatedProfiles.map(\.name)
        ]
        if allEntries.count > 1 {
            result["archive_entry_count"] = allEntries.count
            result["archive_entries_sample"] = Array(allEntries.prefix(12).map { ($0 as NSString).lastPathComponent })
        }
        return result
    }

    /// Imports all `.conf` entries from a `.zip` archive (or a single `.conf` file) into
    /// `~/.config/snatch/vpn/` (mode `0600`), stripping DNS & shell hooks.
    /// Extracts the zip once into a private `0700` temporary directory for fast O(N) import.
    public func importAllFromZip(at rawPath: String) throws -> [String: Any] {
        let expanded = (rawPath as NSString).expandingTildeInPath
        let sourceURL = URL(fileURLWithPath: expanded).standardizedFileURL
        guard FileManager.default.fileExists(atPath: sourceURL.path) else {
            throw WireGuardConfigError.fileNotFound(sourceURL.path)
        }

        if sourceURL.pathExtension.lowercased() != "zip" {
            let single = try importConfig(from: sourceURL.path)
            let name = single["profile"] as? String
            return [
                "imported": true,
                "imported_count": name == nil ? 0 : 1,
                "imported_profiles": name.map { [$0] } ?? [],
                "profile": name as Any,
                "profiles": single["profiles"] ?? []
            ]
        }

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("snatch-wg-import-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: tmpDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let (code, output) = Self.runProcess(
            executable: "/usr/bin/unzip",
            arguments: ["-q", "-j", "-o", sourceURL.path, "*.conf", "-d", tmpDir.path],
            timeout: 30
        )
        // unzip exit code 0 = ok, 1 = non-fatal warnings, 11 = no matching files
        guard code == 0 || code == 1 else {
            if code == 11 {
                throw WireGuardConfigError.noConfigInArchive
            }
            throw WireGuardConfigError.invalidArchive(output.isEmpty ? "unzip exited with status \(code)" : output)
        }

        let extracted = (try? FileManager.default.contentsOfDirectory(at: tmpDir, includingPropertiesForKeys: nil)) ?? []
        let confFiles = extracted
            .filter { $0.pathExtension.lowercased() == "conf" && !$0.lastPathComponent.hasPrefix("._") }
            .sorted { $0.lastPathComponent.localizedCaseInsensitiveCompare($1.lastPathComponent) == .orderedAscending }
        guard !confFiles.isEmpty else {
            throw WireGuardConfigError.noConfigInArchive
        }

        var importedNames: [String] = []
        for fileURL in confFiles {
            guard let text = try? String(contentsOf: fileURL, encoding: .utf8),
                  let parsed = try? WireGuardConfigParser.parse(text) else {
                continue
            }
            let rawProfileName = fileURL.deletingPathExtension().lastPathComponent
            guard let profileName = try? WireGuardConfigParser.sanitizeProfileName(rawProfileName) else {
                continue
            }
            let destURL = profilesDirectory.appendingPathComponent("\(profileName).conf")
            try WireGuardConfigParser.writePrivateConf(parsed.toSanitizedConfString(), to: destURL)
            importedNames.append(profileName)
        }
        guard !importedNames.isEmpty else {
            throw WireGuardConfigError.noConfigInArchive
        }

        let updatedProfiles = Self.discoverProfiles(in: profilesDirectory)
        let firstSelected = importedNames.first ?? updatedProfiles.first?.name
        stateLock.lock()
        cachedProfiles = updatedProfiles
        if let firstSelected { cachedSelected = firstSelected }
        cachedError = nil
        stateLock.unlock()

        DispatchQueue.main.async {
            self.profiles = updatedProfiles
            if let firstSelected { self.selectedProfile = firstSelected }
            self.lastError = nil
        }

        return [
            "imported": true,
            "imported_count": importedNames.count,
            "imported_profiles": importedNames,
            "profile": firstSelected as Any,
            "profiles": updatedProfiles.map(\.name)
        ]
    }

    /// Async UI helper: imports a `.conf` or `.zip` on `workQueue` so the main thread never stalls.
    public func importFromUI(
        path: String,
        importAll: Bool,
        completion: @escaping (Result<[String: Any], Error>) -> Void
    ) {
        DispatchQueue.main.async { self.isBusy = true }
        workQueue.async { [weak self] in
            guard let self else { return }
            defer { DispatchQueue.main.async { self.isBusy = false } }
            do {
                let result = importAll
                    ? try self.importAllFromZip(at: path)
                    : try self.importConfig(from: path)
                DispatchQueue.main.async { completion(.success(result)) }
            } catch {
                self.setError(error.localizedDescription)
                DispatchQueue.main.async { completion(.failure(error)) }
            }
        }
    }

    /// Async UI helper: disconnects (if active) and removes a profile on `workQueue` without blocking the main thread.
    public func removeProfileFromUI(
        named rawName: String,
        completion: @escaping (Result<[String: Any], Error>) -> Void
    ) {
        DispatchQueue.main.async { self.isBusy = true }
        workQueue.async { [weak self] in
            guard let self else { return }
            defer { DispatchQueue.main.async { self.isBusy = false } }
            do {
                let result = try self.removeProfile(named: rawName)
                DispatchQueue.main.async { completion(.success(result)) }
            } catch {
                self.setError(error.localizedDescription)
                DispatchQueue.main.async { completion(.failure(error)) }
            }
        }
    }

    /// Async UI helper: disconnects (if active) and removes all profiles on `workQueue` without blocking the main thread.
    public func removeAllProfilesFromUI(completion: @escaping (Result<Void, Error>) -> Void) {
        DispatchQueue.main.async { self.isBusy = true }
        workQueue.async { [weak self] in
            guard let self else { return }
            defer { DispatchQueue.main.async { self.isBusy = false } }
            do {
                try self.removeAllProfiles()
                DispatchQueue.main.async { completion(.success(())) }
            } catch {
                self.setError(error.localizedDescription)
                DispatchQueue.main.async { completion(.failure(error)) }
            }
        }
    }

    public func removeProfile(named rawName: String) throws -> [String: Any] {
        let profileName = try WireGuardConfigParser.sanitizeProfileName(rawName)
        let targetURL = profilesDirectory.appendingPathComponent("\(profileName).conf")
        guard FileManager.default.fileExists(atPath: targetURL.path) else {
            throw WireGuardError.unknownProfile(profileName)
        }

        stateLock.lock()
        let currentlyActive = cachedActive
        stateLock.unlock()

        if currentlyActive == profileName && enableSystemTunnel {
            _ = try? setEnabledSync(enabled: false, profile: nil)
        }

        try FileManager.default.removeItem(at: targetURL)
        let updatedProfiles = Self.discoverProfiles(in: profilesDirectory)

        stateLock.lock()
        cachedProfiles = updatedProfiles
        if cachedSelected == profileName {
            cachedSelected = updatedProfiles.first?.name
        }
        if cachedActive == profileName {
            cachedActive = nil
        }
        let nextSelected = cachedSelected
        stateLock.unlock()

        DispatchQueue.main.async {
            self.profiles = updatedProfiles
            self.selectedProfile = nextSelected
            if self.activeProfile == profileName {
                self.activeProfile = nil
                self.isConnected = false
            }
        }

        return [
            "removed": true,
            "profile": profileName,
            "profiles": updatedProfiles.map(\.name)
        ]
    }

    public func removeAllProfiles() throws {
        stateLock.lock()
        let wasConnected = cachedActive != nil
        stateLock.unlock()

        if wasConnected && enableSystemTunnel {
            _ = try? setEnabledSync(enabled: false, profile: nil)
        }

        let fm = FileManager.default
        if let entries = try? fm.contentsOfDirectory(at: profilesDirectory, includingPropertiesForKeys: nil) {
            for url in entries where url.pathExtension.lowercased() == "conf" {
                try? fm.removeItem(at: url)
            }
        }

        stateLock.lock()
        cachedProfiles = []
        cachedSelected = nil
        cachedActive = nil
        cachedError = nil
        stateLock.unlock()

        DispatchQueue.main.async {
            self.profiles = []
            self.selectedProfile = nil
            self.activeProfile = nil
            self.isConnected = false
            self.lastError = nil
        }
    }

    // MARK: - Refresh & Status

    public func refresh() {
        workQueue.async { [weak self] in
            self?.refreshSync()
        }
    }

    @discardableResult
    public func refreshSync() -> [String: Any] {
        let found = Self.discoverProfiles(in: profilesDirectory)

        var active: String?
        var connected = false
        var rx: UInt64 = 0
        var tx: UInt64 = 0
        var handshake: UInt64 = 0

        if enableSystemTunnel, let manager = loadExistingManagerSync() {
            stateLock.lock()
            cachedManager = manager
            stateLock.unlock()

            let status = manager.connection.status
            if status == .connected || status == .reasserting {
                connected = true
                let proto = manager.protocolConfiguration as? NETunnelProviderProtocol
                active = (proto?.providerConfiguration?["profileName"] as? String)
                    ?? found.first?.name
                if let stats = fetchStatsSync(from: manager) {
                    rx = stats.rxBytes
                    tx = stats.txBytes
                    handshake = stats.lastHandshakeSec
                    if !stats.profile.isEmpty {
                        active = stats.profile
                    }
                }
            }
        }

        stateLock.lock()
        cachedProfiles = found
        cachedActive = connected ? active : nil
        cachedRxBytes = connected ? rx : 0
        cachedTxBytes = connected ? tx : 0
        cachedLastHandshakeSec = connected ? handshake : 0
        if let active, connected {
            cachedSelected = active
        } else if cachedSelected == nil || !found.contains(where: { $0.name == cachedSelected }) {
            cachedSelected = found.first?.name
        }
        let selected = cachedSelected
        stateLock.unlock()

        DispatchQueue.main.async {
            self.profiles = found
            self.activeProfile = connected ? active : nil
            self.isConnected = connected
            self.rxBytes = connected ? rx : 0
            self.txBytes = connected ? tx : 0
            self.lastHandshakeSec = connected ? handshake : 0
            if self.selectedProfile != selected {
                self.selectedProfile = selected
            }
        }

        return statusDictionary()
    }

    public func statusDictionary() -> [String: Any] {
        stateLock.lock()
        let profs = cachedProfiles
        let active = cachedActive
        let selected = cachedSelected
        let busy = cachedBusy
        let err = cachedError
        let rx = cachedRxBytes
        let tx = cachedTxBytes
        let handshake = cachedLastHandshakeSec
        stateLock.unlock()

        let legacyIfaces = Self.activeLegacyWGQuickInterfaces()

        var dict: [String: Any] = [
            "native": true,
            "available": !profs.isEmpty,
            "connected": active != nil,
            "busy": busy,
            "profiles": profs.map(\.name),
            "profile_details": profs.map { p in
                [
                    "name": p.name,
                    "endpoint": p.endpoint,
                    "addresses": p.addresses
                ] as [String: Any]
            },
            "profiles_dir": profilesDirectory.path
        ]
        if let active {
            dict["active_profile"] = active
            dict["rx_bytes"] = rx
            dict["tx_bytes"] = tx
            if handshake > 0 {
                dict["last_handshake_sec"] = handshake
            }
        }
        if let selected { dict["selected_profile"] = selected }
        if !legacyIfaces.isEmpty { dict["legacy_wg_quick_interfaces"] = legacyIfaces }
        if let err { dict["last_error"] = err }
        return dict
    }

    // MARK: - Connect / Disconnect

    /// Triggered from the menu bar UI (async). Native `NETunnelProviderManager` requires
    /// zero `sudo` or Touch ID prompts after the one-time macOS "Allow VPN configuration" click.
    public func setEnabledFromUI(enabled: Bool, profile: String? = nil) {
        workQueue.async { [weak self] in
            guard let self else { return }
            do {
                _ = try self.performToggle(enabled: enabled, requestedProfile: profile)
            } catch {
                self.setError(error.localizedDescription)
            }
        }
    }

    /// Synchronous entry point used by MCP (`snatch_set_vpn` and `snatch_import_vpn_config`).
    public func setEnabledSync(enabled: Bool, profile: String? = nil) throws -> [String: Any] {
        return try performToggle(enabled: enabled, requestedProfile: profile)
    }

    /// Auto-connects on launch when `config.vpnAutoConnect` is true.
    public func autoConnectIfNeeded(preferredProfile: String?) {
        workQueue.async { [weak self] in
            guard let self else { return }
            _ = self.refreshSync()
            self.stateLock.lock()
            let connected = self.cachedActive != nil
            let profs = self.cachedProfiles
            self.stateLock.unlock()
            guard !connected, !profs.isEmpty else { return }
            let target = preferredProfile.flatMap { name in profs.contains(where: { $0.name == name }) ? name : nil }
                ?? profs.first?.name
            do {
                _ = try self.performToggle(enabled: true, requestedProfile: target)
            } catch {
                self.setError(error.localizedDescription)
            }
        }
    }

    private func performToggle(enabled: Bool, requestedProfile: String?) throws -> [String: Any] {
        let freshProfiles = Self.discoverProfiles(in: profilesDirectory)

        stateLock.lock()
        if cachedBusy {
            stateLock.unlock()
            throw WireGuardError.alreadyBusy
        }
        cachedProfiles = freshProfiles
        cachedBusy = true
        cachedError = nil
        let currentActive = cachedActive
        let currentSelected = cachedSelected
        stateLock.unlock()

        DispatchQueue.main.async {
            self.profiles = freshProfiles
            self.isBusy = true
            self.lastError = nil
        }

        defer {
            stateLock.lock()
            cachedBusy = false
            stateLock.unlock()
            DispatchQueue.main.async {
                self.isBusy = false
            }
        }

        if enabled {
            guard !freshProfiles.isEmpty else {
                throw WireGuardError.noProfilesFound
            }
            let targetName = requestedProfile ?? currentSelected ?? freshProfiles.first!.name
            guard let profile = freshProfiles.first(where: { $0.name == targetName }) else {
                throw WireGuardError.unknownProfile(targetName)
            }

            guard enableSystemTunnel else {
                throw WireGuardError.tunnelUnavailable("Native system tunnel is disabled in this environment.")
            }

            let legacy = Self.activeLegacyWGQuickInterfaces()
            if !legacy.isEmpty {
                let err = WireGuardError.legacyWGQuickConflict(legacy)
                setError(err.localizedDescription)
                throw err
            }

            let (parsed, _, _) = try WireGuardConfigParser.loadFromFile(at: profile.path)
            let configData = try JSONEncoder().encode(parsed)

            let manager = try loadOrCreateManagerSync(
                serverAddress: parsed.primaryEndpointDisplay,
                profileName: profile.name
            )

            // If switching profiles while connected, cleanly stop first.
            if manager.connection.status == .connected || manager.connection.status == .connecting {
                if currentActive == profile.name && manager.connection.status == .connected {
                    return refreshSync()
                }
                manager.connection.stopVPNTunnel()
                _ = waitForStatus(of: manager.connection, matching: { $0 == .disconnected || $0 == .invalid }, timeout: 5.0)
            }

            guard let session = manager.connection as? NETunnelProviderSession else {
                throw WireGuardError.tunnelUnavailable("macOS did not return a NETunnelProviderSession for Snatch WireGuard.")
            }

            let options: [String: NSObject] = [
                "wgConfigJSON": configData as NSData,
                "profileName": profile.name as NSString
            ]

            do {
                try session.startTunnel(options: options)
            } catch {
                setError(error.localizedDescription)
                throw WireGuardError.commandFailed("Failed to start WireGuard tunnel: \(error.localizedDescription)")
            }

            let reachedConnected = waitForStatus(
                of: manager.connection,
                matching: { $0 == .connected },
                failOn: { $0 == .disconnected || $0 == .invalid },
                timeout: 12.0
            )

            if !reachedConnected {
                let disconnectMsg = fetchLastDisconnectErrorMessage(for: manager.connection)
                let finalStatus = manager.connection.status
                let detail = disconnectMsg
                    ?? (finalStatus == .connecting
                        ? "Timed out waiting for WireGuard tunnel to connect."
                        : "WireGuard tunnel disconnected immediately (status=\(finalStatus.rawValue)). Ensure Snatch's System Extension is activated.")
                setError(detail)
                throw WireGuardError.commandFailed(detail)
            }

            stateLock.lock()
            cachedManager = manager
            cachedActive = profile.name
            cachedSelected = profile.name
            cachedError = nil
            stateLock.unlock()

            DispatchQueue.main.async {
                self.activeProfile = profile.name
                self.selectedProfile = profile.name
                self.isConnected = true
                self.lastError = nil
            }
            return refreshSync()
        } else {
            guard enableSystemTunnel else {
                return statusDictionary()
            }
            if let manager = loadExistingManagerSync() {
                if manager.connection.status != .disconnected && manager.connection.status != .invalid {
                    manager.connection.stopVPNTunnel()
                    _ = waitForStatus(of: manager.connection, matching: { $0 == .disconnected || $0 == .invalid }, timeout: 5.0)
                }
            }

            stateLock.lock()
            cachedActive = nil
            cachedRxBytes = 0
            cachedTxBytes = 0
            cachedLastHandshakeSec = 0
            cachedError = nil
            stateLock.unlock()

            DispatchQueue.main.async {
                self.activeProfile = nil
                self.isConnected = false
                self.rxBytes = 0
                self.txBytes = 0
                self.lastHandshakeSec = 0
                self.lastError = nil
            }
            return refreshSync()
        }
    }

    // MARK: - NETunnelProviderManager Helpers

    private func loadExistingManagerSync() -> NETunnelProviderManager? {
        let sem = DispatchSemaphore(value: 0)
        var found: NETunnelProviderManager?
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            found = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == SharedConstants.extensionBundleID
            })
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 5.0)
        return found
    }

    private func loadOrCreateManagerSync(serverAddress: String, profileName: String) throws -> NETunnelProviderManager {
        let semLoad = DispatchSemaphore(value: 0)
        var managersResult: [NETunnelProviderManager]?
        var loadError: Error?

        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            managersResult = managers
            loadError = error
            semLoad.signal()
        }
        guard semLoad.wait(timeout: .now() + 10.0) == .success else {
            throw WireGuardError.tunnelUnavailable("Timed out loading macOS VPN preferences.")
        }
        if let loadError {
            throw WireGuardError.tunnelUnavailable("Failed to load macOS VPN preferences: \(loadError.localizedDescription)")
        }

        let manager = managersResult?.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == SharedConstants.extensionBundleID
        }) ?? NETunnelProviderManager()

        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = SharedConstants.extensionBundleID
        proto.serverAddress = serverAddress.isEmpty ? "WireGuard" : serverAddress
        proto.includeAllNetworks = false
        proto.excludeLocalNetworks = true
        // Store only the non-sensitive profile name; private keys are passed transiently in startTunnel(options:).
        proto.providerConfiguration = ["profileName": profileName]

        manager.protocolConfiguration = proto
        manager.localizedDescription = Self.tunnelDescription
        manager.isEnabled = true

        let semSave = DispatchSemaphore(value: 0)
        var saveError: Error?
        manager.saveToPreferences { error in
            saveError = error
            semSave.signal()
        }
        // Give the user up to 45s to approve the one-time macOS "Allow VPN configurations" dialog.
        guard semSave.wait(timeout: .now() + 45.0) == .success else {
            throw WireGuardError.tunnelUnavailable("Timed out waiting for macOS VPN permission approval.")
        }
        if let saveError {
            throw WireGuardError.tunnelUnavailable("Could not save VPN configuration (click Allow in macOS prompt): \(saveError.localizedDescription)")
        }

        let semReload = DispatchSemaphore(value: 0)
        var reloadError: Error?
        manager.loadFromPreferences { error in
            reloadError = error
            semReload.signal()
        }
        _ = semReload.wait(timeout: .now() + 5.0)
        if let reloadError {
            throw WireGuardError.tunnelUnavailable("Could not reload VPN configuration: \(reloadError.localizedDescription)")
        }

        stateLock.lock()
        cachedManager = manager
        stateLock.unlock()
        return manager
    }

    private func waitForStatus(
        of connection: NEVPNConnection,
        matching predicate: (NEVPNStatus) -> Bool,
        failOn: ((NEVPNStatus) -> Bool)? = nil,
        timeout: TimeInterval
    ) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        var sawTransitioning = false
        while Date() < deadline {
            let status = connection.status
            if predicate(status) { return true }
            if status == .connecting || status == .reasserting {
                sawTransitioning = true
            }
            if sawTransitioning, let failOn, failOn(status) {
                return false
            }
            Thread.sleep(forTimeInterval: 0.15)
        }
        return predicate(connection.status)
    }

    private func fetchLastDisconnectErrorMessage(for connection: NEVPNConnection) -> String? {
        guard #available(macOS 13.0, *) else { return nil }
        let sem = DispatchSemaphore(value: 0)
        var message: String?
        connection.fetchLastDisconnectError { error in
            if let error {
                message = error.localizedDescription
            }
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 2.0)
        return message
    }

    private struct TunnelStats {
        let profile: String
        let rxBytes: UInt64
        let txBytes: UInt64
        let lastHandshakeSec: UInt64
    }

    private func fetchStatsSync(from manager: NETunnelProviderManager) -> TunnelStats? {
        guard let session = manager.connection as? NETunnelProviderSession,
              manager.connection.status == .connected,
              let req = "stats".data(using: .utf8) else {
            return nil
        }
        let sem = DispatchSemaphore(value: 0)
        var result: TunnelStats?
        do {
            try session.sendProviderMessage(req) { responseData in
                defer { sem.signal() }
                guard let responseData,
                      let obj = try? JSONSerialization.jsonObject(with: responseData) as? [String: Any] else {
                    return
                }
                let profile = (obj["profile"] as? String) ?? ""
                let rx = (obj["rx_bytes"] as? NSNumber)?.uint64Value ?? 0
                let tx = (obj["tx_bytes"] as? NSNumber)?.uint64Value ?? 0
                let hs = (obj["last_handshake_sec"] as? NSNumber)?.uint64Value ?? 0
                result = TunnelStats(profile: profile, rxBytes: rx, txBytes: tx, lastHandshakeSec: hs)
            }
        } catch {
            return nil
        }
        _ = sem.wait(timeout: .now() + 1.5)
        return result
    }

    private func handleVPNStatusNotification(_ notification: Notification) {
        guard let connection = notification.object as? NEVPNConnection else { return }
        stateLock.lock()
        let tracked = cachedManager?.connection
        stateLock.unlock()
        if let tracked, tracked !== connection { return }

        let status = connection.status
        if status == .connected || status == .disconnected || status == .invalid {
            refresh()
        }
    }

    private func setError(_ message: String) {
        stateLock.lock()
        cachedError = message
        stateLock.unlock()
        DispatchQueue.main.async {
            self.lastError = message
        }
    }

    // MARK: - Profile Discovery & Legacy Detection

    public static func discoverProfiles(in directory: URL) -> [WireGuardProfile] {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) else {
            return []
        }

        var discovered: [WireGuardProfile] = []
        for url in entries where url.pathExtension.lowercased() == "conf" {
            let name = url.deletingPathExtension().lastPathComponent
            guard (try? WireGuardConfigParser.sanitizeProfileName(name)) == name else { continue }
            guard let text = try? String(contentsOf: url, encoding: .utf8),
                  let parsed = try? WireGuardConfigParser.parse(text) else {
                continue
            }
            discovered.append(WireGuardProfile(
                name: name,
                path: url.path,
                endpoint: parsed.primaryEndpointDisplay,
                addresses: parsed.interface.addresses.map(\.stringValue)
            ))
        }
        return discovered.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// Detects active external `wg-quick` tunnels via `/var/run/wireguard/*.name` so we can
    /// warn the user instead of colliding over full-tunnel routes.
    public static func activeLegacyWGQuickInterfaces() -> [String] {
        let fm = FileManager.default
        let runDir = "/var/run/wireguard"
        guard let entries = try? fm.contentsOfDirectory(atPath: runDir) else { return [] }
        var active: [String] = []
        for entry in entries where entry.hasSuffix(".name") {
            let namePath = "\(runDir)/\(entry)"
            let profileName = String(entry.dropLast(5))
            guard let utun = try? String(contentsOfFile: namePath, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines),
                  !utun.isEmpty else {
                continue
            }
            let sockPath = "\(runDir)/\(utun).sock"
            if fm.fileExists(atPath: sockPath) {
                active.append("\(profileName) (\(utun))")
            }
        }
        return active.sorted()
    }

    /// Safe bounded process runner (drains pipes concurrently so >64 KB output never deadlocks,
    /// and returns even if a detached grandchild keeps stdout open).
    public static func runProcess(
        executable: String,
        arguments: [String],
        environment: [String: String]? = nil,
        timeout: TimeInterval = 15
    ) -> (Int32, String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        if let environment { proc.environment = environment }

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
        } catch {
            return (-1, error.localizedDescription)
        }

        let bufLock = NSLock()
        var outData = Data()
        var errData = Data()
        let drainGroup = DispatchGroup()

        func startDrain(_ pipe: Pipe, into target: @escaping (Data) -> Void) {
            drainGroup.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                let fh = pipe.fileHandleForReading
                while true {
                    let chunk = fh.availableData
                    if chunk.isEmpty { break }
                    bufLock.lock()
                    target(chunk)
                    bufLock.unlock()
                }
                drainGroup.leave()
            }
        }

        startDrain(outPipe) { outData.append($0) }
        startDrain(errPipe) { errData.append($0) }

        let exitSem = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in exitSem.signal() }
        if exitSem.wait(timeout: .now() + timeout) == .timedOut {
            proc.terminate()
            _ = exitSem.wait(timeout: .now() + 2.0)
        }

        _ = drainGroup.wait(timeout: .now() + 2.0)
        try? outPipe.fileHandleForReading.close()
        try? errPipe.fileHandleForReading.close()

        bufLock.lock()
        let outStr = String(data: outData, encoding: .utf8) ?? ""
        let errStr = String(data: errData, encoding: .utf8) ?? ""
        bufLock.unlock()

        let combined = errStr.isEmpty ? outStr : (outStr.isEmpty ? errStr : "\(outStr)\n\(errStr)")
        return (proc.terminationStatus, combined)
    }
}
