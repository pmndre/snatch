import Foundation

public struct WireGuardProfile: Identifiable, Equatable, Hashable, Sendable {
    public let name: String
    public let configPath: String

    public var id: String { name }
}

public enum WireGuardError: LocalizedError {
    case wgQuickNotFound
    case noProfilesFound
    case unknownProfile(String)
    case sudoNotConfigured(String)
    case commandFailed(String)

    public var errorDescription: String? {
        switch self {
        case .wgQuickNotFound:
            return "wg-quick not found. Install wireguard-tools (e.g. brew install wireguard-tools)."
        case .noProfilesFound:
            return "No WireGuard .conf profiles found in /opt/homebrew/etc/wireguard, /usr/local/etc/wireguard, or /etc/wireguard."
        case .unknownProfile(let name):
            return "WireGuard profile '\(name)' not found."
        case .sudoNotConfigured(let wgPath):
            return "Passwordless sudo is not configured for \(wgPath). Toggle from Snatch's menu bar UI, which prompts for Touch ID / admin password. Do not add a passwordless sudoers rule for wg-quick: config files can run PreUp/PostUp hooks as root."
        case .commandFailed(let msg):
            return msg
        }
    }
}

/// Generic WireGuard tunnel controller using standard wg-quick configs.
/// Never reads .conf file contents (never touches private keys); inspects only
/// filenames and /var/run/wireguard/*.name runtime markers.
final class WireGuardManager: ObservableObject {
    @Published var profiles: [WireGuardProfile] = []
    @Published var activeProfile: String?
    @Published var selectedProfile: String?
    @Published var isBusy: Bool = false
    @Published var lastError: String?

    private let workQueue = DispatchQueue(label: "dev.drcmda.snatch.wireguard", qos: .userInitiated)
    /// Serializes `wg-quick` up/down operations inside `performToggle`. Never use for fast getters.
    private let stateLock = NSLock()
    /// Dedicated short-lived lock guarding only `cachedWGQuickPath` so reads from the main thread
    /// or inside `performToggle` can never contend with or deadlock against `stateLock`.
    private let pathCacheLock = NSLock()
    private var cachedWGQuickPath: String?

    private static let configDirectories = [
        "/opt/homebrew/etc/wireguard",
        "/usr/local/etc/wireguard",
        "/etc/wireguard"
    ]

    private static let wgQuickCandidates = [
        "/opt/homebrew/bin/wg-quick",
        "/usr/local/bin/wg-quick"
    ]

    private static let runtimeDir = "/var/run/wireguard"
    private static let safePathEnv = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

    var wgQuickPath: String? {
        pathCacheLock.lock()
        let cached = cachedWGQuickPath
        pathCacheLock.unlock()
        if let cached { return cached }
        let found = Self.resolveWGQuickPath()
        pathCacheLock.lock()
        cachedWGQuickPath = found
        pathCacheLock.unlock()
        return found
    }

    private static func resolveWGQuickPath() -> String? {
        wgQuickCandidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    var isAvailable: Bool {
        !profiles.isEmpty && wgQuickPath != nil
    }

    var isConnected: Bool {
        activeProfile != nil
    }

    init() {
        cachedWGQuickPath = Self.resolveWGQuickPath()
        refresh()
    }

    func refresh() {
        workQueue.async { [weak self] in
            guard let self else { return }
            let wgPath = Self.resolveWGQuickPath()
            self.pathCacheLock.lock()
            self.cachedWGQuickPath = wgPath
            self.pathCacheLock.unlock()
            let discovered = self.discoverProfiles()
            let active = self.detectActiveProfile(among: discovered)
            DispatchQueue.main.async {
                if self.profiles != discovered {
                    self.profiles = discovered
                }
                if self.activeProfile != active {
                    self.activeProfile = active
                }
                let nextSelected: String?
                if let active {
                    nextSelected = active
                } else if self.selectedProfile == nil || !discovered.contains(where: { $0.name == self.selectedProfile }) {
                    nextSelected = discovered.first?.name
                } else {
                    nextSelected = self.selectedProfile
                }
                if self.selectedProfile != nextSelected {
                    self.selectedProfile = nextSelected
                }
            }
        }
    }

    func statusDictionary() -> [String: Any] {
        let discovered = discoverProfiles()
        let active = detectActiveProfile(among: discovered)
        let available = !discovered.isEmpty && wgQuickPath != nil
        var dict: [String: Any] = [
            "available": available,
            "connected": active != nil,
            "active_profile": active as Any,
            "profiles": discovered.map(\.name),
            "wg_quick_path": wgQuickPath as Any,
            "config_directories": Self.configDirectories
        ]
        if !available {
            let helperPath = Bundle.main.url(forResource: "patch-mullvad-wg", withExtension: "py")?.path
                ?? "/Applications/Snatch.app/Contents/Resources/patch-mullvad-wg.py"
            dict["setup"] = [
                "install_command": "brew install wireguard-tools",
                "config_directories": Self.configDirectories,
                "helper_script": helperPath,
                "notes": "Put a standard WireGuard .conf (mode 0600) in one of config_directories using helper_script (strips DNS = so Snatch DoH + Tailscale MagicDNS work, adds PersistentKeepalive = 25, and preserves macOS -ifscope physical routes so Tailscale stays reachable alongside wg-quick). Never read/print private keys and never add passwordless sudoers rules for wg-quick; the user toggles VPN from Snatch's menu bar."
            ]
        }
        return dict
    }

    /// Automatically connects the preferred (or first) WireGuard profile on launch if not already active.
    /// Uses non-interactive sudo only so startup never blocks with an unexpected password dialog.
    func autoConnectIfNeeded(preferredProfile: String?) {
        workQueue.async { [weak self] in
            guard let self else { return }
            let discovered = self.discoverProfiles()
            guard !discovered.isEmpty, self.wgQuickPath != nil else { return }
            if let existing = self.detectActiveProfile(among: discovered) {
                self.syncPublishedState(discovered: discovered, active: existing)
                return
            }
            let target: String
            if let preferredProfile, discovered.contains(where: { $0.name == preferredProfile }) {
                target = preferredProfile
            } else {
                target = discovered[0].name
            }
            DispatchQueue.main.async { self.isBusy = true }
            do {
                _ = try self.performToggle(enabled: true, profile: target, interactive: false)
                DispatchQueue.main.async {
                    self.isBusy = false
                    self.lastError = nil
                }
            } catch {
                DispatchQueue.main.async {
                    self.isBusy = false
                    self.lastError = error.localizedDescription
                }
            }
        }
    }

    /// Synchronous toggle used by MCP (never shows a GUI password dialog).
    func setEnabledSync(enabled: Bool, profile requestedProfile: String?) throws -> [String: Any] {
        try performToggle(enabled: enabled, profile: requestedProfile, interactive: false)
    }

    /// Async toggle used by the Menu Bar UI (tries passwordless sudo first, falls back to macOS admin prompt).
    func setEnabledFromUI(enabled: Bool, profile requestedProfile: String? = nil, completion: (() -> Void)? = nil) {
        DispatchQueue.main.async {
            self.isBusy = true
            self.lastError = nil
        }
        workQueue.async { [weak self] in
            guard let self else { return }
            do {
                _ = try self.performToggle(enabled: enabled, profile: requestedProfile, interactive: true)
                DispatchQueue.main.async {
                    self.isBusy = false
                    self.lastError = nil
                    completion?()
                }
            } catch {
                DispatchQueue.main.async {
                    self.isBusy = false
                    self.lastError = error.localizedDescription
                    completion?()
                }
            }
        }
    }

    // MARK: - Core Toggle Implementation

    private func performToggle(enabled: Bool, profile requestedProfile: String?, interactive: Bool) throws -> [String: Any] {
        stateLock.lock()
        defer { stateLock.unlock() }

        guard let wgQuick = wgQuickPath else {
            throw WireGuardError.wgQuickNotFound
        }

        let discovered = discoverProfiles()
        guard !discovered.isEmpty else {
            throw WireGuardError.noProfilesFound
        }

        let currentActive = detectActiveProfile(among: discovered)

        if enabled {
            let targetName: String
            if let requestedProfile, !requestedProfile.isEmpty {
                guard discovered.contains(where: { $0.name == requestedProfile }) else {
                    throw WireGuardError.unknownProfile(requestedProfile)
                }
                targetName = requestedProfile
            } else {
                targetName = currentActive ?? selectedProfile ?? discovered[0].name
            }

            if currentActive == targetName {
                syncPublishedState(discovered: discovered, active: targetName)
                return statusDictionary()
            }

            if let existing = currentActive, existing != targetName {
                try runWGQuick(wgQuick, action: "down", profile: existing, interactive: interactive)
            }
            try runWGQuick(wgQuick, action: "up", profile: targetName, interactive: interactive)

            let updatedActive = detectActiveProfile(among: discovered) ?? targetName
            syncPublishedState(discovered: discovered, active: updatedActive)
            return statusDictionary()
        } else {
            let targetName: String?
            if let requestedProfile, !requestedProfile.isEmpty {
                guard discovered.contains(where: { $0.name == requestedProfile }) else {
                    throw WireGuardError.unknownProfile(requestedProfile)
                }
                targetName = requestedProfile
            } else {
                targetName = currentActive
            }

            if let targetName, currentActive == targetName || requestedProfile != nil {
                try runWGQuick(wgQuick, action: "down", profile: targetName, interactive: interactive)
            }

            let updatedActive = detectActiveProfile(among: discovered)
            syncPublishedState(discovered: discovered, active: updatedActive)
            return statusDictionary()
        }
    }

    private func syncPublishedState(discovered: [WireGuardProfile], active: String?) {
        DispatchQueue.main.async {
            if self.profiles != discovered {
                self.profiles = discovered
            }
            if self.activeProfile != active {
                self.activeProfile = active
            }
            if let active, self.selectedProfile != active {
                self.selectedProfile = active
            }
        }
    }

    // MARK: - Discovery & Runtime Detection

    private func discoverProfiles() -> [WireGuardProfile] {
        let fm = FileManager.default
        var seen = Set<String>()
        var result: [WireGuardProfile] = []

        for dir in Self.configDirectories {
            guard let items = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for file in items.sorted() where file.hasSuffix(".conf") {
                let stem = String(file.dropLast(5))
                guard Self.isSafeProfileName(stem), !seen.contains(stem) else { continue }
                seen.insert(stem)
                result.append(WireGuardProfile(name: stem, configPath: (dir as NSString).appendingPathComponent(file)))
            }
        }
        return result
    }

    private func detectActiveProfile(among profiles: [WireGuardProfile]) -> String? {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(atPath: Self.runtimeDir) else {
            return nil
        }
        // Require at least one active utun socket alongside the .name marker so stale markers don't false-positive.
        let hasSocket = entries.contains { $0.hasSuffix(".sock") }
        guard hasSocket else { return nil }

        let nameMarkers = Set(entries.filter { $0.hasSuffix(".name") }.map { String($0.dropLast(5)) })
        for profile in profiles {
            if nameMarkers.contains(profile.name) {
                return profile.name
            }
        }
        return nameMarkers.sorted().first
    }

    static func isSafeProfileName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 64 else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        return name.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    /// POSIX shell snippet (no double quotes or backslashes, safe inside AppleScript
    /// `do shell script "..."`) that ensures an interface-scoped (`-ifscope`) default
    /// route exists on the physical default interface after `wg-quick up`, or removes
    /// it after `wg-quick down`.
    ///
    /// Why: `wg-quick` installs split-default routes (`0/1`, `128.0/1`, `::/1`, `8000::/1`)
    /// onto its `utun` interface. On macOS, sockets bound to the physical interface via
    /// `IP_BOUND_IF` (notably Tailscale's `IPNExtension`) fail with `ENETUNREACH` unless
    /// the physical interface also has an `-ifscope <if>` default route. Regular unbound
    /// traffic still routes 100% through WireGuard (`0/1` and `128.0/1`).
    static func tailscaleIfscopeRouteCommand(action: String) -> String {
        if action == "up" {
            return [
                "gw4=$(/sbin/route -n get -inet default 2>/dev/null | /usr/bin/awk '/gateway:/{print $2; exit}')",
                "if4=$(/sbin/route -n get -inet default 2>/dev/null | /usr/bin/awk '/interface:/{print $2; exit}')",
                "case $if4/$gw4 in /*|*/|utun*/*|lo*/*) ;; *) /sbin/route -q -n add -inet default $gw4 -ifscope $if4 2>/dev/null || /sbin/route -q -n change -inet default $gw4 -ifscope $if4 2>/dev/null || true ;; esac",
                "gw6=$(/sbin/route -n get -inet6 default 2>/dev/null | /usr/bin/awk '/gateway:/{print $2; exit}')",
                "if6=$(/sbin/route -n get -inet6 default 2>/dev/null | /usr/bin/awk '/interface:/{print $2; exit}')",
                "case $if6/$gw6 in /*|*/|utun*/*|lo*/*) ;; *) /sbin/route -q -n add -inet6 default $gw6 -ifscope $if6 2>/dev/null || /sbin/route -q -n change -inet6 default $gw6 -ifscope $if6 2>/dev/null || true ;; esac"
            ].joined(separator: "; ")
        } else {
            return [
                "if4=$(/sbin/route -n get -inet default 2>/dev/null | /usr/bin/awk '/interface:/{print $2; exit}')",
                "case $if4 in ''|utun*|lo*) ;; *) /sbin/route -q -n delete -inet default -ifscope $if4 2>/dev/null || true ;; esac",
                "if6=$(/sbin/route -n get -inet6 default 2>/dev/null | /usr/bin/awk '/interface:/{print $2; exit}')",
                "case $if6 in ''|utun*|lo*) ;; *) /sbin/route -q -n delete -inet6 default -ifscope $if6 2>/dev/null || true ;; esac"
            ].joined(separator: "; ")
        }
    }

    /// Non-privileged check: returns true when the physical default IPv4 interface
    /// currently lacks an `-ifscope` route (e.g. after `wg-quick up` on an older
    /// `.conf` without the `PostUp` hook).
    static func needsTailscaleIfscopeRoute() -> Bool {
        let (code, output) = runProcess(
            executable: "/sbin/route",
            arguments: ["-n", "get", "-inet", "default"],
            environment: ["PATH": Self.safePathEnv]
        )
        guard code == 0 else { return false }
        var iface: String?
        for rawLine in output.split(separator: "\n") {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("interface:") {
                iface = trimmed.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces)
                break
            }
        }
        guard let iface, !iface.isEmpty, !iface.hasPrefix("utun"), !iface.hasPrefix("lo") else {
            return false
        }
        let (probeCode, _) = runProcess(
            executable: "/sbin/route",
            arguments: ["-n", "get", "-ifscope", iface, "1.1.1.1"],
            environment: ["PATH": Self.safePathEnv]
        )
        return probeCode != 0
    }

    /// Best-effort non-interactive helper used only after `sudo -n wg-quick` succeeds.
    /// Configs prepared with `patch-mullvad-wg.py` already run this in `PostUp`/`PreDown`.
    private static func bestEffortIfscopeRouteNonInteractive(action: String) {
        let cmd = tailscaleIfscopeRouteCommand(action: action)
        _ = runProcess(
            executable: "/usr/bin/sudo",
            arguments: ["-n", "/bin/sh", "-c", cmd],
            environment: ["PATH": Self.safePathEnv]
        )
    }

    // MARK: - Process Execution

    private func runWGQuick(_ wgQuick: String, action: String, profile: String, interactive: Bool) throws {
        guard action == "up" || action == "down", Self.isSafeProfileName(profile) else {
            throw WireGuardError.commandFailed("Invalid WireGuard action or profile name.")
        }

        // 1. Try non-interactive passwordless sudo first (instant if /etc/sudoers.d/snatch-wireguard is installed)
        let (code, output) = Self.runProcess(
            executable: "/usr/bin/sudo",
            arguments: ["-n", wgQuick, action, profile],
            environment: ["PATH": Self.safePathEnv]
        )
        if code == 0 {
            if action == "up" {
                if Self.needsTailscaleIfscopeRoute() {
                    Self.bestEffortIfscopeRouteNonInteractive(action: "up")
                    if Self.needsTailscaleIfscopeRoute(), interactive {
                        // Older .conf without PostUp + sudoers limited to wg-quick:
                        // prompt once to install the -ifscope route so Tailscale stays reachable.
                        let routeFix = Self.tailscaleIfscopeRouteCommand(action: "up")
                        let script = "do shell script \"\(routeFix)\" with administrator privileges"
                        _ = Self.runProcess(executable: "/usr/bin/osascript", arguments: ["-e", script], environment: nil)
                    }
                }
            } else {
                Self.bestEffortIfscopeRouteNonInteractive(action: "down")
            }
            return
        }

        let needsPassword = output.lowercased().contains("password is required")
            || output.lowercased().contains("a password is required")
            || output.lowercased().contains("not allowed to execute")

        if !needsPassword {
            let trimmed = output.trimmingCharacters(in: .whitespacesAndNewlines)
            throw WireGuardError.commandFailed(trimmed.isEmpty ? "wg-quick \(action) \(profile) failed (exit \(code))." : trimmed)
        }

        guard interactive else {
            throw WireGuardError.sudoNotConfigured(wgQuick)
        }

        // 2. Interactive UI fallback: macOS native administrator prompt (Touch ID / password).
        // Chain the -ifscope route helper inside the same privileged shell so Tailscale
        // IPNExtension keeps physical-interface connectivity without a second admin prompt.
        let routeFix = Self.tailscaleIfscopeRouteCommand(action: action)
        let shellCmd = "PATH=\(Self.safePathEnv) \(wgQuick) \(action) \(profile) && (\(routeFix))"
        let script = "do shell script \"\(shellCmd)\" with administrator privileges"
        let (osaCode, osaOutput) = Self.runProcess(
            executable: "/usr/bin/osascript",
            arguments: ["-e", script],
            environment: nil
        )
        if osaCode != 0 {
            let trimmed = osaOutput.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased().contains("user canceled") || trimmed.contains("-128") {
                return
            }
            throw WireGuardError.commandFailed(trimmed.isEmpty ? "Administrator authorization failed." : trimmed)
        }
    }

    /// Grace period for pipe drainage after the child exits. A grandchild that
    /// inherits stdout can hold the pipe open indefinitely; without a bound the
    /// drain wait (and the toggle stateLock held by callers) wedges forever.
    private static let drainGraceSeconds: TimeInterval = 5

    /// Runs a child process capturing combined stdout/stderr. The pipe is drained
    /// on a reader thread *while* the child runs: waiting first and reading after
    /// deadlocks once output exceeds the 64 KB pipe buffer (child blocks writing,
    /// parent blocks in waitUntilExit). Internal (not private) so tests can
    /// exercise the >64 KB case with a stub executable.
    static func runProcess(executable: String, arguments: [String], environment: [String: String]?) -> (Int32, String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        if let environment {
            var env = ProcessInfo.processInfo.environment
            for (k, v) in environment { env[k] = v }
            proc.environment = env
        }
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            let drained = DispatchSemaphore(value: 0)
            let captureLock = NSLock()
            var captured = Data()
            let reader = Thread {
                let handle = pipe.fileHandleForReading
                while true {
                    let chunk = handle.availableData
                    if chunk.isEmpty { break } // EOF: all write ends closed
                    captureLock.lock()
                    captured.append(chunk)
                    captureLock.unlock()
                }
                drained.signal()
            }
            reader.qualityOfService = Thread.current.qualityOfService
            reader.start()
            proc.waitUntilExit()
            // Bounded grace: if a grandchild holds the pipe open after the child
            // exits, return what was captured instead of wedging the caller
            // (performToggle holds stateLock across this call).
            _ = drained.wait(timeout: .now() + Self.drainGraceSeconds)
            captureLock.lock()
            let snapshot = captured
            captureLock.unlock()
            let text = String(data: snapshot, encoding: .utf8) ?? ""
            return (proc.terminationStatus, text)
        } catch {
            return (-1, error.localizedDescription)
        }
    }
}
