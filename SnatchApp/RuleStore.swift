import Foundation
import Security
import os.log

public final class RuleStore {
    private static let logger = Logger(subsystem: SharedConstants.appBundleID, category: "rulestore")
    public let configDirectory: URL
    private let configFileURL: URL
    private let rulesFileURL: URL
    private let tokenFileURL: URL
    private let queue = DispatchQueue(label: "dev.drcmda.snatch.rulestore")

    private var config: SnatchConfig
    private var permanentRules: [FirewallRule]
    private var sessionRules: [FirewallRule] = []
    private let immutableRules: [FirewallRule]
    public let bearerToken: String

    public init(directory: URL? = nil) {
        let dir = directory ?? FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config", isDirectory: true)
            .appendingPathComponent("snatch", isDirectory: true)
        self.configDirectory = dir
        self.configFileURL = dir.appendingPathComponent("config.json")
        self.rulesFileURL = dir.appendingPathComponent("rules.json")
        self.tokenFileURL = dir.appendingPathComponent("token")

        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

        self.immutableRules = RuleStore.defaultImmutableRules()
        // Corrupt files are quarantined (renamed aside, byte-identical) by the
        // loaders, never silently overwritten with defaults. safeToSave is false
        // only if quarantine itself failed, in which case the original is left
        // untouched for manual recovery.
        let loadedConfig = RuleStore.loadConfig(from: configFileURL)
        self.config = loadedConfig.value ?? SnatchConfig()
        let loadedRules = RuleStore.loadRules(from: rulesFileURL)
        self.permanentRules = loadedRules.value ?? []
        self.bearerToken = RuleStore.loadOrCreateToken(at: tokenFileURL)

        // Ensure config and rules files exist on disk on first launch
        if loadedConfig.safeToSave { saveConfigLocked() }
        if loadedRules.safeToSave { saveRulesLocked() }
    }

    // MARK: - Default Anti-Deadlock Rules

    public static func defaultImmutableRules() -> [FirewallRule] {
        let fixedNamespace = UUID(uuidString: "00000000-0000-4000-8000-000000000000")!
        _ = fixedNamespace
        return [
            FirewallRule(
                id: UUID(uuidString: "11111111-1111-4111-8111-111111111101")!,
                action: .allow,
                process: ProcessMatcher(signingID: "com.apple.mDNSResponder", platformBinaryOnly: true),
                host: HostMatcher(),
                persistence: .permanent,
                immutable: true,
                createdBy: "system",
                reason: "Anti-deadlock: macOS DNS resolver"
            ),
            FirewallRule(
                id: UUID(uuidString: "11111111-1111-4111-8111-111111111102")!,
                action: .allow,
                process: ProcessMatcher(signingID: "com.apple.trustd", platformBinaryOnly: true),
                host: HostMatcher(),
                persistence: .permanent,
                immutable: true,
                createdBy: "system",
                reason: "Anti-deadlock: macOS TLS certificate validation"
            ),
            FirewallRule(
                id: UUID(uuidString: "11111111-1111-4111-8111-111111111103")!,
                action: .allow,
                process: ProcessMatcher(pathPrefix: "/Applications/Pine.app/"),
                host: HostMatcher(),
                persistence: .permanent,
                immutable: true,
                createdBy: "system",
                reason: "Anti-deadlock: Pine control plane cannot block itself"
            )
            // Deliberately no ~/.pine/ blanket allow: that directory is
            // user-writable, so any same-user process could drop a binary there
            // and inherit an allow-all-hosts rule. Pine helpers launched by/shipped
            // in Pine.app are covered by RuleEngine's responsible-path fast path.
        ]
    }

    // MARK: - Queries

    public func currentConfig() -> SnatchConfig {
        queue.sync { config }
    }

    public func allRules() -> [FirewallRule] {
        queue.sync {
            let now = Date()
            sessionRules.removeAll { $0.isExpired(at: now) }
            permanentRules.removeAll { $0.isExpired(at: now) }
            return immutableRules + permanentRules + sessionRules
        }
    }

    public func reloadFromDisk() -> (SnatchConfig, [FirewallRule]) {
        queue.sync {
            if let loadedCfg = RuleStore.loadConfig(from: configFileURL).value {
                self.config = loadedCfg
            }
            if let loadedRules = RuleStore.loadRules(from: rulesFileURL).value {
                self.permanentRules = loadedRules
            }
            return (self.config, self.immutableRules + self.permanentRules + self.sessionRules)
        }
    }

    // MARK: - Mutations

    public func updateConfig(_ transform: (inout SnatchConfig) throws -> Void) rethrows -> SnatchConfig {
        try queue.sync {
            try transform(&config)
            saveConfigLocked()
            return config
        }
    }

    public func setMode(_ mode: FirewallMode, viaMCP: Bool) throws -> SnatchConfig {
        if viaMCP {
            try RuleEngine.validateMCPModeChange(mode)
        }
        return updateConfig { $0.mode = mode }
    }

    public func addRule(_ rule: FirewallRule, viaMCP: Bool) throws -> FirewallRule {
        if viaMCP {
            try RuleEngine.validateMCPRule(rule)
        }
        return queue.sync {
            if rule.persistence == .permanent {
                permanentRules.append(rule)
                saveRulesLocked()
            } else if rule.persistence == .session {
                sessionRules.append(rule)
            }
            return rule
        }
    }

    @discardableResult
    public func removeRule(id: UUID, viaMCP: Bool) throws -> Bool {
        try queue.sync {
            if immutableRules.contains(where: { $0.id == id }) {
                if viaMCP {
                    throw GuardrailError.immutableRuleProtected
                }
                return false
            }
            if let idx = permanentRules.firstIndex(where: { $0.id == id }) {
                if permanentRules[idx].immutable && viaMCP {
                    throw GuardrailError.immutableRuleProtected
                }
                permanentRules.remove(at: idx)
                saveRulesLocked()
                return true
            }
            if let idx = sessionRules.firstIndex(where: { $0.id == id }) {
                sessionRules.remove(at: idx)
                return true
            }
            return false
        }
    }

    public func modifyDNSBlocklist(domain: String, blocked: Bool) -> [String] {
        let normalized = RuleEngine.normalizeDomain(domain)
        return updateConfig { cfg in
            var blockSet = Set(cfg.dns.blocklist.map { RuleEngine.normalizeDomain($0) })
            var allowSet = Set(cfg.dns.allowlist.map { RuleEngine.normalizeDomain($0) })
            if blocked {
                if !normalized.isEmpty {
                    blockSet.insert(normalized)
                    allowSet.remove(normalized)
                }
            } else {
                blockSet.remove(normalized)
                // Also allowlist so unblocking a domain overrides subscribed blocklists.
                if !normalized.isEmpty {
                    allowSet.insert(normalized)
                }
            }
            cfg.dns.blocklist = blockSet.sorted()
            cfg.dns.allowlist = allowSet.sorted()
        }.dns.blocklist
    }

    /// Constructs a FirewallRule from a PendingFlow + FlowDecision when remember != .once.
    public static func makeRule(from pending: PendingFlow, decision: FlowDecision) -> FirewallRule? {
        guard decision.remember != .once else { return nil }

        let procMatcher: ProcessMatcher
        if let signingID = pending.process.signingID, !signingID.isEmpty, !pending.process.isAdHocSigned {
            procMatcher = ProcessMatcher(signingID: signingID, teamID: pending.process.teamID)
        } else {
            procMatcher = ProcessMatcher(path: pending.process.path)
        }

        let hostMatcher: HostMatcher
        let port: UInt16? = decision.portScope == .exact ? pending.remotePort : nil

        switch decision.hostScope {
        case .exact:
            if let host = pending.remoteHostname, !host.isEmpty {
                hostMatcher = HostMatcher(domain: host, port: port, networkProtocol: pending.networkProtocol)
            } else {
                hostMatcher = HostMatcher(ip: pending.remoteIP, port: port, networkProtocol: pending.networkProtocol)
            }
        case .domainWildcard:
            if let host = pending.remoteHostname, !host.isEmpty {
                let wild = RuleEngine.wildcardDomain(for: host)
                hostMatcher = HostMatcher(domain: wild, port: port, networkProtocol: pending.networkProtocol)
            } else {
                hostMatcher = HostMatcher(ip: pending.remoteIP, port: port, networkProtocol: pending.networkProtocol)
            }
        case .anyHost:
            hostMatcher = HostMatcher(port: port, networkProtocol: pending.networkProtocol)
        }

        return FirewallRule(
            action: decision.action,
            process: procMatcher,
            host: hostMatcher,
            persistence: decision.remember,
            immutable: false,
            createdBy: decision.decidedBy,
            reason: decision.reason
        )
    }

    // MARK: - Persistence Helpers

    private func saveConfigLocked() {
        do {
            let data = try JSONCodec.makeEncoder().encode(config)
            try data.write(to: configFileURL, options: .atomic)
        } catch {
            Self.logger.error("Failed to save config: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func saveRulesLocked() {
        do {
            let data = try JSONCodec.makeEncoder().encode(permanentRules)
            try data.write(to: rulesFileURL, options: .atomic)
        } catch {
            Self.logger.error("Failed to save rules: \(error.localizedDescription, privacy: .public)")
        }
    }

    /// Moves a corrupt persistence file aside byte-identical so its contents stay
    /// recoverable by hand. Returns true when the original path is now safe to
    /// write fresh state to (quarantined, or the move was unnecessary), false
    /// when the original must be left untouched.
    private static func quarantineCorruptFile(at url: URL) -> Bool {
        let stamp = Int(Date().timeIntervalSince1970)
        let base = url.deletingPathExtension().lastPathComponent
        let ext = url.pathExtension
        let destName = ext.isEmpty ? "\(base).corrupt-\(stamp)" : "\(base).corrupt-\(stamp).\(ext)"
        let dest = url.deletingLastPathComponent().appendingPathComponent(destName)
        do {
            try FileManager.default.moveItem(at: url, to: dest)
            logger.error("Quarantined corrupt \(url.lastPathComponent, privacy: .public) to \(destName, privacy: .public); starting from defaults")
            return true
        } catch {
            logger.error("Could not quarantine corrupt \(url.lastPathComponent, privacy: .public): \(error.localizedDescription, privacy: .public); leaving it untouched")
            return false
        }
    }

    /// - value: decoded value, or nil when the file is missing/corrupt.
    /// - safeToSave: false only when a corrupt file could not be quarantined.
    private static func loadConfig(from url: URL) -> (value: SnatchConfig?, safeToSave: Bool) {
        guard FileManager.default.fileExists(atPath: url.path) else { return (nil, true) }
        if let data = try? Data(contentsOf: url),
           let decoded = try? JSONCodec.makeDecoder().decode(SnatchConfig.self, from: data) {
            return (decoded, true)
        }
        return (nil, quarantineCorruptFile(at: url))
    }

    private static func loadRules(from url: URL) -> (value: [FirewallRule]?, safeToSave: Bool) {
        guard FileManager.default.fileExists(atPath: url.path) else { return (nil, true) }
        if let data = try? Data(contentsOf: url),
           let decoded = try? JSONCodec.makeDecoder().decode([FirewallRule].self, from: data) {
            return (decoded, true)
        }
        return (nil, quarantineCorruptFile(at: url))
    }

    /// The only token shape this app issues or accepts: 32 random bytes as
    /// 64 hex characters, never all-zero. Anything else on disk (weak,
    /// truncated, non-hex, or degenerate) is treated as absent and replaced.
    public static func isAcceptableToken(_ token: String) -> Bool {
        guard token.count == 64, token.allSatisfy({ $0.isHexDigit }) else { return false }
        return token.contains(where: { $0 != "0" })
    }

    private static func loadOrCreateToken(at url: URL) -> String {
        if let existing = try? String(contentsOf: url, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines),
           isAcceptableToken(existing) {
            return existing
        }

        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        // Fail closed: an unchecked CSPRNG failure here would issue the
        // predictable all-zero token as the full-control bearer credential.
        guard status == errSecSuccess else {
            fatalError("Snatch: SecRandomCopyBytes failed (\(status)); refusing to issue a token")
        }
        let token = bytes.map { String(format: "%02x", $0) }.joined()
        guard isAcceptableToken(token) else {
            fatalError("Snatch: generated token failed validation; refusing to issue it")
        }
        try? token.write(to: url, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        return token
    }
}
