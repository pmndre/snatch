import Foundation

public struct RuleEvaluationResult: Equatable, Sendable {
    public let action: RuleAction
    public let matchedRule: FirewallRule?
    public let reason: String

    public init(action: RuleAction, matchedRule: FirewallRule? = nil, reason: String) {
        self.action = action
        self.matchedRule = matchedRule
        self.reason = reason
    }
}

public enum GuardrailError: Error, LocalizedError, Equatable {
    case wildcardAllowAllForbidden
    case immutableRuleProtected
    case mcpModeForbidden(FirewallMode)
    case invalidCIDR(String)

    public var errorDescription: String? {
        switch self {
        case .wildcardAllowAllForbidden:
            return "Guardrail: MCP cannot create a global allow-all rule (must constrain process or host)."
        case .immutableRuleProtected:
            return "Guardrail: immutable anti-deadlock rules cannot be modified or deleted via MCP."
        case .mcpModeForbidden(let mode):
            return "Guardrail: mode '\(mode.rawValue)' can only be enabled from the local Snatch menu bar UI."
        case .invalidCIDR(let cidr):
            return "Invalid IPv4 CIDR notation: '\(cidr)'"
        }
    }
}

public enum RuleEngine {
    /// Evaluates a flow against ordered rules + baseline config.
    /// Returns nil when no rule matches (caller should apply FirewallMode: askPine / silentAllow / silentDeny).
    public static func evaluate(
        process: ProcessIdentity,
        remoteIP: String,
        remoteHostname: String?,
        remotePort: UInt16,
        networkProtocol: String,
        rules: [FirewallRule],
        config: SnatchConfig,
        activeControlPlane: ControlPlaneIdentity? = nil,
        now: Date = Date()
    ) -> RuleEvaluationResult? {
        evaluate(
            process: process,
            remoteIP: remoteIP,
            remoteHostname: remoteHostname,
            remotePort: remotePort,
            networkProtocol: networkProtocol,
            compiledRules: CompiledRuleTable(rules: rules),
            config: config,
            activeControlPlane: activeControlPlane,
            now: now
        )
    }

    /// Hot-path overload using a pre-indexed `CompiledRuleTable` so each flow checks only
    /// candidate rules matching its process instead of scanning the entire rule table.
    public static func evaluate(
        process: ProcessIdentity,
        remoteIP: String,
        remoteHostname: String?,
        remotePort: UInt16,
        networkProtocol: String,
        compiledRules: CompiledRuleTable,
        config: SnatchConfig,
        activeControlPlane: ControlPlaneIdentity? = nil,
        now: Date = Date()
    ) -> RuleEvaluationResult? {
        // 0. Always fast-path allow loopback, Snatch itself, and Pine's control plane to prevent deadlock.
        if isLoopbackIP(remoteIP) {
            return RuleEvaluationResult(action: .allow, reason: "loopback_fastpath")
        }
        if let signingID = process.signingID,
           (signingID == SharedConstants.appBundleID || signingID == SharedConstants.extensionBundleID),
           process.teamID == SharedConstants.teamID {
            return RuleEvaluationResult(action: .allow, reason: "snatch_self")
        }
        if isPineControlPlaneProcess(process, activeControlPlane: activeControlPlane) {
            return RuleEvaluationResult(action: .allow, reason: "pine_control_plane")
        }

        // 1. UI-only global bypass mode.
        if config.mode == .allowAll {
            return RuleEvaluationResult(action: .allow, reason: "mode_allow_all")
        }

        // 2. Match against pre-indexed active, non-expired rules.
        // Rank by specificity; immutable rules take precedence, and on equal specificity deny beats allow.
        if let bestRule = compiledRules.bestMatchingRule(
            process: process,
            remoteIP: remoteIP,
            remoteHostname: remoteHostname,
            remotePort: remotePort,
            networkProtocol: networkProtocol,
            now: now
        ) {
            let reason = bestRule.reason ?? "rule:\(bestRule.id.uuidString.prefix(8))"
            return RuleEvaluationResult(action: bestRule.action, matchedRule: bestRule, reason: reason)
        }

        // 3. Optional baseline: allow Apple platform binaries unless explicitly denied above.
        // Exclude system shells/script interpreters (curl, bash, python3, osascript, ...)
        // and binaries executed from suspicious user-writable locations (/tmp, Downloads, ...)
        // so Smart Guard still pauses & asks on them, while letting routine Apple system
        // daemons (including UDP / non-standard-port daemons like APNs, FaceTime, iCloud)
        // stay on the 0ms fast path.
        if config.allowApplePlatformBinaries
            && process.isPlatformBinary
            && process.teamID == nil
            && !isScriptOrShell(process)
            && !isSuspiciousExecutionPath(process.path) {
            return RuleEvaluationResult(action: .allow, reason: "apple_platform_binary")
        }

        return nil
    }

    /// Validates a rule submitted over MCP before inserting it.
    public static func validateMCPRule(_ rule: FirewallRule) throws {
        if rule.immutable {
            throw GuardrailError.immutableRuleProtected
        }
        if rule.action == .allow && rule.process.isAnyProcess && rule.host.isAnyHost {
            throw GuardrailError.wildcardAllowAllForbidden
        }
        if let cidr = rule.host.cidr, parseIPv4CIDR(cidr) == nil {
            throw GuardrailError.invalidCIDR(cidr)
        }
    }

    public static func validateMCPModeChange(_ mode: FirewallMode) throws {
        // silent_allow is bypass-equivalent (every unknown flow allowed; only
        // explicit deny rules still bite), so both bypass
        // modes are local-UI-only. silent_deny (incident lockdown) and the
        // interactive modes remain MCP-switchable.
        if mode == .allowAll || mode == .silentAllow {
            throw GuardrailError.mcpModeForbidden(mode)
        }
    }

    // MARK: - Domain & DNS Matching

    public static func isDomainBlocked(_ domain: String, blocklist: [String]) -> Bool {
        let normalized = normalizeDomain(domain)
        guard !normalized.isEmpty else { return false }
        for pattern in blocklist {
            if matchesDomainPattern(pattern, host: normalized) {
                return true
            }
        }
        return false
    }

    public static func isLocalBypassDomain(_ domain: String, bypassSuffixes: [String]) -> Bool {
        let normalized = normalizeDomain(domain)
        guard !normalized.isEmpty else { return false }
        // Single-label hostnames (e.g. "router", "nas") stay on local resolver
        if !normalized.contains(".") { return true }
        for suffix in bypassSuffixes {
            let cleanSuffix = normalizeDomain(suffix)
            if normalized == cleanSuffix || normalized.hasSuffix(".\(cleanSuffix)") {
                return true
            }
        }
        return false
    }

    public static func matchesDomainPattern(_ pattern: String, host: String) -> Bool {
        let p = normalizeDomain(pattern)
        let h = normalizeDomain(host)
        guard !p.isEmpty, !h.isEmpty else { return false }
        if p == "*" { return true }
        if p.hasPrefix("*.") {
            let base = String(p.dropFirst(2))
            return h == base || h.hasSuffix(".\(base)")
        }
        return h == p
    }

    /// Two-label public suffixes whose registrable domain is three labels deep
    /// (e.g. `example.co.uk` under `co.uk`), plus well-known private-app suffixes
    /// where each registrable name can be registered by anyone (`foo.github.io`).
    /// This is a curated subset of the Public Suffix List, not the full PSL: the
    /// invariant it guarantees is that we never emit `*.<public suffix>` itself.
    private static let twoLabelPublicSuffixes: Set<String> = [
        // ccTLD second-level registrations
        "co.uk", "org.uk", "ac.uk", "gov.uk", "sch.uk", "me.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "org.nz", "net.nz", "ac.nz",
        "com.br", "org.br", "net.br",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "co.jp", "or.jp", "ne.jp", "ac.jp",
        "co.kr", "or.kr", "ac.kr",
        "com.tw", "org.tw", "com.hk", "org.hk",
        "co.in", "com.in", "org.in", "ac.in",
        "com.mx", "com.ar", "com.sg", "com.my", "co.id", "or.id",
        "com.ph", "com.vn", "com.pl", "com.tr", "com.ua", "net.ua",
        "co.za", "org.za", "ac.za", "com.eg", "com.ng", "com.pk", "com.bd",
        // anyone-can-register private suffixes
        "github.io", "gitlab.io", "bitbucket.io",
        "herokuapp.com", "vercel.app", "netlify.app", "pages.dev",
        "web.app", "firebaseapp.com", "appspot.com",
        "azurewebsites.net", "cloudfront.net",
    ]

    /// Three-label public suffixes whose registrable domain is four labels deep
    /// (e.g. `mybucket.s3.amazonaws.com` under `s3.amazonaws.com`).
    private static let threeLabelPublicSuffixes: Set<String> = [
        "s3.amazonaws.com",
    ]

    /// Number of trailing labels that form the registrable domain for `parts`:
    /// 4 for known three-label public suffixes, 3 for known two-label public
    /// suffixes, else 2.
    private static func registrableLabelCount(_ parts: [Substring]) -> Int {
        guard parts.count >= 2 else { return parts.count }
        if parts.count >= 3 {
            let lastThree = "\(parts[parts.count - 3]).\(parts[parts.count - 2]).\(parts[parts.count - 1])"
            if threeLabelPublicSuffixes.contains(lastThree) {
                return 4
            }
        }
        let lastTwo = "\(parts[parts.count - 2]).\(parts[parts.count - 1])"
        return twoLabelPublicSuffixes.contains(lastTwo) ? 3 : 2
    }

    /// The registrable domain of a hostname, suffix-aware:
    /// "api.example.co.uk" -> "example.co.uk", "a.b.c.example.com" -> "example.com".
    /// Returns the input unchanged when it has fewer labels than that, or when it
    /// *is* itself a known public suffix (e.g. "github.io", "co.uk", "s3.amazonaws.com").
    public static func registrableDomainName(for hostname: String) -> String {
        let clean = normalizeDomain(hostname)
        let parts = clean.split(separator: ".")
        guard parts.count >= 2 else { return clean }
        let count = registrableLabelCount(parts)
        guard parts.count > count else { return clean }
        return parts.suffix(count).joined(separator: ".")
    }

    /// Converts a hostname like "api.sub.anthropic.com" into "*.anthropic.com" for domain_wildcard decisions.
    /// Suffix-aware, so it never produces "*.co.uk", "*.github.io", or "*.s3.amazonaws.com":
    /// when the input is at (or above) its registrable domain the wildcard is built from
    /// that domain, and a bare public suffix is returned unwildcarded.
    public static func wildcardDomain(for hostname: String) -> String {
        let clean = normalizeDomain(hostname)
        let parts = clean.split(separator: ".")
        guard parts.count >= 2 else { return clean }
        let count = registrableLabelCount(parts)
        guard parts.count >= count else { return clean }
        let registrable = parts.suffix(count).joined(separator: ".")
        return "*.\(registrable)"
    }

    // MARK: - Private Matchers

    fileprivate static func matchesProcess(_ matcher: ProcessMatcher, identity: ProcessIdentity) -> Bool {
        if let signingID = matcher.signingID {
            guard identity.signingID == signingID else { return false }
        }
        if let teamID = matcher.teamID {
            guard identity.teamID == teamID else { return false }
        }
        if let path = matcher.path {
            guard identity.path == path else { return false }
        }
        if let prefix = matcher.pathPrefix {
            guard identity.path.hasPrefix(prefix) else { return false }
        }
        if let platformOnly = matcher.platformBinaryOnly, platformOnly {
            guard identity.isPlatformBinary else { return false }
        }
        return true
    }

    fileprivate static func specificityScore(for rule: FirewallRule) -> Int {
        var score = 0
        if rule.immutable { score += 10_000 }
        if rule.process.signingID != nil { score += 400 }
        if rule.process.path != nil { score += 350 }
        if rule.process.pathPrefix != nil { score += 200 }
        if rule.process.teamID != nil { score += 150 }
        if rule.process.platformBinaryOnly == true { score += 50 }

        if let domain = rule.host.domain {
            score += domain.hasPrefix("*.") ? 200 : 400
        }
        if rule.host.ip != nil { score += 380 }
        if rule.host.cidr != nil { score += 180 }
        if rule.host.port != nil { score += 80 }
        if let proto = rule.host.networkProtocol, proto.lowercased() != "any" { score += 20 }
        return score
    }

    private static let pineAppPathPrefix = "/Applications/Pine.app/"

    /// Anti-deadlock identity for Pine's control plane.
    ///
    /// Deliberately NOT based on command-line substrings or parent-path substrings:
    /// argv is attacker-controlled (`exec -a '…/.pine/pine.js' /tmp/evil` must not
    /// earn a blanket allow) and any user-level process can place a binary under
    /// `~/.pine/`. Only kernel-derived identities qualify:
    ///   1. the connecting binary itself lives inside /Applications/Pine.app/,
    ///   2. its *responsible* process (sourceProcessAuditToken, resolved by the
    ///      kernel to the app that launched it) is /Applications/Pine.app/, or
    ///   3. it matches an active, Bearer-authenticated Pine client connected to
    ///      Snatch's localhost SSE server (`activeControlPlane`: exact peer PID,
    ///      direct child of that PID, or its kernel-resolved enclosing `Pine.app/`
    ///      bundle — covering dev builds and CLI daemons without path spoofing).
    public static func isPineControlPlaneProcess(
        _ process: ProcessIdentity,
        activeControlPlane: ControlPlaneIdentity? = nil
    ) -> Bool {
        if process.path.hasPrefix(pineAppPathPrefix) {
            return true
        }
        if let responsible = process.responsiblePath, responsible.hasPrefix(pineAppPathPrefix) {
            return true
        }
        if let active = activeControlPlane, !active.isEmpty {
            if process.pid > 0 && active.pids.contains(process.pid) {
                return true
            }
            if let parentPID = process.parentPID, parentPID > 0, active.pids.contains(parentPID) {
                return true
            }
            for prefix in active.appPrefixes where prefix.lowercased().hasSuffix("/pine.app/") {
                if process.path.hasPrefix(prefix) {
                    return true
                }
                if let responsible = process.responsiblePath, responsible.hasPrefix(prefix) {
                    return true
                }
            }
        }
        return false
    }

    /// True for shells, script interpreters, and raw transfer CLIs. Shared by the
    /// Smart Guard classifier and the platform-binary fast path so the two cannot drift.
    private static func isScriptOrShell(_ process: ProcessIdentity) -> Bool {
        let nameLower = process.name.lowercased()
        return scriptOrShellBinaries.contains(nameLower) || nameLower.hasPrefix("python3.")
    }

    /// True for binaries executed from user-writable staging/drop locations.
    /// Shared by the Smart Guard classifier and the platform-binary fast path.
    private static func isSuspiciousExecutionPath(_ path: String) -> Bool {
        let pathLower = path.lowercased()
        return pathLower.hasPrefix("/tmp/")
            || pathLower.hasPrefix("/private/tmp/")
            || pathLower.hasPrefix("/var/tmp/")
            || pathLower.contains("/downloads/")
            || pathLower.contains("/desktop/")
            || pathLower.contains("/.cache/")
            || pathLower.contains("/.local/")
    }

    /// Returns true when any active, non-expired deny rule matching `process`
    /// constrains a domain. Used by the filter to avoid short-circuiting a broad
    /// allow before TLS SNI / HTTP Host peeking can reveal a denied domain.
    public static func hasApplicableDomainDenyRule(
        process: ProcessIdentity,
        rules: [FirewallRule],
        now: Date = Date()
    ) -> Bool {
        for rule in rules {
            guard rule.enabled, !rule.isExpired(at: now), rule.action == .deny else { continue }
            guard let domain = rule.host.domain, !domain.isEmpty else { continue }
            if matchesProcess(rule.process, identity: process) {
                return true
            }
        }
        return false
    }

    // MARK: - Smart Guard Risk Classifier (Tier 1 / Tier 2 / Tier 3)

    private static let scriptOrShellBinaries: Set<String> = [
        "sh", "bash", "zsh", "dash", "fish", "csh", "tcsh",
        "osascript", "python", "python3", "perl", "ruby", "php",
        "curl", "wget", "nc", "ncat", "socat", "telnet", "ftp", "tftp",
        "node", "bun", "deno", "expect", "lua", "tclsh"
    ]

    private static let standardWebAndMailPorts: Set<UInt16> = [
        53, 80, 123, 443, 465, 587, 853, 993, 995, 5223, 5228, 8080, 8443
    ]

    /// Whether the filter must peek at the first outbound chunk (TLS SNI / HTTP Host)
    /// before evaluating rules for a new TCP flow.
    ///
    /// A hostname from the shared DNS cache is *attribution*, not proof: many names
    /// share one CDN IP and the cache keeps only the last resolver, so evaluating
    /// allow/deny rules against the cached name would let co-hosted domains ride
    /// each other's rules. Cached attributions therefore still peek (SNI wins in
    /// handleOutboundData; the cache remains only a fallback). A hostname supplied
    /// by the flow itself (remoteHostname) names the endpoint the app asked the
    /// system to connect to and needs no peek. UDP has no ClientHello to peek.
    public static func needsHostnamePeek(knownHostname: String?, hostnameSource: String?, isTCP: Bool) -> Bool {
        guard isTCP else { return false }
        return knownHostname == nil || hostnameSource == "dns_cache"
    }

    /// Returns a non-nil risk reason when a flow should pause & ask Pine in `smart_guard` mode.
    /// Returns nil for routine signed apps / VPN extensions / LAN traffic (Tier 2 silent-allow + async audit).
    public static func smartGuardSuspicionReason(
        process: ProcessIdentity,
        remoteIP: String,
        remoteHostname: String?,
        remotePort: UInt16
    ) -> String? {
        // Private / LAN / Tailscale CGNAT / link-local traffic is Tier 2 (never pauses)
        if isPrivateOrLocalIP(remoteIP) {
            return nil
        }

        let pathLower = process.path.lowercased()

        // 1. Suspicious execution directory (/tmp, Downloads, Desktop, hidden dot-folders)
        if isSuspiciousExecutionPath(process.path) {
            return "suspicious_path"
        }

        // 2. Shell, script interpreter, or raw transfer CLI (unless matched by an explicit rule)
        if isScriptOrShell(process) {
            return "script_or_shell"
        }

        // 3. Unsigned or ad-hoc signed binary making outbound internet connections
        if process.isAdHocSigned || process.signingID == nil || process.signingID?.isEmpty == true {
            return "unsigned_or_adhoc"
        }

        // 4. Signed VPN / Network System Extensions (.appex / .systemextension) with valid Team ID stay Tier 2
        if process.teamID != nil,
           (pathLower.contains(".appex/") || pathLower.contains(".systemextension/")) {
            return nil
        }

        // 5. Raw IP (no DNS / no SNI / no HTTP Host) on a non-standard port
        if (remoteHostname == nil || remoteHostname?.isEmpty == true)
            && !standardWebAndMailPorts.contains(remotePort) {
            return "raw_ip_unusual_port"
        }

        // 6. Signed binary running outside standard macOS install locations
        let inTrustedLocation = process.path.hasPrefix("/Applications/")
            || process.path.hasPrefix("/System/")
            || process.path.hasPrefix("/Library/")
            || process.path.hasPrefix("/usr/")
            || process.path.hasPrefix("/bin/")
            || process.path.hasPrefix("/sbin/")
            || process.path.hasPrefix("/opt/homebrew/")
        if !inTrustedLocation {
            return "untrusted_install_location"
        }

        // Routine signed app on standard traffic -> Tier 2 (allow immediately + async audit digest)
        return nil
    }

    private static let privateIPv4CIDRs: [(UInt32, UInt32)] = [
        (0x0A00_0000, 0xFF00_0000), // 10.0.0.0/8
        (0xAC10_0000, 0xFFF0_0000), // 172.16.0.0/12
        (0xC0A8_0000, 0xFFFF_0000), // 192.168.0.0/16
        (0xA9FE_0000, 0xFFFF_0000), // 169.254.0.0/16
        (0x6440_0000, 0xFFC0_0000), // 100.64.0.0/10 (Tailscale / CGNAT)
        (0xE000_0000, 0xF000_0000), // 224.0.0.0/4 (Multicast)
        (0xFFFF_FFFF, 0xFFFF_FFFF)  // 255.255.255.255/32
    ]

    public static func isPrivateOrLocalIP(_ ip: String) -> Bool {
        if isLoopbackIP(ip) { return true }
        if let addr = parseIPv4(ip) {
            for (network, mask) in privateIPv4CIDRs where (addr & mask) == network {
                return true
            }
            return false
        }
        let lower = ip.lowercased()
        if lower.hasPrefix("fe80:") || lower.hasPrefix("fc") || lower.hasPrefix("fd") || lower.hasPrefix("ff") {
            return true
        }
        return false
    }

    /// Returns a coarse registrable base domain (e.g. "edge.api.slack.com" -> "slack.com") for deduplicating async audit notices.
    /// Suffix-aware: "edge.api.example.co.uk" -> "example.co.uk", never "co.uk".
    public static func registrableDomain(for hostname: String) -> String {
        registrableDomainName(for: hostname)
    }

    public static func isLoopbackIP(_ ip: String) -> Bool {
        ip == "127.0.0.1" || ip == "::1" || ip.hasPrefix("127.") || ip == "::ffff:127.0.0.1"
    }

    /// Returns true when the target DNS resolver IP is loopback or Tailscale MagicDNS
    /// (`100.100.100.100` / `fd7a:115c:a1e0::53`). Queries sent explicitly to these
    /// resolvers should be forwarded locally (after blocklist checks) rather than
    /// hijacked to public DoH/DoT upstreams.
    public static func isLocalOrTailscaleDNSResolverIP(_ ip: String) -> Bool {
        let lower = ip.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if isLoopbackIP(lower) { return true }
        return lower == "100.100.100.100"
            || lower == "::ffff:100.100.100.100"
            || lower == "fd7a:115c:a1e0::53"
    }

    public static func normalizeDomain(_ domain: String) -> String {
        domain.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            .lowercased()
    }

    public static func ipMatchesCIDR(_ ip: String, cidr: String) -> Bool {
        guard let (network, mask) = parseIPv4CIDR(cidr),
              let addr = parseIPv4(ip) else {
            return false
        }
        return (addr & mask) == (network & mask)
    }

    public static func parseIPv4CIDR(_ cidr: String) -> (UInt32, UInt32)? {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2,
              let ip = parseIPv4(String(parts[0])),
              let prefixLen = Int(parts[1]),
              prefixLen >= 0 && prefixLen <= 32 else {
            return nil
        }
        let mask: UInt32 = prefixLen == 0 ? 0 : (~UInt32(0) << UInt32(32 - prefixLen))
        return (ip, mask)
    }

    fileprivate static func parseIPv4(_ ip: String) -> UInt32? {
        var addr = in_addr()
        guard inet_pton(AF_INET, ip, &addr) == 1 else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    /// Evaluates whether a DNS domain should be blocked, taking allowlist overrides,
    /// manual blocklist patterns, and the fast O(labels) subscribed blocklist index into account.
    /// Returns nil if allowed, or the blocking source ("blocklist" / "subscription_blocklist").
    public static func dnsBlockReason(
        domain: String,
        manualBlocklist: [String],
        allowlist: [String],
        subscribedIndex: DomainBlocklistIndex
    ) -> String? {
        if !allowlist.isEmpty && isDomainBlocked(domain, blocklist: allowlist) {
            return nil
        }
        if !manualBlocklist.isEmpty && isDomainBlocked(domain, blocklist: manualBlocklist) {
            return "blocklist"
        }
        if !subscribedIndex.isEmpty && subscribedIndex.contains(domain) {
            return "subscription_blocklist"
        }
        return nil
    }
}

/// Pre-indexed rule table built once when rules update so per-flow evaluation
/// avoids O(N) scans, repeated domain lowercasing, and repeated CIDR parsing.
public struct CompiledRuleTable: Sendable {
    private enum CompiledDomainPattern: Sendable {
        case none
        case empty
        case any
        case exact(String)
        case wildcard(base: String, dotSuffix: String)

        init(_ raw: String?) {
            guard let raw else {
                self = .none
                return
            }
            let p = RuleEngine.normalizeDomain(raw)
            if p.isEmpty {
                self = .empty
            } else if p == "*" {
                self = .any
            } else if p.hasPrefix("*.") {
                let base = String(p.dropFirst(2))
                self = base.isEmpty ? .empty : .wildcard(base: base, dotSuffix: ".\(base)")
            } else {
                self = .exact(p)
            }
        }

        func matches(normalizedHost: String?) -> Bool {
            switch self {
            case .none:
                return true
            case .empty:
                return false
            case .any:
                guard let normalizedHost, !normalizedHost.isEmpty else { return false }
                return true
            case .exact(let expected):
                return normalizedHost == expected
            case .wildcard(let base, let dotSuffix):
                guard let normalizedHost, !normalizedHost.isEmpty else { return false }
                return normalizedHost == base || normalizedHost.hasSuffix(dotSuffix)
            }
        }
    }

    private struct CompiledRule: Sendable {
        let rule: FirewallRule
        let score: Int
        let normalizedProto: String?
        let domainPattern: CompiledDomainPattern
        let hasCIDR: Bool
        let parsedCIDR: (UInt32, UInt32)?

        init(_ rule: FirewallRule) {
            self.rule = rule
            self.score = RuleEngine.specificityScore(for: rule)
            if let proto = rule.host.networkProtocol?.lowercased(), proto != "any" {
                self.normalizedProto = proto
            } else {
                self.normalizedProto = nil
            }
            self.domainPattern = CompiledDomainPattern(rule.host.domain)
            if let cidr = rule.host.cidr {
                self.hasCIDR = true
                if let (network, mask) = RuleEngine.parseIPv4CIDR(cidr) {
                    self.parsedCIDR = (network & mask, mask)
                } else {
                    self.parsedCIDR = nil
                }
            } else {
                self.hasCIDR = false
                self.parsedCIDR = nil
            }
        }
    }

    private struct Buckets: Sendable {
        var bySigningID: [String: [CompiledRule]] = [:]
        var byPath: [String: [CompiledRule]] = [:]
        var byTeamID: [String: [CompiledRule]] = [:]
        var fallback: [CompiledRule] = []

        mutating func insert(_ compiled: CompiledRule) {
            let p = compiled.rule.process
            if let sig = p.signingID {
                bySigningID[sig, default: []].append(compiled)
            } else if let path = p.path {
                byPath[path, default: []].append(compiled)
            } else if let team = p.teamID {
                byTeamID[team, default: []].append(compiled)
            } else {
                fallback.append(compiled)
            }
        }

        func forEachCandidate(for process: ProcessIdentity, _ body: (CompiledRule) -> Void) {
            if let sig = process.signingID, let bucket = bySigningID[sig] {
                for item in bucket { body(item) }
            }
            if let bucket = byPath[process.path] {
                for item in bucket { body(item) }
            }
            if let team = process.teamID, let bucket = byTeamID[team] {
                for item in bucket { body(item) }
            }
            for item in fallback { body(item) }
        }

        func anyMatches(for process: ProcessIdentity, now: Date) -> Bool {
            if let sig = process.signingID, let bucket = bySigningID[sig] {
                for item in bucket where !item.rule.isExpired(at: now) && RuleEngine.matchesProcess(item.rule.process, identity: process) {
                    return true
                }
            }
            if let bucket = byPath[process.path] {
                for item in bucket where !item.rule.isExpired(at: now) && RuleEngine.matchesProcess(item.rule.process, identity: process) {
                    return true
                }
            }
            if let team = process.teamID, let bucket = byTeamID[team] {
                for item in bucket where !item.rule.isExpired(at: now) && RuleEngine.matchesProcess(item.rule.process, identity: process) {
                    return true
                }
            }
            for item in fallback where !item.rule.isExpired(at: now) && RuleEngine.matchesProcess(item.rule.process, identity: process) {
                return true
            }
            return false
        }
    }

    private let allBuckets: Buckets
    private let domainRuleBuckets: Buckets
    private let domainDenyBuckets: Buckets
    public let count: Int

    public init(rules: [FirewallRule] = []) {
        var all = Buckets()
        var domainAll = Buckets()
        var domainDeny = Buckets()
        var enabledCount = 0

        for rule in rules where rule.enabled {
            enabledCount += 1
            let compiled = CompiledRule(rule)
            all.insert(compiled)
            if let domain = rule.host.domain, !domain.isEmpty {
                domainAll.insert(compiled)
                if rule.action == .deny {
                    domainDeny.insert(compiled)
                }
            }
        }

        self.allBuckets = all
        self.domainRuleBuckets = domainAll
        self.domainDenyBuckets = domainDeny
        self.count = enabledCount
    }

    public func hasApplicableDomainDenyRule(process: ProcessIdentity, now: Date = Date()) -> Bool {
        domainDenyBuckets.anyMatches(for: process, now: now)
    }

    public func hasApplicableDomainRule(process: ProcessIdentity, now: Date = Date()) -> Bool {
        domainRuleBuckets.anyMatches(for: process, now: now)
    }

    fileprivate func bestMatchingRule(
        process: ProcessIdentity,
        remoteIP: String,
        remoteHostname: String?,
        remotePort: UInt16,
        networkProtocol: String,
        now: Date
    ) -> FirewallRule? {
        let normalizedHost = remoteHostname.map(RuleEngine.normalizeDomain)
        let protoLower = networkProtocol.lowercased()
        var parsedRemoteIPv4: UInt32?? = nil // lazy parse at most once

        var bestRule: FirewallRule?
        var bestScore = -1

        allBuckets.forEachCandidate(for: process) { compiled in
            let rule = compiled.rule
            // Quick score pruning before deeper checks when strictly worse.
            if compiled.score < bestScore { return }
            guard !rule.isExpired(at: now) else { return }
            guard RuleEngine.matchesProcess(rule.process, identity: process) else { return }

            // Host checks
            if let expectedProto = compiled.normalizedProto, expectedProto != protoLower {
                return
            }
            if let expectedPort = rule.host.port, expectedPort != remotePort {
                return
            }
            if !compiled.domainPattern.matches(normalizedHost: normalizedHost) {
                return
            }
            if let expectedIP = rule.host.ip, expectedIP != remoteIP {
                return
            }
            if compiled.hasCIDR {
                guard let (network, mask) = compiled.parsedCIDR else { return }
                let ipVal: UInt32?
                if let cached = parsedRemoteIPv4 {
                    ipVal = cached
                } else {
                    let v = RuleEngine.parseIPv4(remoteIP)
                    parsedRemoteIPv4 = .some(v)
                    ipVal = v
                }
                guard let addr = ipVal, (addr & mask) == network else { return }
            }

            if compiled.score > bestScore {
                bestScore = compiled.score
                bestRule = rule
            } else if compiled.score == bestScore, let existing = bestRule {
                if rule.immutable && !existing.immutable {
                    bestRule = rule
                } else if rule.immutable == existing.immutable && rule.action == .deny && existing.action == .allow {
                    bestRule = rule
                }
            }
        }

        return bestRule
    }
}

/// High-speed O(labels) suffix-matching DNS blocklist backed by a HashSet.
/// Supports parsing plain domain lists, wildcard lists (`*.example.com`),
/// hosts files (`0.0.0.0 example.com`), and AdBlock (`||example.com^`) syntax.
public struct DomainBlocklistIndex: Sendable {
    private var domains: Set<String>

    public init(domains: Set<String> = []) {
        self.domains = domains
    }

    public var count: Int { domains.count }
    public var isEmpty: Bool { domains.isEmpty }

    /// Returns true if `domain` or any parent label suffix is present in the index.
    public func contains(_ domain: String) -> Bool {
        guard !domains.isEmpty else { return false }
        let clean = RuleEngine.normalizeDomain(domain)
        guard !clean.isEmpty else { return false }
        if domains.contains(clean) {
            return true
        }
        var slice = clean[...]
        while let dot = slice.firstIndex(of: ".") {
            slice = slice[slice.index(after: dot)...]
            if slice.isEmpty { break }
            if domains.contains(String(slice)) {
                return true
            }
        }
        return false
    }

    /// Parses a newline-delimited UTF-8 blocklist payload (already normalized or raw).
    public static func fromUTF8Data(_ data: Data) -> DomainBlocklistIndex {
        guard let text = String(data: data, encoding: .utf8) else {
            return DomainBlocklistIndex()
        }
        return DomainBlocklistIndex(domains: parseDomains(from: text))
    }

    /// Parses domains from plain domain lists, `*.domain`, hosts files, or AdBlock `||domain^` lists.
    public static func parseDomains(from text: String) -> Set<String> {
        var result = Set<String>()
        result.reserveCapacity(min(text.utf8.count / 20, 300_000))

        text.enumerateLines { rawLine, _ in
            var line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("!") || line.hasPrefix("[") || line.hasPrefix("@@") {
                return
            }

            // Strip inline comments
            if let hashIdx = line.firstIndex(of: "#") {
                line = String(line[..<hashIdx]).trimmingCharacters(in: .whitespaces)
            }
            if line.isEmpty { return }

            // AdBlock format: ||example.com^ or ||example.com^$third-party
            if line.hasPrefix("||") {
                var rest = line.dropFirst(2)
                if let caret = rest.firstIndex(of: "^") {
                    rest = rest[..<caret]
                } else if let dollar = rest.firstIndex(of: "$") {
                    rest = rest[..<dollar]
                }
                line = String(rest)
            } else {
                // Hosts format: "0.0.0.0 ads.example.com" or "127.0.0.1 ads.example.com"
                let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
                if parts.count >= 2,
                   parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1" || parts[0] == "::" || parts[0] == "::1" {
                    line = String(parts[1])
                } else if parts.count > 1 {
                    // Ignore unrecognized multi-column directives
                    return
                }
            }

            if line.hasPrefix("*.") {
                line = String(line.dropFirst(2))
            }

            let normalized = RuleEngine.normalizeDomain(line)
            guard isValidBlocklistDomain(normalized) else { return }
            result.insert(normalized)
        }
        return result
    }

    private static func isValidBlocklistDomain(_ domain: String) -> Bool {
        guard domain.count >= 3, domain.count <= 253, domain.contains(".") else { return false }
        if domain == "localhost" || domain.hasSuffix(".local") || domain.hasSuffix(".localhost") || domain == "broadcasthost" {
            return false
        }
        for scalar in domain.unicodeScalars {
            let v = scalar.value
            let ok = (v >= 97 && v <= 122) // a-z
                || (v >= 48 && v <= 57)    // 0-9
                || v == 45                 // -
                || v == 46                 // .
                || v == 95                 // _
            if !ok { return false }
        }
        return !domain.contains("..")
    }
}

/// Circuit breaker for Pine's SSE decision agent in `smart_guard` / `ask_pine` modes.
///
/// Even when Pine's SSE socket stays open, the agent behind it can be dead (expired OAuth
/// token, hung model, stalled turn). Without a breaker, every suspicious flow (including
/// DNS queries) pauses for 8–25s and times out in an endless loop.
///
/// After `failureThreshold` consecutive paused-flow timeouts with zero agent decisions,
/// the breaker opens for `baseCooldownSeconds` (exponentially backing off up to
/// `maxCooldownSeconds` on repeated silent probes). While open, pausing is bypassed
/// (failing open with warning logs) so the Mac stays usable. Any real decision from the
/// agent immediately closes the breaker and resets backoff.
public struct AgentHealthCircuitBreaker: Sendable, Equatable {
    public let failureThreshold: Int
    public let baseCooldownSeconds: TimeInterval
    public let maxCooldownSeconds: TimeInterval

    public private(set) var consecutiveTimeouts: Int = 0
    public private(set) var tripCount: Int = 0
    public private(set) var openUntil: Date?

    public init(
        failureThreshold: Int = 2,
        baseCooldownSeconds: TimeInterval = 60,
        maxCooldownSeconds: TimeInterval = 300
    ) {
        self.failureThreshold = max(1, failureThreshold)
        self.baseCooldownSeconds = max(1, baseCooldownSeconds)
        self.maxCooldownSeconds = max(baseCooldownSeconds, maxCooldownSeconds)
    }

    public func isOpen(at now: Date = Date()) -> Bool {
        guard let openUntil else { return false }
        return now < openUntil
    }

    /// Records a paused-flow timeout. Returns true when this timeout opens (or re-opens) the breaker.
    @discardableResult
    public mutating func recordTimeout(at now: Date = Date()) -> Bool {
        consecutiveTimeouts += 1
        // After an initial trip, a single timed-out probe after cooldown re-opens immediately with backoff.
        let threshold = tripCount > 0 ? 1 : failureThreshold
        guard consecutiveTimeouts >= threshold else { return false }
        let cooldown = min(baseCooldownSeconds * pow(2.0, Double(tripCount)), maxCooldownSeconds)
        tripCount += 1
        consecutiveTimeouts = 0
        openUntil = now.addingTimeInterval(cooldown)
        return true
    }

    /// Records a real decision (or rule update) from the agent, immediately closing the breaker.
    public mutating func recordAgentResponse() {
        consecutiveTimeouts = 0
        tripCount = 0
        openUntil = nil
    }

    /// Resets state (e.g. when the SSE agent disconnects or reconnects cleanly).
    public mutating func reset() {
        consecutiveTimeouts = 0
        tripCount = 0
        openUntil = nil
    }
}
