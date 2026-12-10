import Foundation

public enum FirewallMode: String, Codable, CaseIterable, Sendable {
    /// 3-tier mode: fast-path known/Apple/LAN, silent-allow + async audit for signed apps, pause & ask Pine only for suspicious flows.
    case smartGuard = "smart_guard"
    /// 3-tier standalone mode (no Pine required): same Smart Guard classifier, but hands suspicious flows down to a floating Little Snitch–style user alert.
    case askUser = "ask_user"
    case askPine = "ask_pine"
    case silentAllow = "silent_allow"
    case silentDeny = "silent_deny"
    /// Local UI-only emergency bypass; MCP clients cannot activate this mode.
    case allowAll = "allow_all"

    public var displayName: String {
        switch self {
        case .smartGuard: return "Smart Guard"
        case .askUser: return "Ask Me"
        case .askPine: return "Ask Pine (All)"
        case .silentAllow: return "Silent Allow"
        case .silentDeny: return "Silent Deny"
        case .allowAll: return "Bypass (Allow All)"
        }
    }
}

public enum TimeoutFallback: String, Codable, CaseIterable, Sendable {
    case deny
    case allow
}

public enum RuleAction: String, Codable, CaseIterable, Sendable {
    case allow
    case deny
}

public enum RulePersistence: String, Codable, CaseIterable, Sendable {
    case once
    case session
    case permanent
}

public enum HostScope: String, Codable, CaseIterable, Sendable {
    case exact
    case domainWildcard = "domain_wildcard"
    case anyHost = "any_host"
}

public enum PortScope: String, Codable, CaseIterable, Sendable {
    case exact
    case any
}

public enum DNSUpstreamMode: String, Codable, CaseIterable, Sendable {
    case doh
    case dot
    case system
}

/// Kernel-verified identity of an active, Bearer-authenticated Pine client
/// connected to Snatch's localhost MCP/SSE server.
public struct ControlPlaneIdentity: Codable, Equatable, Sendable {
    /// PIDs of currently connected authenticated Pine client processes (e.g. Pine's daemon).
    public var pids: [Int32]
    /// Enclosing `Pine.app/` bundle prefixes of those authenticated clients (e.g. dev builds).
    public var appPrefixes: [String]

    public init(pids: [Int32] = [], appPrefixes: [String] = []) {
        self.pids = pids
        self.appPrefixes = appPrefixes
    }

    public var isEmpty: Bool { pids.isEmpty && appPrefixes.isEmpty }
}

public struct ProcessIdentity: Codable, Equatable, Hashable, Sendable {
    public var pid: Int32
    public var path: String
    public var name: String
    public var bundleID: String?
    public var signingID: String?
    public var teamID: String?
    public var isPlatformBinary: Bool
    public var isAdHocSigned: Bool
    public var parentPID: Int32?
    public var parentPath: String?
    public var parentName: String?
    public var responsiblePath: String?
    public var commandLine: String?

    public init(
        pid: Int32,
        path: String,
        name: String,
        bundleID: String? = nil,
        signingID: String? = nil,
        teamID: String? = nil,
        isPlatformBinary: Bool = false,
        isAdHocSigned: Bool = false,
        parentPID: Int32? = nil,
        parentPath: String? = nil,
        parentName: String? = nil,
        responsiblePath: String? = nil,
        commandLine: String? = nil
    ) {
        self.pid = pid
        self.path = path
        self.name = name
        self.bundleID = bundleID
        self.signingID = signingID
        self.teamID = teamID
        self.isPlatformBinary = isPlatformBinary
        self.isAdHocSigned = isAdHocSigned
        self.parentPID = parentPID
        self.parentPath = parentPath
        self.parentName = parentName
        self.responsiblePath = responsiblePath
        self.commandLine = commandLine
    }

    /// Stable grouping key for deduplicating concurrent pending flows and building rules.
    public var stableKey: String {
        if let signingID, !signingID.isEmpty, !isAdHocSigned {
            if let teamID, !teamID.isEmpty {
                return "sig:\(teamID):\(signingID)"
            }
            return "sig:\(signingID)"
        }
        return "path:\(path)"
    }
}

public struct ProcessMatcher: Codable, Equatable, Hashable, Sendable {
    public var signingID: String?
    public var teamID: String?
    public var path: String?
    public var pathPrefix: String?
    public var platformBinaryOnly: Bool?

    public init(
        signingID: String? = nil,
        teamID: String? = nil,
        path: String? = nil,
        pathPrefix: String? = nil,
        platformBinaryOnly: Bool? = nil
    ) {
        self.signingID = signingID
        self.teamID = teamID
        self.path = path
        self.pathPrefix = pathPrefix
        self.platformBinaryOnly = platformBinaryOnly
    }

    public var isAnyProcess: Bool {
        // `platformBinaryOnly: false` is not a constraint: matchesProcess only
        // enforces the matcher when it is true, so false == unset == any process.
        signingID == nil && teamID == nil && path == nil && pathPrefix == nil && platformBinaryOnly != true
    }
}

public struct HostMatcher: Codable, Equatable, Hashable, Sendable {
    /// Exact domain ("api.openai.com") or wildcard ("*.openai.com").
    public var domain: String?
    /// Exact IPv4 or IPv6 address.
    public var ip: String?
    /// IPv4 CIDR block, e.g. "10.0.0.0/8" or "127.0.0.0/8".
    public var cidr: String?
    public var port: UInt16?
    /// "tcp", "udp", or nil / "any".
    public var networkProtocol: String?

    public init(
        domain: String? = nil,
        ip: String? = nil,
        cidr: String? = nil,
        port: UInt16? = nil,
        networkProtocol: String? = nil
    ) {
        self.domain = domain
        self.ip = ip
        self.cidr = cidr
        self.port = port
        self.networkProtocol = networkProtocol
    }

    public var isAnyHost: Bool {
        domain == nil && ip == nil && cidr == nil && port == nil
    }
}

public struct FirewallRule: Codable, Equatable, Identifiable, Sendable {
    public var id: UUID
    public var action: RuleAction
    public var process: ProcessMatcher
    public var host: HostMatcher
    public var persistence: RulePersistence
    public var immutable: Bool
    public var enabled: Bool
    public var createdAt: Date
    public var expiresAt: Date?
    public var createdBy: String
    public var reason: String?

    public init(
        id: UUID = UUID(),
        action: RuleAction,
        process: ProcessMatcher,
        host: HostMatcher,
        persistence: RulePersistence = .permanent,
        immutable: Bool = false,
        enabled: Bool = true,
        createdAt: Date = Date(),
        expiresAt: Date? = nil,
        createdBy: String = "user",
        reason: String? = nil
    ) {
        self.id = id
        self.action = action
        self.process = process
        self.host = host
        self.persistence = persistence
        self.immutable = immutable
        self.enabled = enabled
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.createdBy = createdBy
        self.reason = reason
    }

    public func isExpired(at now: Date = Date()) -> Bool {
        if let expiresAt, expiresAt <= now {
            return true
        }
        return false
    }
}

public struct DNSBlocklistSubscription: Codable, Equatable, Identifiable, Sendable {
    public var id: String
    public var name: String
    public var url: String
    public var enabled: Bool
    public var domainCount: Int
    public var lastUpdatedAt: Date?
    public var lastError: String?

    public init(
        id: String,
        name: String,
        url: String,
        enabled: Bool = true,
        domainCount: Int = 0,
        lastUpdatedAt: Date? = nil,
        lastError: String? = nil
    ) {
        self.id = id
        self.name = name
        self.url = url
        self.enabled = enabled
        self.domainCount = domainCount
        self.lastUpdatedAt = lastUpdatedAt
        self.lastError = lastError
    }

    public static let defaultSubscriptions: [DNSBlocklistSubscription] = [
        DNSBlocklistSubscription(
            id: "hagezi-light",
            name: "HaGeZi Multi Light",
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt",
            enabled: true
        ),
        DNSBlocklistSubscription(
            id: "hagezi-tif-mini",
            name: "HaGeZi Threat Intel",
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
            enabled: true
        ),
        DNSBlocklistSubscription(
            id: "oisd-small",
            name: "OISD Small",
            url: "https://small.oisd.nl/domainswild2",
            enabled: false
        ),
        DNSBlocklistSubscription(
            id: "hagezi-pro",
            name: "HaGeZi Multi Pro",
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
            enabled: false
        )
    ]
}

public struct DNSConfig: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var upstreamMode: DNSUpstreamMode
    public var dohURL: String
    public var dotHost: String
    public var dotServerName: String
    public var dotPort: UInt16
    public var blocklist: [String]
    public var allowlist: [String]
    public var subscriptions: [DNSBlocklistSubscription]
    public var bypassLocalDomains: [String]

    public init(
        enabled: Bool = true,
        upstreamMode: DNSUpstreamMode = .doh,
        dohURL: String = "https://9.9.9.9/dns-query",
        dotHost: String = "9.9.9.9",
        dotServerName: String = "dns.quad9.net",
        dotPort: UInt16 = 853,
        blocklist: [String] = [],
        allowlist: [String] = [],
        subscriptions: [DNSBlocklistSubscription] = DNSBlocklistSubscription.defaultSubscriptions,
        bypassLocalDomains: [String] = ["local", "lan", "home.arpa", "internal", "localhost", "ts.net"]
    ) {
        self.enabled = enabled
        self.upstreamMode = upstreamMode
        self.dohURL = dohURL
        self.dotHost = dotHost
        self.dotServerName = dotServerName
        self.dotPort = dotPort
        self.blocklist = blocklist
        self.allowlist = allowlist
        self.subscriptions = subscriptions
        self.bypassLocalDomains = bypassLocalDomains
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        self.upstreamMode = try c.decodeIfPresent(DNSUpstreamMode.self, forKey: .upstreamMode) ?? .doh
        self.dohURL = try c.decodeIfPresent(String.self, forKey: .dohURL) ?? "https://9.9.9.9/dns-query"
        self.dotHost = try c.decodeIfPresent(String.self, forKey: .dotHost) ?? "9.9.9.9"
        self.dotServerName = try c.decodeIfPresent(String.self, forKey: .dotServerName) ?? "dns.quad9.net"
        self.dotPort = try c.decodeIfPresent(UInt16.self, forKey: .dotPort) ?? 853
        self.blocklist = try c.decodeIfPresent([String].self, forKey: .blocklist) ?? []
        self.allowlist = try c.decodeIfPresent([String].self, forKey: .allowlist) ?? []
        self.subscriptions = try c.decodeIfPresent([DNSBlocklistSubscription].self, forKey: .subscriptions) ?? DNSBlocklistSubscription.defaultSubscriptions
        self.bypassLocalDomains = try c.decodeIfPresent([String].self, forKey: .bypassLocalDomains) ?? ["local", "lan", "home.arpa", "internal", "localhost", "ts.net"]
    }
}

public struct SnatchConfig: Codable, Equatable, Sendable {
    public var mode: FirewallMode
    public var timeoutFallback: TimeoutFallback
    public var tcpTimeoutSeconds: Double
    public var udpTimeoutSeconds: Double
    public var allowApplePlatformBinaries: Bool
    public var dns: DNSConfig
    public var mcpPort: UInt16
    public var vpnAutoConnect: Bool
    public var vpnPreferredProfile: String?

    public init(
        mode: FirewallMode = .askUser,
        timeoutFallback: TimeoutFallback = .deny,
        tcpTimeoutSeconds: Double = SharedConstants.defaultTCPPauseTimeout,
        udpTimeoutSeconds: Double = SharedConstants.defaultUDPPauseTimeout,
        allowApplePlatformBinaries: Bool = true,
        dns: DNSConfig = DNSConfig(),
        mcpPort: UInt16 = SharedConstants.defaultMCPPort,
        vpnAutoConnect: Bool = false,
        vpnPreferredProfile: String? = nil
    ) {
        self.mode = mode
        self.timeoutFallback = timeoutFallback
        self.tcpTimeoutSeconds = tcpTimeoutSeconds
        self.udpTimeoutSeconds = udpTimeoutSeconds
        self.allowApplePlatformBinaries = allowApplePlatformBinaries
        self.dns = dns
        self.mcpPort = mcpPort
        self.vpnAutoConnect = vpnAutoConnect
        self.vpnPreferredProfile = vpnPreferredProfile
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.mode = try c.decodeIfPresent(FirewallMode.self, forKey: .mode) ?? .askUser
        self.timeoutFallback = try c.decodeIfPresent(TimeoutFallback.self, forKey: .timeoutFallback) ?? .deny
        self.tcpTimeoutSeconds = try c.decodeIfPresent(Double.self, forKey: .tcpTimeoutSeconds) ?? SharedConstants.defaultTCPPauseTimeout
        self.udpTimeoutSeconds = try c.decodeIfPresent(Double.self, forKey: .udpTimeoutSeconds) ?? SharedConstants.defaultUDPPauseTimeout
        self.allowApplePlatformBinaries = try c.decodeIfPresent(Bool.self, forKey: .allowApplePlatformBinaries) ?? true
        self.dns = try c.decodeIfPresent(DNSConfig.self, forKey: .dns) ?? DNSConfig()
        self.mcpPort = try c.decodeIfPresent(UInt16.self, forKey: .mcpPort) ?? SharedConstants.defaultMCPPort
        self.vpnAutoConnect = try c.decodeIfPresent(Bool.self, forKey: .vpnAutoConnect) ?? false
        self.vpnPreferredProfile = try c.decodeIfPresent(String.self, forKey: .vpnPreferredProfile)
    }
}

public struct PendingFlow: Codable, Equatable, Identifiable, Sendable {
    public var id: String
    public var createdAt: Date
    public var expiresAt: Date
    public var process: ProcessIdentity
    public var remoteIP: String
    public var remoteHostname: String?
    public var hostnameSource: String?
    public var remotePort: UInt16
    public var networkProtocol: String
    public var direction: String
    public var flowCount: Int
    public var additionalTargets: [String]?
    public var suspicionReason: String?

    public init(
        id: String,
        createdAt: Date = Date(),
        expiresAt: Date,
        process: ProcessIdentity,
        remoteIP: String,
        remoteHostname: String? = nil,
        hostnameSource: String? = nil,
        remotePort: UInt16,
        networkProtocol: String,
        direction: String = "outbound",
        flowCount: Int = 1,
        additionalTargets: [String]? = nil,
        suspicionReason: String? = nil
    ) {
        self.id = id
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.process = process
        self.remoteIP = remoteIP
        self.remoteHostname = remoteHostname
        self.hostnameSource = hostnameSource
        self.remotePort = remotePort
        self.networkProtocol = networkProtocol
        self.direction = direction
        self.flowCount = flowCount
        self.additionalTargets = additionalTargets
        self.suspicionReason = suspicionReason
    }

    public var displayTarget: String {
        let host = remoteHostname ?? remoteIP
        return "\(host):\(remotePort)"
    }
}

public struct ConnectionEvent: Codable, Equatable, Identifiable, Sendable {
    public var id: UUID
    public var timestamp: Date
    public var process: ProcessIdentity
    public var remoteIP: String
    public var remoteHostname: String?
    public var hostnameSource: String?
    public var remotePort: UInt16
    public var networkProtocol: String
    public var action: String
    public var matchedRuleID: UUID?
    public var reason: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        process: ProcessIdentity,
        remoteIP: String,
        remoteHostname: String? = nil,
        hostnameSource: String? = nil,
        remotePort: UInt16,
        networkProtocol: String,
        action: String,
        matchedRuleID: UUID? = nil,
        reason: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.process = process
        self.remoteIP = remoteIP
        self.remoteHostname = remoteHostname
        self.hostnameSource = hostnameSource
        self.remotePort = remotePort
        self.networkProtocol = networkProtocol
        self.action = action
        self.matchedRuleID = matchedRuleID
        self.reason = reason
    }
}

public struct DNSLogEntry: Codable, Equatable, Identifiable, Sendable {
    public var id: UUID
    public var timestamp: Date
    public var domain: String
    public var queryType: String
    public var process: ProcessIdentity?
    public var action: String
    public var upstream: String?
    public var resolvedIPs: [String]
    public var latencyMs: Double

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        domain: String,
        queryType: String,
        process: ProcessIdentity? = nil,
        action: String,
        upstream: String? = nil,
        resolvedIPs: [String] = [],
        latencyMs: Double = 0
    ) {
        self.id = id
        self.timestamp = timestamp
        self.domain = domain
        self.queryType = queryType
        self.process = process
        self.action = action
        self.upstream = upstream
        self.resolvedIPs = resolvedIPs
        self.latencyMs = latencyMs
    }
}

public struct FlowDecision: Codable, Equatable, Sendable {
    public var pendingID: String
    public var action: RuleAction
    public var remember: RulePersistence
    public var hostScope: HostScope
    public var portScope: PortScope
    public var reason: String?
    public var decidedBy: String

    public init(
        pendingID: String,
        action: RuleAction,
        remember: RulePersistence = .once,
        hostScope: HostScope = .exact,
        portScope: PortScope = .exact,
        reason: String? = nil,
        decidedBy: String = "pine"
    ) {
        self.pendingID = pendingID
        self.action = action
        self.remember = remember
        self.hostScope = hostScope
        self.portScope = portScope
        self.reason = reason
        self.decidedBy = decidedBy
    }
}

public struct ExtensionStats: Codable, Equatable, Sendable {
    public var totalAllowed: Int
    public var totalDenied: Int
    public var totalPaused: Int
    public var totalTimedOut: Int
    public var totalDNSQueries: Int
    public var totalDNSBlocked: Int
    public var activePendingCount: Int
    public var dnsCacheEntries: Int
    public var filterRunning: Bool
    public var dnsProxyRunning: Bool

    public init(
        totalAllowed: Int = 0,
        totalDenied: Int = 0,
        totalPaused: Int = 0,
        totalTimedOut: Int = 0,
        totalDNSQueries: Int = 0,
        totalDNSBlocked: Int = 0,
        activePendingCount: Int = 0,
        dnsCacheEntries: Int = 0,
        filterRunning: Bool = false,
        dnsProxyRunning: Bool = false
    ) {
        self.totalAllowed = totalAllowed
        self.totalDenied = totalDenied
        self.totalPaused = totalPaused
        self.totalTimedOut = totalTimedOut
        self.totalDNSQueries = totalDNSQueries
        self.totalDNSBlocked = totalDNSBlocked
        self.activePendingCount = activePendingCount
        self.dnsCacheEntries = dnsCacheEntries
        self.filterRunning = filterRunning
        self.dnsProxyRunning = dnsProxyRunning
    }
}

public struct TailscaleMagicDNSRecord: Codable, Equatable, Sendable {
    public var ipv4: [String]
    public var ipv6: [String]

    public init(ipv4: [String] = [], ipv6: [String] = []) {
        self.ipv4 = ipv4
        self.ipv6 = ipv6
    }
}

public struct TailscaleMagicDNSSnapshot: Codable, Equatable, Sendable {
    public var suffix: String
    public var hosts: [String: TailscaleMagicDNSRecord]

    public init(suffix: String = "", hosts: [String: TailscaleMagicDNSRecord] = [:]) {
        self.suffix = suffix
        self.hosts = hosts
    }

    public var isEmpty: Bool {
        suffix.isEmpty && hosts.isEmpty
    }
}

public enum TailscaleMagicDNSParser {
    /// Parses `tailscale status --json` output into a lightweight MagicDNS peer map
    /// (both lowercased FQDN like `host.tailXXXX.ts.net` and short label like `host`).
    public static func parse(statusJSONData: Data) -> TailscaleMagicDNSSnapshot? {
        guard let root = try? JSONSerialization.jsonObject(with: statusJSONData) as? [String: Any] else {
            return nil
        }

        let rawSuffix = (root["MagicDNSSuffix"] as? String) ?? ""
        let suffix = rawSuffix.trimmingCharacters(in: CharacterSet(charactersIn: ". \t\n\r")).lowercased()
        var hosts: [String: TailscaleMagicDNSRecord] = [:]

        func ingestNode(_ node: [String: Any]) {
            guard let ips = node["TailscaleIPs"] as? [String], !ips.isEmpty else { return }
            var ipv4: [String] = []
            var ipv6: [String] = []
            for ip in ips {
                if ip.contains(":") {
                    ipv6.append(ip)
                } else {
                    ipv4.append(ip)
                }
            }
            guard !ipv4.isEmpty || !ipv6.isEmpty else { return }
            let record = TailscaleMagicDNSRecord(ipv4: ipv4, ipv6: ipv6)

            if let rawDNSName = node["DNSName"] as? String {
                let fqdn = rawDNSName.trimmingCharacters(in: CharacterSet(charactersIn: ". \t\n\r")).lowercased()
                if !fqdn.isEmpty {
                    hosts[fqdn] = record
                    if let firstDot = fqdn.firstIndex(of: ".") {
                        let shortLabel = String(fqdn[..<firstDot])
                        if !shortLabel.isEmpty && hosts[shortLabel] == nil {
                            hosts[shortLabel] = record
                        }
                    }
                }
            }
        }

        if let selfNode = root["Self"] as? [String: Any] {
            ingestNode(selfNode)
        }
        if let peers = root["Peer"] as? [String: Any] {
            for value in peers.values {
                if let peerNode = value as? [String: Any] {
                    ingestNode(peerNode)
                }
            }
        }

        if suffix.isEmpty && hosts.isEmpty {
            return nil
        }
        return TailscaleMagicDNSSnapshot(suffix: suffix, hosts: hosts)
    }
}

public struct ExtensionStatsSnapshot: Codable, Equatable, Sendable {
    public var stats: ExtensionStats
    public var pendingFlows: [PendingFlow]

    public init(
        stats: ExtensionStats = ExtensionStats(),
        pendingFlows: [PendingFlow] = []
    ) {
        self.stats = stats
        self.pendingFlows = pendingFlows
    }
}

public struct ExtensionSnapshot: Codable, Sendable {
    public var stats: ExtensionStats
    public var pendingFlows: [PendingFlow]
    public var recentConnections: [ConnectionEvent]
    public var recentDNS: [DNSLogEntry]

    public init(
        stats: ExtensionStats = ExtensionStats(),
        pendingFlows: [PendingFlow] = [],
        recentConnections: [ConnectionEvent] = [],
        recentDNS: [DNSLogEntry] = []
    ) {
        self.stats = stats
        self.pendingFlows = pendingFlows
        self.recentConnections = recentConnections
        self.recentDNS = recentDNS
    }
}

/// Fixed-capacity FIFO ring buffer with O(1) append (avoids O(n) `Array.removeFirst` memmoves).
public struct RingBuffer<Element> {
    private var storage: [Element] = []
    private var head: Int = 0
    public let capacity: Int

    public init(capacity: Int) {
        self.capacity = max(1, capacity)
        self.storage.reserveCapacity(self.capacity)
    }

    public var count: Int { storage.count }
    public var isEmpty: Bool { storage.isEmpty }

    public mutating func append(_ element: Element) {
        if storage.count < capacity {
            storage.append(element)
        } else {
            storage[head] = element
            head = (head + 1) % capacity
        }
    }

    public mutating func removeAll(keepingCapacity: Bool = true) {
        storage.removeAll(keepingCapacity: keepingCapacity)
        head = 0
    }

    /// Returns elements in insertion order (oldest first).
    public func orderedElements() -> [Element] {
        guard !storage.isEmpty else { return [] }
        if head == 0 || storage.count < capacity {
            return storage
        }
        var result: [Element] = []
        result.reserveCapacity(storage.count)
        result.append(contentsOf: storage[head...])
        result.append(contentsOf: storage[..<head])
        return result
    }
}

extension RingBuffer: Sendable where Element: Sendable {}

public struct BinaryInspectionResult: Codable, Sendable {
    public var path: String
    public var exists: Bool
    public var signingID: String?
    public var teamID: String?
    public var bundleID: String?
    public var isPlatformBinary: Bool
    public var isAdHocSigned: Bool
    public var validSignature: Bool
    public var sha256: String?
    public var entitlementKeys: [String]
    public var error: String?

    public init(
        path: String,
        exists: Bool,
        signingID: String? = nil,
        teamID: String? = nil,
        bundleID: String? = nil,
        isPlatformBinary: Bool = false,
        isAdHocSigned: Bool = false,
        validSignature: Bool = false,
        sha256: String? = nil,
        entitlementKeys: [String] = [],
        error: String? = nil
    ) {
        self.path = path
        self.exists = exists
        self.signingID = signingID
        self.teamID = teamID
        self.bundleID = bundleID
        self.isPlatformBinary = isPlatformBinary
        self.isAdHocSigned = isAdHocSigned
        self.validSignature = validSignature
        self.sha256 = sha256
        self.entitlementKeys = entitlementKeys
        self.error = error
    }
}

public enum JSONCodec {
    public static func makeEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }

    public static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}
