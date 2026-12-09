import Foundation

public enum SharedConstants {
    public static let teamID = "4PA764VSFN"
    public static let appBundleID = "dev.drcmda.snatch"
    public static let extensionBundleID = "dev.drcmda.snatch.network"
    public static var machServiceName: String {
        let build = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "1"
        return "\(teamID).\(extensionBundleID).v\(build)"
    }
    public static let appGroupID = "\(teamID).\(appBundleID)"

    /// Full-entropy pending-flow ID ("flow-" + complete UUID, not a truncated prefix:
    /// 32-bit prefixes collide birthday-style and would overwrite a live pending group).
    public static func makePendingFlowID() -> String {
        "flow-\(UUID().uuidString.lowercased())"
    }

    public static let defaultMCPPort: UInt16 = 47717
    public static let defaultTCPPauseTimeout: Double = 25.0
    public static let defaultUDPPauseTimeout: Double = 8.0

    public static let maxConnectionLogEntries = 500
    public static let maxDNSLogEntries = 500
    public static let maxDNSCacheEntries = 4096
    public static let maxPendingPerProcess = 3
    public static let maxTotalPending = 20
    /// Cap on concurrent upstream DNS queries in flight (DoH/DoT/plain). Beyond
    /// this, queries fail fast instead of piling up tasks/connections unbounded.
    public static let maxConcurrentUpstreamDNS = 32
    /// Largest regular file `snatch_inspect_process` will read/hash (2 GiB).
    public static let maxBinaryInspectBytes: Int64 = 2_147_483_648
    /// Largest `snatch_decide_batch` item count accepted in one MCP call.
    public static let maxDecideBatchItems = 100

    /// Kernel-enforced code signing requirement for XPC clients connecting to the System Extension.
    public static let hostAppCodeSigningRequirement =
        "anchor apple generic and identifier \"\(appBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\""
}
