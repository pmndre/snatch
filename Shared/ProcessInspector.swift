import CryptoKit
import Darwin
import Foundation
import Security

public enum ProcessInspector {
    private static let csPlatformBinary: UInt32 = 0x0400_0000
    private static let csAdHoc: UInt32 = 0x0000_0002

    /// Audit-token keyed cache of resolved ProcessIdentity values.
    /// Each 32-byte `audit_token_t` includes the kernel's monotonic `pidversion`,
    /// so PID reuse produces a distinct key and cannot spoof a cached entry.
    private struct CacheKey: Hashable {
        let auditToken: Data
        let responsibleToken: Data?
    }

    private struct CacheEntry {
        let identity: ProcessIdentity
        let expiresAt: CFAbsoluteTime
    }

    private static let cacheLock = NSLock()
    private static var identityCache: [CacheKey: CacheEntry] = [:]
    private static let cacheTTLSeconds: CFAbsoluteTime = 120.0
    private static let maxCacheEntries = 1024

    public static func clearCache() {
        cacheLock.lock()
        identityCache.removeAll(keepingCapacity: false)
        cacheLock.unlock()
    }

    /// Resolves an audit token (from NEFilterFlow or NEAppProxyFlow) into a rich ProcessIdentity.
    public static func inspect(auditTokenData: Data?, responsibleTokenData: Data? = nil) -> ProcessIdentity {
        guard let tokenData = auditTokenData,
              tokenData.count == MemoryLayout<audit_token_t>.size else {
            return ProcessIdentity(pid: -1, path: "<unknown>", name: "unknown")
        }

        let normalizedResp: Data?
        if let respData = responsibleTokenData,
           respData != tokenData,
           respData.count == MemoryLayout<audit_token_t>.size {
            normalizedResp = respData
        } else {
            normalizedResp = nil
        }

        let cacheKey = CacheKey(auditToken: tokenData, responsibleToken: normalizedResp)
        let now = CFAbsoluteTimeGetCurrent()

        cacheLock.lock()
        if let cached = identityCache[cacheKey] {
            if cached.expiresAt > now {
                cacheLock.unlock()
                return cached.identity
            }
            identityCache.removeValue(forKey: cacheKey)
        }
        cacheLock.unlock()

        let token: audit_token_t = tokenData.withUnsafeBytes { raw in
            raw.load(as: audit_token_t.self)
        }
        let pid = audit_token_to_pid(token)
        let resolvedPath = pathForPID(pid)
        let path = resolvedPath ?? "<pid:\(pid)>"
        let name = URL(fileURLWithPath: path).lastPathComponent

        let parentPID = parentPIDForPID(pid)
        let parentPath = parentPID.flatMap { pathForPID($0) }
        let parentName = parentPath.map { URL(fileURLWithPath: $0).lastPathComponent }

        var responsiblePath: String?
        if let respData = normalizedResp {
            let respToken: audit_token_t = respData.withUnsafeBytes { $0.load(as: audit_token_t.self) }
            let respPID = audit_token_to_pid(respToken)
            responsiblePath = pathForPID(respPID)
        }

        let codeSign = signingInfo(forAuditTokenData: tokenData)
        let cmdLine = commandLineForPID(pid)

        let identity = ProcessIdentity(
            pid: pid,
            path: path,
            name: name,
            bundleID: codeSign.bundleID,
            signingID: codeSign.signingID,
            teamID: codeSign.teamID,
            isPlatformBinary: codeSign.isPlatformBinary,
            isAdHocSigned: codeSign.isAdHocSigned,
            parentPID: parentPID,
            parentPath: parentPath,
            parentName: parentName,
            responsiblePath: responsiblePath,
            commandLine: cmdLine
        )

        // Only cache live processes whose path resolved cleanly.
        if pid > 0, resolvedPath != nil {
            cacheLock.lock()
            if identityCache.count >= maxCacheEntries {
                identityCache = identityCache.filter { $0.value.expiresAt > now }
                if identityCache.count >= maxCacheEntries {
                    let dropCount = maxCacheEntries / 2
                    let oldestKeys = identityCache.sorted { $0.value.expiresAt < $1.value.expiresAt }
                        .prefix(dropCount)
                        .map(\.key)
                    for key in oldestKeys {
                        identityCache.removeValue(forKey: key)
                    }
                }
            }
            identityCache[cacheKey] = CacheEntry(identity: identity, expiresAt: now + cacheTTLSeconds)
            cacheLock.unlock()
        }

        return identity
    }

    /// Inspects a binary file on disk for the `snatch_inspect_process` MCP tool.
    public static func inspectBinaryOnDisk(path: String) -> BinaryInspectionResult {
        let fm = FileManager.default
        guard fm.fileExists(atPath: path) else {
            return BinaryInspectionResult(path: path, exists: false, error: "File does not exist")
        }
        // Hashing must never run on devices/FIFOs/sockets: /dev/zero would stream
        // forever and /dev/stdin would block. Only regular files are inspectable.
        let attributes = try? fm.attributesOfItem(atPath: path)
        guard attributes?[.type] as? FileAttributeType == .typeRegular else {
            return BinaryInspectionResult(path: path, exists: true, error: "Not a regular file")
        }
        // Bound the read: a multi-GB regular file (e.g. a sparse image) would
        // otherwise be hashed to completion on the caller's thread.
        if let size = (attributes?[.size] as? NSNumber)?.int64Value,
           size > SharedConstants.maxBinaryInspectBytes {
            return BinaryInspectionResult(path: path, exists: true, error: "File too large to inspect (\(size) bytes)")
        }

        let url = URL(fileURLWithPath: path)
        let sha256 = computeSHA256(url: url)

        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            return BinaryInspectionResult(
                path: path,
                exists: true,
                sha256: sha256,
                error: "SecStaticCodeCreateWithPath failed: \(createStatus)"
            )
        }

        let validSig = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: 0), nil) == errSecSuccess

        var infoCF: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(code, flags, &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any] else {
            return BinaryInspectionResult(
                path: path,
                exists: true,
                validSignature: validSig,
                sha256: sha256
            )
        }

        let parsed = parseSigningDictionary(info)
        var entitlementKeys: [String] = []
        if let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any] {
            entitlementKeys = entitlements.keys.sorted()
        }

        return BinaryInspectionResult(
            path: path,
            exists: true,
            signingID: parsed.signingID,
            teamID: parsed.teamID,
            bundleID: parsed.bundleID,
            isPlatformBinary: parsed.isPlatformBinary,
            isAdHocSigned: parsed.isAdHocSigned,
            validSignature: validSig,
            sha256: sha256,
            entitlementKeys: entitlementKeys
        )
    }

    // MARK: - Helpers

    private struct SigningSummary {
        var signingID: String?
        var teamID: String?
        var bundleID: String?
        var isPlatformBinary = false
        var isAdHocSigned = false
    }

    private static func signingInfo(forAuditTokenData tokenData: Data) -> SigningSummary {
        let attributes: [String: Any] = [kSecGuestAttributeAudit as String: tokenData]
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code) == errSecSuccess,
              let guestCode = code else {
            return SigningSummary()
        }

        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(guestCode, [], &staticCode) == errSecSuccess,
              let resolvedStaticCode = staticCode else {
            return SigningSummary()
        }

        var infoCF: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
        guard SecCodeCopySigningInformation(resolvedStaticCode, flags, &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any] else {
            return SigningSummary()
        }
        return parseSigningDictionary(info)
    }

    private static func parseSigningDictionary(_ info: [String: Any]) -> SigningSummary {
        var result = SigningSummary()
        result.signingID = info[kSecCodeInfoIdentifier as String] as? String
        result.teamID = info[kSecCodeInfoTeamIdentifier as String] as? String

        if let plist = info[kSecCodeInfoPList as String] as? [String: Any] {
            result.bundleID = plist[kCFBundleIdentifierKey as String] as? String
        }
        if let rawFlags = info[kSecCodeInfoFlags as String] as? UInt32 {
            result.isAdHocSigned = (rawFlags & csAdHoc) != 0
        }
        if let statusFlags = info[kSecCodeInfoStatus as String] as? UInt32 {
            result.isPlatformBinary = (statusFlags & csPlatformBinary) != 0
        }
        // Fallback check for Apple binaries inspected statically on disk
        if !result.isPlatformBinary,
           result.teamID == nil,
           let signingID = result.signingID,
           signingID.hasPrefix("com.apple.") {
            if let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate], !certs.isEmpty {
                result.isPlatformBinary = true
            }
        }
        return result
    }

    public static func pathForPID(_ pid: Int32) -> String? {
        guard pid > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(cString: buffer)
    }

    private static func parentPIDForPID(_ pid: Int32) -> Int32? {
        guard pid > 0 else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard ret == size, info.pbi_ppid > 0 else { return nil }
        return Int32(info.pbi_ppid)
    }

    /// Extracts the enclosing `.../Pine.app/` bundle prefix when `path` lives inside a
    /// `Pine.app` bundle (installed or dev build). Never matches other `.app` bundles
    /// such as Terminal.app or Cursor.app.
    public static func pineAppBundlePrefix(forPath path: String) -> String? {
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        var built = ""
        for (idx, comp) in components.enumerated() {
            if idx == 0 && comp.isEmpty {
                built = ""
                continue
            }
            built += "/\(comp)"
            if comp.lowercased() == "pine.app", idx + 1 < components.count {
                return built + "/"
            }
        }
        return nil
    }

    /// Returns true if an executable path (and optional argv string) belongs to a
    /// running Pine app or Pine daemon (`pine service` / `pine start`).
    public static func isPineProcess(path: String, commandLine: String?) -> Bool {
        if pineAppBundlePrefix(forPath: path) != nil {
            return true
        }
        let base = URL(fileURLWithPath: path).lastPathComponent.lowercased()
        if base == "pine" {
            return true
        }
        guard base == "node" || base == "bun" || base == "tsx",
              let commandLine, !commandLine.isEmpty else {
            return false
        }
        let tokens = commandLine.split(whereSeparator: \.isWhitespace).map(String.init)
        var hasPineEntrypoint = false
        var hasDaemonSubcommand = false
        for token in tokens {
            let lower = token.lowercased()
            let last = URL(fileURLWithPath: token).lastPathComponent.lowercased()
            if last == "pine" || last == "pine.js" || last == "pine.mjs" || last == "pine.cjs" {
                hasPineEntrypoint = true
            } else if lower == "service" || lower == "start" || lower == "daemon" {
                hasDaemonSubcommand = true
            }
        }
        return hasPineEntrypoint && hasDaemonSubcommand
    }

    /// Checks running local processes for a Pine app bundle or headless Pine CLI daemon.
    /// Designed to be called off the main thread on popover open / mode switch.
    public static func isPineDaemonRunning() -> Bool {
        let countGuess = proc_listallpids(nil, 0)
        guard countGuess > 0 else { return false }
        let capacity = Int(countGuess) + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let bytesWritten = proc_listallpids(&pids, Int32(capacity * MemoryLayout<pid_t>.stride))
        guard bytesWritten > 0 else { return false }
        let pidCount = Int(bytesWritten) / MemoryLayout<pid_t>.stride
        let selfPID = getpid()

        for idx in 0..<pidCount {
            let pid = pids[idx]
            guard pid > 0, pid != selfPID else { continue }
            guard let path = pathForPID(pid) else { continue }
            if pineAppBundlePrefix(forPath: path) != nil {
                return true
            }
            let base = URL(fileURLWithPath: path).lastPathComponent.lowercased()
            if base == "pine" {
                return true
            }
            if base == "node" || base == "bun" || base == "tsx" {
                if isPineProcess(path: path, commandLine: commandLineForPID(pid)) {
                    return true
                }
            }
        }
        return false
    }

    /// Resolves the kernel PID of the local process owning an IPv4 loopback TCP socket
    /// (`127.0.0.1:clientPort -> 127.0.0.1:serverPort`). Called only after Bearer token
    /// authentication succeeds on `LocalHTTPServer`, never on the per-packet hot path.
    public static func findLoopbackTCPClientPID(clientPort: UInt16, serverPort: UInt16) -> Int32? {
        let countGuess = proc_listallpids(nil, 0)
        guard countGuess > 0 else { return nil }
        let capacity = Int(countGuess) + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let bytesWritten = proc_listallpids(&pids, Int32(capacity * MemoryLayout<pid_t>.stride))
        guard bytesWritten > 0 else { return nil }
        let pidCount = Int(bytesWritten) / MemoryLayout<pid_t>.stride
        let selfPID = getpid()
        let loopbackBE = UInt32(0x7F00_0001).bigEndian

        for idx in 0..<pidCount {
            let pid = pids[idx]
            guard pid > 0, pid != selfPID else { continue }
            let fdBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard fdBytes > 0 else { continue }
            let fdCount = Int(fdBytes) / MemoryLayout<proc_fdinfo>.stride
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: fdCount)
            let actualBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, fdBytes)
            guard actualBytes > 0 else { continue }
            let actualCount = Int(actualBytes) / MemoryLayout<proc_fdinfo>.stride

            for fdIdx in 0..<actualCount {
                let fd = fds[fdIdx]
                guard fd.proc_fdtype == PROX_FDTYPE_SOCKET else { continue }
                var si = socket_fdinfo()
                let siSize = Int32(MemoryLayout<socket_fdinfo>.size)
                let ret = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &si, siSize)
                guard ret == siSize,
                      si.psi.soi_family == AF_INET,
                      si.psi.soi_kind == SOCKINFO_TCP else {
                    continue
                }
                let ini = si.psi.soi_proto.pri_tcp.tcpsi_ini
                let localPort = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_lport))
                let remotePort = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport))
                guard localPort == clientPort, remotePort == serverPort else { continue }
                if ini.insi_laddr.ina_46.i46a_addr4.s_addr == loopbackBE
                    && ini.insi_faddr.ina_46.i46a_addr4.s_addr == loopbackBE {
                    return pid
                }
            }
        }
        return nil
    }

    /// Builds a `ControlPlaneIdentity` for authenticated Pine client PIDs, including any
    /// enclosing `Pine.app/` bundle found along each client's process ancestry.
    public static func controlPlaneIdentity(forPeerPIDs peerPIDs: [Int32]) -> ControlPlaneIdentity {
        var pidSet = Set<Int32>()
        var prefixSet = Set<String>()

        for pid in peerPIDs where pid > 0 {
            pidSet.insert(pid)
            var cursor: Int32? = pid
            var visited = Set<Int32>()
            for _ in 0..<8 {
                guard let current = cursor, current > 1, !visited.contains(current) else { break }
                visited.insert(current)
                if let path = pathForPID(current), let prefix = pineAppBundlePrefix(forPath: path) {
                    prefixSet.insert(prefix)
                }
                cursor = parentPIDForPID(current)
            }
        }

        return ControlPlaneIdentity(
            pids: pidSet.sorted(),
            appPrefixes: prefixSet.sorted()
        )
    }

    /// Reads argv via KERN_PROCARGS2 (clipped to 512 chars) so interpreters like node/python
    /// can be identified accurately (and Pine's own daemon is never deadlocked).
    public static func commandLineForPID(_ pid: Int32) -> String? {
        guard pid > 0 else { return nil }
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: size_t = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
            return nil
        }
        let cappedSize = min(size, 16_384)
        var buffer = [UInt8](repeating: 0, count: cappedSize)
        var outSize = cappedSize
        guard sysctl(&mib, 3, &buffer, &outSize, nil, 0) == 0, outSize > MemoryLayout<Int32>.size else {
            return nil
        }

        let argc: Int32 = buffer.withUnsafeBytes { $0.load(as: Int32.self) }
        guard argc > 0 && argc < 256 else { return nil }

        var idx = MemoryLayout<Int32>.size
        // Skip exec_path
        while idx < outSize && buffer[idx] != 0 { idx += 1 }
        // Skip trailing NUL padding after exec_path
        while idx < outSize && buffer[idx] == 0 { idx += 1 }

        var args: [String] = []
        args.reserveCapacity(Int(min(argc, 16)))
        var totalChars = 0

        for _ in 0..<argc {
            guard idx < outSize else { break }
            let start = idx
            while idx < outSize && buffer[idx] != 0 { idx += 1 }
            if idx > start, let arg = String(bytes: buffer[start..<idx], encoding: .utf8) {
                args.append(arg)
                totalChars += arg.count + 1
                if totalChars >= 512 { break }
            }
            idx += 1
        }

        guard !args.isEmpty else { return nil }
        let joined = args.joined(separator: " ")
        return joined.count > 512 ? String(joined.prefix(512)) : joined
    }

    private static func computeSHA256(url: URL) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk = handle.readData(ofLength: 65_536)
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
