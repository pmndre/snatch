import Foundation
import Darwin

public enum WireGuardConfigError: Error, LocalizedError, Equatable {
    case invalidProfileName(String)
    case fileNotFound(String)
    case fileTooLarge(Int)
    case invalidArchive(String)
    case noConfigInArchive
    case entryNotFound(String, available: [String])
    case missingInterfaceSection
    case missingPrivateKey
    case invalidPrivateKey
    case missingAddress
    case invalidCIDR(String)
    case invalidMTU(String)
    case invalidPort(String)
    case missingPeerSection
    case missingPeerPublicKey
    case invalidPeerPublicKey
    case invalidPresharedKey
    case missingPeerEndpoint
    case invalidEndpoint(String)
    case missingAllowedIPs

    public var errorDescription: String? {
        switch self {
        case .invalidProfileName(let name):
            return "Invalid VPN profile name '\(name)'. Use letters, digits, '.', '_', or '-'."
        case .fileNotFound(let path):
            return "WireGuard config file not found: \(path)"
        case .fileTooLarge(let bytes):
            return "WireGuard config file is too large (\(bytes) bytes)."
        case .invalidArchive(let msg):
            return "Could not read WireGuard zip archive: \(msg)"
        case .noConfigInArchive:
            return "No .conf WireGuard profile found inside the zip archive."
        case .entryNotFound(let wanted, let available):
            let sample = available.prefix(6).joined(separator: ", ")
            return "Profile '\(wanted)' not found in zip archive. Available: \(sample)"
        case .missingInterfaceSection:
            return "WireGuard config is missing [Interface] section."
        case .missingPrivateKey:
            return "WireGuard config is missing Interface PrivateKey."
        case .invalidPrivateKey:
            return "WireGuard Interface PrivateKey must be a valid 32-byte base64 key."
        case .missingAddress:
            return "WireGuard config is missing Interface Address."
        case .invalidCIDR(let raw):
            return "Invalid IP/CIDR entry in WireGuard config: '\(raw)'."
        case .invalidMTU(let raw):
            return "Invalid MTU value in WireGuard config: '\(raw)'."
        case .invalidPort(let raw):
            return "Invalid port value in WireGuard config: '\(raw)'."
        case .missingPeerSection:
            return "WireGuard config must define at least one [Peer] section."
        case .missingPeerPublicKey:
            return "WireGuard [Peer] is missing PublicKey."
        case .invalidPeerPublicKey:
            return "WireGuard [Peer] PublicKey must be a valid 32-byte base64 key."
        case .invalidPresharedKey:
            return "WireGuard [Peer] PresharedKey must be a valid 32-byte base64 key."
        case .missingPeerEndpoint:
            return "WireGuard [Peer] is missing Endpoint."
        case .invalidEndpoint(let raw):
            return "Invalid WireGuard Endpoint '\(raw)' (expected host:port or [ipv6]:port)."
        case .missingAllowedIPs:
            return "WireGuard [Peer] is missing AllowedIPs."
        }
    }
}

public struct WireGuardCIDR: Codable, Equatable, Hashable, Sendable {
    public let address: String
    public let prefixLength: UInt8
    public let isIPv6: Bool

    public var stringValue: String {
        "\(address)/\(prefixLength)"
    }

    /// IPv4 dotted-quad subnet mask (e.g. prefixLength 24 -> "255.255.255.0").
    public var ipv4SubnetMask: String? {
        guard !isIPv6 else { return nil }
        let mask: UInt32 = prefixLength == 0 ? 0 : (prefixLength >= 32 ? 0xFFFF_FFFF : (0xFFFF_FFFF << (32 - prefixLength)))
        return "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
    }

    public static func parse(_ raw: String, defaultHostPrefix: Bool = true) throws -> WireGuardCIDR {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw WireGuardConfigError.invalidCIDR(raw) }

        let parts = trimmed.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        let ipPart = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines)

        var addr4 = in_addr()
        if inet_pton(AF_INET, ipPart, &addr4) == 1 {
            let prefix: UInt8
            if parts.count == 2 {
                guard let parsed = UInt8(parts[1]), parsed <= 32 else {
                    throw WireGuardConfigError.invalidCIDR(raw)
                }
                prefix = parsed
            } else if defaultHostPrefix {
                prefix = 32
            } else {
                throw WireGuardConfigError.invalidCIDR(raw)
            }
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            inet_ntop(AF_INET, &addr4, &buf, socklen_t(INET_ADDRSTRLEN))
            return WireGuardCIDR(address: String(cString: buf), prefixLength: prefix, isIPv6: false)
        }

        var addr6 = in6_addr()
        if inet_pton(AF_INET6, ipPart, &addr6) == 1 {
            let prefix: UInt8
            if parts.count == 2 {
                guard let parsed = UInt8(parts[1]), parsed <= 128 else {
                    throw WireGuardConfigError.invalidCIDR(raw)
                }
                prefix = parsed
            } else if defaultHostPrefix {
                prefix = 128
            } else {
                throw WireGuardConfigError.invalidCIDR(raw)
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr6, &buf, socklen_t(INET6_ADDRSTRLEN))
            return WireGuardCIDR(address: String(cString: buf), prefixLength: prefix, isIPv6: true)
        }

        throw WireGuardConfigError.invalidCIDR(raw)
    }
}

public struct WireGuardInterfaceConfig: Codable, Equatable, Sendable {
    public let privateKeyBase64: String
    public let privateKeyHex: String
    public let addresses: [WireGuardCIDR]
    public let mtu: UInt16?
    public let listenPort: UInt16?

    public var ipv4Addresses: [WireGuardCIDR] { addresses.filter { !$0.isIPv6 } }
    public var ipv6Addresses: [WireGuardCIDR] { addresses.filter { $0.isIPv6 } }
}

public struct WireGuardPeerConfig: Codable, Equatable, Sendable {
    public let publicKeyBase64: String
    public let publicKeyHex: String
    public let presharedKeyBase64: String?
    public let presharedKeyHex: String?
    public let endpointHost: String
    public let endpointPort: UInt16
    public let allowedIPs: [WireGuardCIDR]
    public let persistentKeepalive: UInt16

    public var endpointDisplay: String {
        if endpointHost.contains(":") {
            return "[\(endpointHost)]:\(endpointPort)"
        }
        return "\(endpointHost):\(endpointPort)"
    }
}

public struct WireGuardProfileMetadata: Codable, Equatable, Sendable {
    public let name: String
    public let endpoint: String
    public let addresses: [String]
    public let allowedIPs: [String]
    public let mtu: UInt16
    public let peerCount: Int
    public let strippedDNS: Bool
    public let strippedScripts: Bool

    public func toDictionary() -> [String: Any] {
        [
            "name": name,
            "endpoint": endpoint,
            "addresses": addresses,
            "allowed_ips": allowedIPs,
            "mtu": Int(mtu),
            "peer_count": peerCount,
            "stripped_dns": strippedDNS,
            "stripped_scripts": strippedScripts
        ]
    }
}

public struct WireGuardTunnelConfig: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let interface: WireGuardInterfaceConfig
    public let peers: [WireGuardPeerConfig]
    public let strippedDNS: Bool
    public let strippedScripts: Bool

    public static let defaultMTU: UInt16 = 1280

    public var effectiveMTU: UInt16 {
        interface.mtu ?? Self.defaultMTU
    }

    public var primaryEndpointHost: String {
        peers.first?.endpointHost ?? "127.0.0.1"
    }

    public var primaryEndpointDisplay: String {
        peers.first?.endpointDisplay ?? ""
    }

    public var allIPv4AllowedIPs: [WireGuardCIDR] {
        peers.flatMap { $0.allowedIPs }.filter { !$0.isIPv6 }
    }

    public var allIPv6AllowedIPs: [WireGuardCIDR] {
        peers.flatMap { $0.allowedIPs }.filter { $0.isIPv6 }
    }

    // Never leak private keys via String(describing:) or logs.
    public var description: String {
        "WireGuardTunnelConfig(endpoint=\(primaryEndpointDisplay), addresses=\(interface.addresses.map(\.stringValue)), peers=\(peers.count), mtu=\(effectiveMTU))"
    }

    public var debugDescription: String { description }

    public func metadata(name: String) -> WireGuardProfileMetadata {
        WireGuardProfileMetadata(
            name: name,
            endpoint: primaryEndpointDisplay,
            addresses: interface.addresses.map(\.stringValue),
            allowedIPs: peers.flatMap(\.allowedIPs).map(\.stringValue),
            mtu: effectiveMTU,
            peerCount: peers.count,
            strippedDNS: strippedDNS,
            strippedScripts: strippedScripts
        )
    }

    /// Generates wireguard-go UAPI configuration text.
    /// Pass `resolvedEndpoints` mapping `peer.endpointHost -> resolvedIP` when endpoints are hostnames.
    public func toUAPIConfiguration(resolvedEndpoints: [String: String] = [:]) -> String {
        var lines: [String] = []
        lines.append("private_key=\(interface.privateKeyHex)")
        if let port = interface.listenPort {
            lines.append("listen_port=\(port)")
        }
        lines.append("replace_peers=true")

        for peer in peers {
            lines.append("public_key=\(peer.publicKeyHex)")
            if let psk = peer.presharedKeyHex {
                lines.append("preshared_key=\(psk)")
            }
            let host = resolvedEndpoints[peer.endpointHost] ?? peer.endpointHost
            if host.contains(":") {
                lines.append("endpoint=[\(host)]:\(peer.endpointPort)")
            } else {
                lines.append("endpoint=\(host):\(peer.endpointPort)")
            }
            lines.append("replace_allowed_ips=true")
            for cidr in peer.allowedIPs {
                lines.append("allowed_ip=\(cidr.stringValue)")
            }
            if peer.persistentKeepalive > 0 {
                lines.append("persistent_keepalive_interval=\(peer.persistentKeepalive)")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// Re-emits a sanitized WireGuard `.conf` with DNS and shell hooks stripped.
    public func toSanitizedConfString() -> String {
        var lines: [String] = []
        lines.append("[Interface]")
        lines.append("PrivateKey = \(interface.privateKeyBase64)")
        lines.append("Address = \(interface.addresses.map(\.stringValue).joined(separator: ", "))")
        if let mtu = interface.mtu {
            lines.append("MTU = \(mtu)")
        }
        if let port = interface.listenPort {
            lines.append("ListenPort = \(port)")
        }
        for peer in peers {
            lines.append("")
            lines.append("[Peer]")
            lines.append("PublicKey = \(peer.publicKeyBase64)")
            if let psk = peer.presharedKeyBase64 {
                lines.append("PresharedKey = \(psk)")
            }
            lines.append("AllowedIPs = \(peer.allowedIPs.map(\.stringValue).joined(separator: ", "))")
            lines.append("Endpoint = \(peer.endpointDisplay)")
            if peer.persistentKeepalive > 0 {
                lines.append("PersistentKeepalive = \(peer.persistentKeepalive)")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }
}

public enum WireGuardConfigParser {
    private enum Section {
        case none
        case interface
        case peer
    }

    private struct PeerBuilder {
        var publicKeyBase64: String?
        var publicKeyHex: String?
        var presharedKeyBase64: String?
        var presharedKeyHex: String?
        var endpointHost: String?
        var endpointPort: UInt16?
        var allowedIPs: [WireGuardCIDR] = []
        var persistentKeepalive: UInt16?
    }

    public static func isValidProfileName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 64 else { return false }
        guard !name.hasPrefix("."), !name.hasPrefix("-") else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        return name.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    /// Sanitizes an arbitrary filename stem (e.g. from a .conf inside a zip) into a safe profile name.
    public static func sanitizeProfileName(_ raw: String) -> String {
        let base = (raw as NSString).lastPathComponent
        let stem = base.lowercased().hasSuffix(".conf") ? String(base.dropLast(5)) : base
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        let filtered = String(stem.unicodeScalars.map { allowed.contains($0) ? Character($0) : "-" })
            .trimmingCharacters(in: CharacterSet(charactersIn: ".-"))
        let truncated = String(filtered.prefix(64))
        return truncated.isEmpty ? "wireguard" : truncated
    }

    public static func decodeKeyToHex(_ base64Key: String) -> String? {
        let trimmed = base64Key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = Data(base64Encoded: trimmed), data.count == 32 else {
            return nil
        }
        return data.map { String(format: "%02x", $0) }.joined()
    }

    public static func parseEndpoint(_ raw: String) throws -> (host: String, port: UInt16) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw WireGuardConfigError.invalidEndpoint(raw) }

        let host: String
        let portString: String
        if trimmed.hasPrefix("[") {
            guard let closeIdx = trimmed.firstIndex(of: "]") else {
                throw WireGuardConfigError.invalidEndpoint(raw)
            }
            host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeIdx])
            let remainder = trimmed[trimmed.index(after: closeIdx)...]
            guard remainder.hasPrefix(":") else {
                throw WireGuardConfigError.invalidEndpoint(raw)
            }
            portString = String(remainder.dropFirst())
        } else {
            guard let colonIdx = trimmed.lastIndex(of: ":") else {
                throw WireGuardConfigError.invalidEndpoint(raw)
            }
            host = String(trimmed[..<colonIdx])
            portString = String(trimmed[trimmed.index(after: colonIdx)...])
            // Bare IPv6 without brackets has multiple colons
            if host.contains(":") {
                throw WireGuardConfigError.invalidEndpoint(raw)
            }
        }

        guard !host.isEmpty,
              !host.contains(where: { $0.isWhitespace }),
              let port = UInt16(portString), port > 0 else {
            throw WireGuardConfigError.invalidEndpoint(raw)
        }
        return (host, port)
    }

    public static func parse(_ text: String) throws -> WireGuardTunnelConfig {
        var section: Section = .none
        var sawInterface = false

        var privateKeyBase64: String?
        var privateKeyHex: String?
        var addresses: [WireGuardCIDR] = []
        var mtu: UInt16?
        var listenPort: UInt16?
        var strippedDNS = false
        var strippedScripts = false

        var peers: [PeerBuilder] = []
        var currentPeer: PeerBuilder?

        func finalizeCurrentPeer() {
            if let p = currentPeer {
                peers.append(p)
                currentPeer = nil
            }
        }

        for rawLine in text.split(whereSeparator: \.isNewline) {
            // Strip comments starting with '#' or ';'
            var line = String(rawLine)
            if let hashIdx = line.firstIndex(of: "#") {
                line = String(line[..<hashIdx])
            }
            if let semiIdx = line.firstIndex(of: ";") {
                line = String(line[..<semiIdx])
            }
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }

            if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
                let secName = trimmed.dropFirst().dropLast().trimmingCharacters(in: .whitespaces).lowercased()
                finalizeCurrentPeer()
                if secName == "interface" {
                    section = .interface
                    sawInterface = true
                } else if secName == "peer" {
                    section = .peer
                    currentPeer = PeerBuilder()
                } else {
                    section = .none
                }
                continue
            }

            guard let eqIdx = trimmed.firstIndex(of: "=") else { continue }
            let key = trimmed[..<eqIdx].trimmingCharacters(in: .whitespaces).lowercased()
            let value = trimmed[trimmed.index(after: eqIdx)...].trimmingCharacters(in: .whitespaces)

            switch section {
            case .interface:
                switch key {
                case "privatekey":
                    guard let hex = decodeKeyToHex(value) else {
                        throw WireGuardConfigError.invalidPrivateKey
                    }
                    privateKeyBase64 = value
                    privateKeyHex = hex
                case "address":
                    for item in value.split(separator: ",") {
                        addresses.append(try WireGuardCIDR.parse(String(item), defaultHostPrefix: true))
                    }
                case "mtu":
                    guard let parsed = UInt16(value), parsed >= 576, parsed <= 9000 else {
                        throw WireGuardConfigError.invalidMTU(value)
                    }
                    mtu = parsed
                case "listenport":
                    guard let parsed = UInt16(value), parsed > 0 else {
                        throw WireGuardConfigError.invalidPort(value)
                    }
                    listenPort = parsed
                case "dns":
                    strippedDNS = true
                case "preup", "postup", "predown", "postdown":
                    strippedScripts = true
                default:
                    break
                }

            case .peer:
                guard var peer = currentPeer else { continue }
                switch key {
                case "publickey":
                    guard let hex = decodeKeyToHex(value) else {
                        throw WireGuardConfigError.invalidPeerPublicKey
                    }
                    peer.publicKeyBase64 = value
                    peer.publicKeyHex = hex
                case "presharedkey":
                    guard let hex = decodeKeyToHex(value) else {
                        throw WireGuardConfigError.invalidPresharedKey
                    }
                    peer.presharedKeyBase64 = value
                    peer.presharedKeyHex = hex
                case "endpoint":
                    let ep = try parseEndpoint(value)
                    peer.endpointHost = ep.host
                    peer.endpointPort = ep.port
                case "allowedips":
                    for item in value.split(separator: ",") {
                        peer.allowedIPs.append(try WireGuardCIDR.parse(String(item), defaultHostPrefix: false))
                    }
                case "persistentkeepalive":
                    if let parsed = UInt16(value) {
                        peer.persistentKeepalive = parsed
                    }
                default:
                    break
                }
                currentPeer = peer

            case .none:
                break
            }
        }
        finalizeCurrentPeer()

        guard sawInterface else { throw WireGuardConfigError.missingInterfaceSection }
        guard let privB64 = privateKeyBase64, let privHex = privateKeyHex else {
            throw WireGuardConfigError.missingPrivateKey
        }
        guard !addresses.isEmpty else { throw WireGuardConfigError.missingAddress }
        guard !peers.isEmpty else { throw WireGuardConfigError.missingPeerSection }

        let validatedPeers: [WireGuardPeerConfig] = try peers.map { p in
            guard let pubB64 = p.publicKeyBase64, let pubHex = p.publicKeyHex else {
                throw WireGuardConfigError.missingPeerPublicKey
            }
            guard let epHost = p.endpointHost, let epPort = p.endpointPort else {
                throw WireGuardConfigError.missingPeerEndpoint
            }
            guard !p.allowedIPs.isEmpty else {
                throw WireGuardConfigError.missingAllowedIPs
            }
            return WireGuardPeerConfig(
                publicKeyBase64: pubB64,
                publicKeyHex: pubHex,
                presharedKeyBase64: p.presharedKeyBase64,
                presharedKeyHex: p.presharedKeyHex,
                endpointHost: epHost,
                endpointPort: epPort,
                allowedIPs: p.allowedIPs,
                persistentKeepalive: p.persistentKeepalive ?? 25
            )
        }

        let iface = WireGuardInterfaceConfig(
            privateKeyBase64: privB64,
            privateKeyHex: privHex,
            addresses: addresses,
            mtu: mtu,
            listenPort: listenPort
        )
        return WireGuardTunnelConfig(
            interface: iface,
            peers: validatedPeers,
            strippedDNS: strippedDNS,
            strippedScripts: strippedScripts
        )
    }

    /// Reads either a `.conf` file or extracts a `.conf` entry from a `.zip` archive.
    /// Returns the parsed config, chosen entry name, and (for zips) all available `.conf` entries.
    public static func loadFromFile(
        at rawPath: String,
        preferredEntry: String? = nil
    ) throws -> (config: WireGuardTunnelConfig, sourceEntry: String, availableEntries: [String]) {
        let expanded = (rawPath as NSString).expandingTildeInPath
        let url = URL(fileURLWithPath: expanded).standardizedFileURL
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else {
            throw WireGuardConfigError.fileNotFound(url.path)
        }

        let attrs = try fm.attributesOfItem(atPath: url.path)
        let fileSize = (attrs[.size] as? Int) ?? 0
        // Reject oversized inputs (zips with hundreds of Mullvad configs are typically < 500 KB)
        let maxBytes = 10 * 1024 * 1024
        guard fileSize > 0, fileSize <= maxBytes else {
            throw WireGuardConfigError.fileTooLarge(fileSize)
        }

        if url.pathExtension.lowercased() == "zip" {
            let entries = try listConfEntriesInZip(at: url.path)
            guard !entries.isEmpty else {
                throw WireGuardConfigError.noConfigInArchive
            }
            let chosen = try selectZipEntry(entries: entries, preferred: preferredEntry)
            let confText = try extractEntryFromZip(at: url.path, entry: chosen)
            let parsed = try parse(confText)
            return (parsed, chosen, entries)
        } else {
            guard fileSize <= 256 * 1024 else {
                throw WireGuardConfigError.fileTooLarge(fileSize)
            }
            let text = try String(contentsOf: url, encoding: .utf8)
            let parsed = try parse(text)
            return (parsed, url.lastPathComponent, [url.lastPathComponent])
        }
    }

    public static func selectZipEntry(entries: [String], preferred: String?) throws -> String {
        if let preferred, !preferred.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let needle = preferred.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let needleWithExt = needle.hasSuffix(".conf") ? needle : "\(needle).conf"
            if let exact = entries.first(where: {
                let lower = $0.lowercased()
                let base = ($0 as NSString).lastPathComponent.lowercased()
                return lower == needle || lower == needleWithExt || base == needle || base == needleWithExt
            }) {
                return exact
            }
            if let partial = entries.first(where: {
                ($0 as NSString).lastPathComponent.lowercased().contains(needle)
            }) {
                return partial
            }
            throw WireGuardConfigError.entryNotFound(preferred, available: entries.map { ($0 as NSString).lastPathComponent })
        }

        // Default deterministic order: prefer lowest-numbered relay (e.g. *-001.conf), then alphabetical.
        let sorted = entries.sorted { a, b in
            let ba = (a as NSString).lastPathComponent.lowercased()
            let bb = (b as NSString).lastPathComponent.lowercased()
            let a001 = ba.contains("-001.")
            let b001 = bb.contains("-001.")
            if a001 != b001 { return a001 }
            return ba < bb
        }
        return sorted[0]
    }

    private static func listConfEntriesInZip(at zipPath: String) throws -> [String] {
        let (code, data, errText) = runUnzip(arguments: ["-Z1", zipPath], maxBytes: 1024 * 1024)
        guard code == 0, let text = String(data: data, encoding: .utf8) else {
            throw WireGuardConfigError.invalidArchive(errText.isEmpty ? "unzip exited with status \(code)" : errText)
        }
        return text
            .split(whereSeparator: \.isNewline)
            .map(String.init)
            .filter { entry in
                let lower = entry.lowercased()
                guard lower.hasSuffix(".conf") else { return false }
                guard !entry.hasPrefix("/"), !entry.contains(".."), !entry.hasPrefix("__MACOSX/") else { return false }
                let base = (entry as NSString).lastPathComponent
                guard !base.hasPrefix("._") else { return false }
                return true
            }
    }

    private static func extractEntryFromZip(at zipPath: String, entry: String) throws -> String {
        let (code, data, errText) = runUnzip(arguments: ["-p", zipPath, entry], maxBytes: 256 * 1024)
        guard code == 0, let text = String(data: data, encoding: .utf8), !text.isEmpty else {
            throw WireGuardConfigError.invalidArchive(errText.isEmpty ? "failed to extract \(entry)" : errText)
        }
        return text
    }

    private static func runUnzip(arguments: [String], maxBytes: Int) -> (Int32, Data, String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/unzip")
        proc.arguments = arguments
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
        } catch {
            return (-1, Data(), error.localizedDescription)
        }

        let lock = NSLock()
        var outData = Data()
        var errData = Data()
        let group = DispatchGroup()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let fh = outPipe.fileHandleForReading
            while true {
                let chunk = fh.availableData
                if chunk.isEmpty { break }
                lock.lock()
                if outData.count < maxBytes {
                    let remaining = maxBytes - outData.count
                    outData.append(chunk.prefix(remaining))
                }
                lock.unlock()
            }
            group.leave()
        }

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let fh = errPipe.fileHandleForReading
            while true {
                let chunk = fh.availableData
                if chunk.isEmpty { break }
                lock.lock()
                if errData.count < 16_384 {
                    errData.append(chunk)
                }
                lock.unlock()
            }
            group.leave()
        }

        proc.waitUntilExit()
        _ = group.wait(timeout: .now() + 5.0)
        let errText = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return (proc.terminationStatus, outData, errText)
    }

    /// Writes a sanitized `.conf` file strictly with `0600` permissions (never world/group readable).
    public static func writePrivateConf(_ content: String, to destination: URL) throws {
        let dir = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        let bytes = Array(content.utf8)
        let fd = Darwin.open(destination.path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno), userInfo: [
                NSLocalizedDescriptionKey: "Failed to open \(destination.path) for writing (errno \(errno))."
            ])
        }
        defer { Darwin.close(fd) }
        _ = Darwin.fchmod(fd, 0o600)
        try bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                }
                written += n
            }
        }
    }
}
