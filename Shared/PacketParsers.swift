import Foundation

// MARK: - TLS ClientHello SNI Parser

public enum TLSSNIParser {
    /// Extracts the TLS Server Name Indication (SNI) hostname from an outbound TLS ClientHello record.
    /// Returns nil cleanly if the data is not a TLS ClientHello or is truncated/malformed.
    public static func extractSNI(from data: Data) -> String? {
        let bytes = [UInt8](data)
        // Minimum TLS record header (5) + handshake header (4) + client version (2) + random (32) = 43 bytes
        guard bytes.count >= 43 else { return nil }

        // ContentType: Handshake (0x16)
        guard bytes[0] == 0x16 else { return nil }
        // TLS major version 0x03 (SSL 3.0 / TLS 1.0-1.3 record layer)
        guard bytes[1] == 0x03 else { return nil }

        let recordLength = Int(bytes[3]) << 8 | Int(bytes[4])
        let recordEnd = min(bytes.count, 5 + recordLength)
        guard recordEnd >= 9 else { return nil }

        // HandshakeType: ClientHello (0x01)
        var offset = 5
        guard bytes[offset] == 0x01 else { return nil }
        offset += 1

        let handshakeLength = (Int(bytes[offset]) << 16) | (Int(bytes[offset + 1]) << 8) | Int(bytes[offset + 2])
        offset += 3
        let handshakeEnd = min(recordEnd, offset + handshakeLength)

        // Skip ClientVersion (2) + Random (32)
        offset += 34
        guard offset < handshakeEnd else { return nil }

        // Session ID
        let sessionIDLen = Int(bytes[offset])
        offset += 1 + sessionIDLen
        guard offset + 2 <= handshakeEnd else { return nil }

        // Cipher Suites
        let cipherSuitesLen = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
        offset += 2 + cipherSuitesLen
        guard offset + 1 <= handshakeEnd else { return nil }

        // Compression Methods
        let compressionLen = Int(bytes[offset])
        offset += 1 + compressionLen
        guard offset + 2 <= handshakeEnd else { return nil }

        // Extensions
        let extensionsLen = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
        offset += 2
        let extensionsEnd = min(handshakeEnd, offset + extensionsLen)

        while offset + 4 <= extensionsEnd {
            let extType = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
            let extLen = (Int(bytes[offset + 2]) << 8) | Int(bytes[offset + 3])
            offset += 4
            guard offset + extLen <= extensionsEnd else { break }

            if extType == 0x0000 { // server_name
                guard extLen >= 2 else { return nil }
                let listLen = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
                var sniOffset = offset + 2
                let listEnd = min(offset + extLen, sniOffset + listLen)

                while sniOffset + 3 <= listEnd {
                    let nameType = bytes[sniOffset]
                    let nameLen = (Int(bytes[sniOffset + 1]) << 8) | Int(bytes[sniOffset + 2])
                    sniOffset += 3
                    guard sniOffset + nameLen <= listEnd else { break }
                    if nameType == 0x00 { // host_name
                        let slice = bytes[sniOffset..<(sniOffset + nameLen)]
                        if let host = String(bytes: slice, encoding: .ascii)?.trimmingCharacters(in: .whitespacesAndNewlines),
                           !host.isEmpty {
                            return host.lowercased()
                        }
                    }
                    sniOffset += nameLen
                }
                return nil
            }
            offset += extLen
        }
        return nil
    }
}

// MARK: - HTTP Host Header Parser

public enum HTTPHostParser {
    private static let methods = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "]

    /// Extracts the hostname from a plaintext HTTP/1.x request's `Host:` header (stripping any `:port`).
    public static func extractHost(from data: Data) -> String? {
        let prefixCount = min(data.count, 4096)
        guard prefixCount >= 16,
              let text = String(data: data.prefix(prefixCount), encoding: .utf8) ?? String(data: data.prefix(prefixCount), encoding: .isoLatin1) else {
            return nil
        }

        guard methods.contains(where: { text.hasPrefix($0) }) else {
            return nil
        }

        let lines = text.split(maxSplits: 40, omittingEmptySubsequences: false, whereSeparator: { $0.isNewline })
        for line in lines.dropFirst() {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { break }
            if trimmed.lowercased().hasPrefix("host:") {
                var value = trimmed.dropFirst(5).trimmingCharacters(in: .whitespaces)
                if value.hasPrefix("[") {
                    // IPv6 literal in Host header, e.g. [::1]:8080
                    if let closeBracket = value.firstIndex(of: "]") {
                        value = String(value[value.index(after: value.startIndex)..<closeBracket])
                    }
                } else if let colon = value.firstIndex(of: ":") {
                    value = String(value[..<colon])
                }
                return value.isEmpty ? nil : value.lowercased()
            }
        }
        return nil
    }
}

// MARK: - RFC 1035 DNS Wire Parser & Synthesizer

public struct DNSQuestion: Equatable, Sendable {
    public let txID: UInt16
    public let domain: String
    public let qtype: UInt16
    public let qclass: UInt16

    public var qtypeName: String {
        switch qtype {
        case 1: return "A"
        case 2: return "NS"
        case 5: return "CNAME"
        case 6: return "SOA"
        case 12: return "PTR"
        case 15: return "MX"
        case 16: return "TXT"
        case 28: return "AAAA"
        case 33: return "SRV"
        case 64: return "SVCB"
        case 65: return "HTTPS"
        default: return "TYPE\(qtype)"
        }
    }
}

public struct DNSAnswerRecord: Equatable, Sendable {
    public let domain: String
    public let ip: String
    public let ttl: UInt32
}

public enum DNSWireParser {
    /// Parses the first question from a raw DNS wire-format packet.
    public static func parseQuestion(from data: Data) -> DNSQuestion? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return nil }
        let txID = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
        let qdcount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard qdcount >= 1 else { return nil }

        guard let (name, nextOffset) = readDomainName(bytes: bytes, startOffset: 12),
              nextOffset + 4 <= bytes.count else {
            return nil
        }

        let qtype = (UInt16(bytes[nextOffset]) << 8) | UInt16(bytes[nextOffset + 1])
        let qclass = (UInt16(bytes[nextOffset + 2]) << 8) | UInt16(bytes[nextOffset + 3])
        return DNSQuestion(txID: txID, domain: name.lowercased(), qtype: qtype, qclass: qclass)
    }

    /// Extracts all A and AAAA answer records (with their query domain and TTL) from a raw DNS response.
    public static func parseAnswerIPs(from data: Data) -> [DNSAnswerRecord] {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return [] }

        let qdcount = Int((UInt16(bytes[4]) << 8) | UInt16(bytes[5]))
        let ancount = Int((UInt16(bytes[6]) << 8) | UInt16(bytes[7]))
        guard ancount > 0 else { return [] }

        var offset = 12
        var primaryQueryDomain: String?

        // Skip questions
        for idx in 0..<qdcount {
            guard let (qname, next) = readDomainName(bytes: bytes, startOffset: offset),
                  next + 4 <= bytes.count else {
                return []
            }
            if idx == 0 {
                primaryQueryDomain = qname.lowercased()
            }
            offset = next + 4
        }

        var results: [DNSAnswerRecord] = []
        for _ in 0..<ancount {
            guard let (rrName, next) = readDomainName(bytes: bytes, startOffset: offset),
                  next + 10 <= bytes.count else {
                break
            }
            let rtype = (UInt16(bytes[next]) << 8) | UInt16(bytes[next + 1])
            let ttl = (UInt32(bytes[next + 4]) << 24)
                | (UInt32(bytes[next + 5]) << 16)
                | (UInt32(bytes[next + 6]) << 8)
                | UInt32(bytes[next + 7])
            let rdlength = Int((UInt16(bytes[next + 8]) << 8) | UInt16(bytes[next + 9]))
            let rdataStart = next + 10
            guard rdataStart + rdlength <= bytes.count else { break }

            let effectiveDomain = primaryQueryDomain ?? rrName.lowercased()
            if rtype == 1 && rdlength == 4 {
                // IPv4 A record
                let ip = "\(bytes[rdataStart]).\(bytes[rdataStart + 1]).\(bytes[rdataStart + 2]).\(bytes[rdataStart + 3])"
                results.append(DNSAnswerRecord(domain: effectiveDomain, ip: ip, ttl: ttl))
            } else if rtype == 28 && rdlength == 16 {
                // IPv6 AAAA record
                var addr = in6_addr()
                withUnsafeMutableBytes(of: &addr) { dst in
                    for i in 0..<16 {
                        dst[i] = bytes[rdataStart + i]
                    }
                }
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    let ip = String(cString: buf)
                    results.append(DNSAnswerRecord(domain: effectiveDomain, ip: ip, ttl: ttl))
                }
            }
            offset = rdataStart + rdlength
        }

        return results
    }

    /// Synthesizes an RFC 1035 NXDOMAIN response for a blocked DNS query.
    public static func synthesizeBlockedResponse(for query: Data) -> Data? {
        let bytes = [UInt8](query)
        guard bytes.count >= 12 else { return nil }
        let qdcount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard qdcount >= 1 else { return nil }

        guard let (_, afterName) = readDomainName(bytes: bytes, startOffset: 12),
              afterName + 4 <= bytes.count else {
            return nil
        }

        let questionEnd = afterName + 4
        var response = [UInt8]()
        response.reserveCapacity(questionEnd)

        // Transaction ID
        response.append(bytes[0])
        response.append(bytes[1])

        // Flags: QR=1 (response), preserve RD bit from query, RA=1, RCODE=3 (NXDOMAIN)
        let rdBit = bytes[2] & 0x01
        response.append(0x80 | rdBit)
        response.append(0x83) // RA=1, RCODE=3 (NXDOMAIN)

        // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        response.append(contentsOf: [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])

        // Copy first question verbatim
        response.append(contentsOf: bytes[12..<questionEnd])
        return Data(response)
    }

    /// Synthesizes an RFC 1035 DNS response (A, AAAA, NODATA, or NXDOMAIN) for a query.
    /// Used when Tailscale MagicDNS (`100.100.100.100` / `fd7a:115c:a1e0::53`) is unreachable
    /// from inside the combined NEPacketTunnelProvider + NEDNSProxyProvider process due to
    /// macOS NECP's anti-routing-loop policy.
    public static func synthesizeAddressResponse(
        for query: Data,
        ipv4s: [String] = [],
        ipv6s: [String] = [],
        ttl: UInt32 = 30,
        rcode: UInt8 = 0
    ) -> Data? {
        let bytes = [UInt8](query)
        guard bytes.count >= 12 else { return nil }
        let qdcount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard qdcount >= 1 else { return nil }

        guard let (_, afterName) = readDomainName(bytes: bytes, startOffset: 12),
              afterName + 4 <= bytes.count else {
            return nil
        }

        let qtype = (UInt16(bytes[afterName]) << 8) | UInt16(bytes[afterName + 1])
        let questionEnd = afterName + 4

        var answerRRs: [[UInt8]] = []
        if rcode == 0 {
            if qtype == 1 { // A
                for ip in ipv4s {
                    var addr = in_addr()
                    if inet_pton(AF_INET, ip, &addr) == 1 {
                        var rr: [UInt8] = [
                            0xC0, 0x0C,             // Name pointer to question at offset 12
                            0x00, 0x01,             // TYPE = A (1)
                            0x00, 0x01,             // CLASS = IN (1)
                            UInt8((ttl >> 24) & 0xFF),
                            UInt8((ttl >> 16) & 0xFF),
                            UInt8((ttl >> 8) & 0xFF),
                            UInt8(ttl & 0xFF),
                            0x00, 0x04              // RDLENGTH = 4
                        ]
                        withUnsafeBytes(of: &addr) { raw in
                            rr.append(contentsOf: raw.prefix(4))
                        }
                        answerRRs.append(rr)
                    }
                }
            } else if qtype == 28 { // AAAA
                for ip in ipv6s {
                    var addr = in6_addr()
                    if inet_pton(AF_INET6, ip, &addr) == 1 {
                        var rr: [UInt8] = [
                            0xC0, 0x0C,             // Name pointer to question at offset 12
                            0x00, 0x1C,             // TYPE = AAAA (28)
                            0x00, 0x01,             // CLASS = IN (1)
                            UInt8((ttl >> 24) & 0xFF),
                            UInt8((ttl >> 16) & 0xFF),
                            UInt8((ttl >> 8) & 0xFF),
                            UInt8(ttl & 0xFF),
                            0x00, 0x10              // RDLENGTH = 16
                        ]
                        withUnsafeBytes(of: &addr) { raw in
                            rr.append(contentsOf: raw.prefix(16))
                        }
                        answerRRs.append(rr)
                    }
                }
            }
        }

        let ancount = UInt16(min(answerRRs.count, Int(UInt16.max)))
        var response = [UInt8]()
        response.reserveCapacity(questionEnd + answerRRs.reduce(0) { $0 + $1.count })

        // Transaction ID
        response.append(bytes[0])
        response.append(bytes[1])

        // Flags: QR=1, preserve RD, RA=1, RCODE
        let rdBit = bytes[2] & 0x01
        response.append(0x80 | rdBit)
        response.append(0x80 | (rcode & 0x0F))

        // QDCOUNT = 1, ANCOUNT, NSCOUNT = 0, ARCOUNT = 0
        response.append(contentsOf: [
            0x00, 0x01,
            UInt8((ancount >> 8) & 0xFF), UInt8(ancount & 0xFF),
            0x00, 0x00,
            0x00, 0x00
        ])

        // Copy first question verbatim
        response.append(contentsOf: bytes[12..<questionEnd])

        // Append answer RRs
        for rr in answerRRs {
            response.append(contentsOf: rr)
        }
        return Data(response)
    }

    /// True if `host` is a Tailscale MagicDNS resolver address (`100.100.100.100` or `fd7a:115c:a1e0::53`).
    public static func isTailscaleMagicDNSAddress(_ host: String) -> Bool {
        let cleaned = host
            .trimmingCharacters(in: CharacterSet(charactersIn: "[] \t\n\r"))
            .split(separator: "%", maxSplits: 1)
            .first
            .map { String($0).lowercased() } ?? ""
        return cleaned == "100.100.100.100" || cleaned == "fd7a:115c:a1e0::53"
    }

    /// Reads an RFC 1035 domain name with safe compression pointer resolution.
    private static func readDomainName(bytes: [UInt8], startOffset: Int) -> (String, Int)? {
        var labels: [String] = []
        var offset = startOffset
        var jumped = false
        var endOffset = startOffset
        var jumps = 0

        while offset < bytes.count {
            let length = Int(bytes[offset])
            if length == 0 {
                if !jumped {
                    endOffset = offset + 1
                }
                return (labels.joined(separator: "."), endOffset)
            }

            if (length & 0xC0) == 0xC0 {
                // Compression pointer
                guard offset + 1 < bytes.count else { return nil }
                let pointer = ((length & 0x3F) << 8) | Int(bytes[offset + 1])
                guard pointer < bytes.count else { return nil }
                if !jumped {
                    endOffset = offset + 2
                    jumped = true
                }
                jumps += 1
                if jumps > 16 { return nil } // Prevent pointer loop
                offset = pointer
            } else if (length & 0xC0) == 0 {
                offset += 1
                guard offset + length <= bytes.count else { return nil }
                let slice = bytes[offset..<(offset + length)]
                guard let label = String(bytes: slice, encoding: .utf8) else { return nil }
                labels.append(label)
                offset += length
            } else {
                return nil
            }
        }
        return nil
    }
}

// MARK: - Filter Peek Accumulation (split TLS ClientHello / HTTP request head)

public enum PeekAccumulation {
    /// Total bytes the filter will buffer while peeking for SNI/Host.
    public static let maxPeekBytes = 4096
    /// Max outbound chunks examined per flow before deciding without a hostname.
    /// Bounds the stall for flows that trickle bytes or never produce a parseable
    /// ClientHello/HTTP head: after this many chunks we decide on whatever we have
    /// (plus DNS-cache attribution), exactly as the single-chunk peek did before.
    public static let maxPeekChunks = 8

    /// Splices a newly delivered chunk into the accumulated peek buffer by offset.
    /// `readOffset` is the framework's readBytesStartOffset for the chunk: bytes
    /// before it are already buffered (re-delivered overlap is dropped), bytes at
    /// or after the current end are appended.
    public static func splicedBuffer(existing: Data, chunk: Data, readOffset: Int) -> Data {
        guard readOffset >= 0 else { return existing }
        if readOffset >= existing.count {
            return existing + chunk
        }
        let overlap = existing.count - readOffset
        guard chunk.count > overlap else { return existing }
        return existing + chunk.dropFirst(overlap)
    }

    /// Returns true only when `buffer` could still become a complete TLS ClientHello
    /// or HTTP request head if more outbound chunks arrive. Non-TLS / non-HTTP
    /// traffic (SSH, raw TCP, custom binary protocols) returns false so it is
    /// decided immediately on chunk 1 with zero bytes leaked onto the wire.
    public static func couldBeIncompleteProtocolHeader(_ buffer: Data) -> Bool {
        guard !buffer.isEmpty else { return true }
        return couldBeIncompleteTLSClientHello(buffer) || couldBeIncompleteHTTPRequest(buffer)
    }

    private static func couldBeIncompleteTLSClientHello(_ buffer: Data) -> Bool {
        let bytes = [UInt8](buffer)
        // Byte 0: TLS Handshake record content type (0x16)
        guard bytes[0] == 0x16 else { return false }
        // Byte 1: TLS record major version (0x03 covers SSL 3.0 through TLS 1.3)
        if bytes.count >= 2, bytes[1] != 0x03 { return false }
        // Byte 2: TLS record minor version (0x00 .. 0x04)
        if bytes.count >= 3, bytes[2] > 0x04 { return false }
        // Byte 5: HandshakeType ClientHello (0x01)
        if bytes.count >= 6, bytes[5] != 0x01 { return false }
        // If we already hold the full first TLS record and SNI extraction returned nil,
        // more chunks cannot reveal an SNI in this record.
        if bytes.count >= 5 {
            let recordLen = (Int(bytes[3]) << 8) | Int(bytes[4])
            if recordLen == 0 || bytes.count >= 5 + recordLen {
                return false
            }
        }
        return true
    }

    private static let httpMethodPrefixes: [String] = [
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "
    ]

    private static func couldBeIncompleteHTTPRequest(_ buffer: Data) -> Bool {
        for b in buffer {
            let ok = (b >= 0x20 && b <= 0x7E) || b == 0x0D || b == 0x0A || b == 0x09
            if !ok { return false }
        }
        guard let text = String(data: buffer, encoding: .ascii) else { return false }
        if text.contains("\r\n\r\n") || text.contains("\n\n") {
            return false
        }
        return httpMethodPrefixes.contains { method in
            text.hasPrefix(method) || method.hasPrefix(text)
        }
    }

    /// Whether another peek round is worthwhile: nothing parsed yet (caller checks),
    /// the buffer grew on this call (prevents spin-loops on re-delivered buffers),
    /// bytes still look like an incomplete TLS ClientHello or HTTP request head,
    /// and both buffer size and chunk count remain under their caps.
    public static func shouldContinuePeeking(buffer: Data, growth: Int, chunkCount: Int) -> Bool {
        growth > 0
            && buffer.count < maxPeekBytes
            && chunkCount < maxPeekChunks
            && couldBeIncompleteProtocolHeader(buffer)
    }
}

// MARK: - RFC 1035 TCP Framing (2-byte length prefix)

public enum DNSMessageFramer {
    /// Extracts the first complete length-prefixed message from `buffer`, if present.
    /// Returns nil when fewer than 2 (length) or 2+length (payload) bytes are buffered.
    /// Callers must drain repeatedly: a buffer arrived from readData may contain
    /// several pipelined messages, and waiting for the next read before answering
    /// the ones already buffered stalls clients that pipeline and then wait.
    public static func nextMessage(in buffer: Data) -> (message: Data, remaining: Data)? {
        guard buffer.count >= 2 else { return nil }
        let length = (Int(buffer[buffer.startIndex]) << 8) | Int(buffer[buffer.startIndex + 1])
        guard buffer.count >= 2 + length else { return nil }
        let message = Data(buffer[buffer.startIndex + 2 ..< buffer.startIndex + 2 + length])
        let remaining = Data(buffer.dropFirst(2 + length))
        return (message, remaining)
    }
}
