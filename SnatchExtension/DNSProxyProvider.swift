import Foundation
import Network
import NetworkExtension
import os.log

final class DNSProxyProvider: NEDNSProxyProvider {
    private let logger = Logger(subsystem: SharedConstants.extensionBundleID, category: "dns")
    private let workQueue = DispatchQueue(label: "dev.drcmda.snatch.dns.work", attributes: .concurrent)
    /// Bounds concurrent upstream queries (tasks + NWConnections) so a query
    /// flood cannot exhaust extension resources. Released in finishQuery.
    private let upstreamLimiter = UpstreamQueryLimiter(limit: SharedConstants.maxConcurrentUpstreamDNS)
    private lazy var dohSession: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 5.0
        cfg.timeoutIntervalForResource = 6.0
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.httpMaximumConnectionsPerHost = 16
        return URLSession(configuration: cfg)
    }()

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        logger.info("Snatch DNSProxyProvider started")
        ExtensionCore.shared.setDNSProxyRunning(true)
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        logger.info("Snatch DNSProxyProvider stopping (reason=\(reason.rawValue))")
        ExtensionCore.shared.setDNSProxyRunning(false)
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        if let udpFlow = flow as? NEAppProxyUDPFlow {
            handleUDPFlow(udpFlow)
            return true
        }
        if let tcpFlow = flow as? NEAppProxyTCPFlow {
            handleTCPFlow(tcpFlow)
            return true
        }
        return false
    }

    // MARK: - UDP DNS Flow

    private func handleUDPFlow(_ flow: NEAppProxyUDPFlow) {
        let process = ProcessInspector.inspect(auditTokenData: flow.metaData.sourceAppAuditToken)
        flow.open(withLocalFlowEndpoint: nil) { [weak self] error in
            if let error {
                self?.logger.error("Failed to open UDP DNS flow: \(error.localizedDescription, privacy: .public)")
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            self?.readNextUDPDatagrams(from: flow, process: process)
        }
    }

    private func readNextUDPDatagrams(from flow: NEAppProxyUDPFlow, process: ProcessIdentity) {
        flow.readDatagrams { [weak self] (datagrams: [(Data, Network.NWEndpoint)]?, error: Error?) in
            guard let self else { return }
            if let error {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            guard let datagrams, !datagrams.isEmpty else {
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
                return
            }

            let group = DispatchGroup()
            for (queryData, remoteEndpoint) in datagrams {
                group.enter()
                self.resolveQuery(
                    queryData,
                    originalEndpoint: remoteEndpoint,
                    process: process
                ) { responseData in
                    if let responseData {
                        flow.writeDatagrams([(responseData, remoteEndpoint)]) { _ in
                            group.leave()
                        }
                    } else {
                        group.leave()
                    }
                }
            }

            group.notify(queue: self.workQueue) { [weak self] in
                self?.readNextUDPDatagrams(from: flow, process: process)
            }
        }
    }

    // MARK: - TCP DNS Flow (RFC 1035 2-byte length prefix)

    private func handleTCPFlow(_ flow: NEAppProxyTCPFlow) {
        let process = ProcessInspector.inspect(auditTokenData: flow.metaData.sourceAppAuditToken)
        let remoteEndpoint = flow.remoteFlowEndpoint
        flow.open(withLocalFlowEndpoint: nil) { [weak self] error in
            if let error {
                self?.logger.error("Failed to open TCP DNS flow: \(error.localizedDescription, privacy: .public)")
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            self?.readNextTCPMessage(from: flow, buffer: Data(), remoteEndpoint: remoteEndpoint, process: process)
        }
    }

    private func readNextTCPMessage(
        from flow: NEAppProxyTCPFlow,
        buffer: Data,
        remoteEndpoint: Network.NWEndpoint,
        process: ProcessIdentity
    ) {
        // Drain first: pipelined clients may already have sent several complete
        // messages in one segment. Answering buffered messages only after the
        // next readData would stall until the client sends something else.
        if let (queryData, remaining) = DNSMessageFramer.nextMessage(in: buffer) {
            resolveQuery(queryData, originalEndpoint: remoteEndpoint, process: process) { [weak self] responseData in
                guard let self else { return }
                guard let responseData else {
                    flow.closeReadWithError(nil)
                    flow.closeWriteWithError(nil)
                    return
                }
                var framed = Data(capacity: 2 + responseData.count)
                framed.append(UInt8((responseData.count >> 8) & 0xFF))
                framed.append(UInt8(responseData.count & 0xFF))
                framed.append(responseData)

                flow.write(framed) { writeError in
                    if let writeError {
                        flow.closeReadWithError(writeError)
                        flow.closeWriteWithError(writeError)
                        return
                    }
                    self.readNextTCPMessage(from: flow, buffer: remaining, remoteEndpoint: remoteEndpoint, process: process)
                }
            }
            return
        }

        flow.readData { [weak self] chunk, error in
            guard let self else { return }
            if let error {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            guard let chunk, !chunk.isEmpty else {
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
                return
            }

            var accumulated = buffer
            accumulated.append(chunk)
            self.readNextTCPMessage(from: flow, buffer: accumulated, remoteEndpoint: remoteEndpoint, process: process)
        }
    }

    // MARK: - Query Routing (Blocklist -> Local Bypass -> DoH / DoT)

    private func resolveQuery(
        _ queryData: Data,
        originalEndpoint: Network.NWEndpoint,
        process: ProcessIdentity,
        completion: @escaping (Data?) -> Void
    ) {
        let start = CFAbsoluteTimeGetCurrent()
        let question = DNSWireParser.parseQuestion(from: queryData)
        let domain = question?.domain ?? "<unknown>"
        let qtype = question?.qtypeName ?? "?"
        let (dnsConfig, blockReason) = ExtensionCore.shared.dnsConfigAndBlockReason(for: question?.domain)

        // 1. Check DNS blocklist (manual + subscribed lists, respecting allowlist)
        if let blockReason {
            let blocked = DNSWireParser.synthesizeBlockedResponse(for: queryData)
            let latencyMs = (CFAbsoluteTimeGetCurrent() - start) * 1000.0
            ExtensionCore.shared.recordDNS(DNSLogEntry(
                domain: domain,
                queryType: qtype,
                process: process,
                action: "blocked",
                upstream: blockReason,
                resolvedIPs: [],
                latencyMs: latencyMs
            ))
            completion(blocked)
            return
        }

        // Bound concurrent upstream work (all paths below funnel through
        // finishQuery, which releases). Blocked queries above never acquire.
        guard upstreamLimiter.acquire() else {
            let latencyMs = (CFAbsoluteTimeGetCurrent() - start) * 1000.0
            ExtensionCore.shared.recordDNS(DNSLogEntry(
                domain: domain,
                queryType: qtype,
                process: process,
                action: "error",
                upstream: "upstream_limit_exceeded",
                resolvedIPs: [],
                latencyMs: latencyMs
            ))
            completion(nil)
            return
        }

        // 2. Local / LAN / Tailscale MagicDNS / split-DNS passthrough or system mode
        let targetResolverIP = Self.endpointHostString(originalEndpoint)
        let isLocalOrTailscaleResolver = targetResolverIP.map { RuleEngine.isLocalOrTailscaleDNSResolverIP($0) } ?? false
        if !dnsConfig.enabled
            || dnsConfig.upstreamMode == .system
            || isLocalOrTailscaleResolver
            || (question != nil && RuleEngine.isLocalBypassDomain(question!.domain, bypassSuffixes: dnsConfig.bypassLocalDomains)) {
            forwardPlainUDP(queryData, to: originalEndpoint) { responseData in
                self.finishQuery(
                    domain: domain,
                    qtype: qtype,
                    process: process,
                    action: "local_passthrough",
                    upstream: originalEndpoint.debugDescription,
                    start: start,
                    responseData: responseData,
                    completion: completion
                )
            }
            return
        }

        // 3. Encrypted DNS upstream (DoH or DoT)
        switch dnsConfig.upstreamMode {
        case .doh:
            forwardDoH(queryData, urlString: dnsConfig.dohURL) { responseData in
                self.finishQuery(
                    domain: domain,
                    qtype: qtype,
                    process: process,
                    action: responseData != nil ? "forwarded" : "error",
                    upstream: dnsConfig.dohURL,
                    start: start,
                    responseData: responseData,
                    completion: completion
                )
            }

        case .dot:
            forwardDoT(
                queryData,
                host: dnsConfig.dotHost,
                port: dnsConfig.dotPort,
                serverName: dnsConfig.dotServerName
            ) { responseData in
                self.finishQuery(
                    domain: domain,
                    qtype: qtype,
                    process: process,
                    action: responseData != nil ? "forwarded" : "error",
                    upstream: "tls://\(dnsConfig.dotHost):\(dnsConfig.dotPort)",
                    start: start,
                    responseData: responseData,
                    completion: completion
                )
            }

        case .system:
            forwardPlainUDP(queryData, to: originalEndpoint) { responseData in
                self.finishQuery(
                    domain: domain,
                    qtype: qtype,
                    process: process,
                    action: "local_passthrough",
                    upstream: originalEndpoint.debugDescription,
                    start: start,
                    responseData: responseData,
                    completion: completion
                )
            }
        }
    }

    private func finishQuery(
        domain: String,
        qtype: String,
        process: ProcessIdentity,
        action: String,
        upstream: String,
        start: CFAbsoluteTime,
        responseData: Data?,
        completion: @escaping (Data?) -> Void
    ) {
        // Every acquired upstream query funnels through here exactly once.
        upstreamLimiter.release()
        let latencyMs = (CFAbsoluteTimeGetCurrent() - start) * 1000.0
        var resolvedIPs: [String] = []
        if let responseData {
            let answers = DNSWireParser.parseAnswerIPs(from: responseData)
            for ans in answers {
                resolvedIPs.append(ans.ip)
                ExtensionCore.shared.recordDNSResolution(domain: ans.domain, ip: ans.ip, ttl: ans.ttl)
            }
        }

        ExtensionCore.shared.recordDNS(DNSLogEntry(
            domain: domain,
            queryType: qtype,
            process: process,
            action: action,
            upstream: upstream,
            resolvedIPs: resolvedIPs,
            latencyMs: latencyMs
        ))
        completion(responseData)
    }

    // MARK: - Transports

    private func forwardDoH(_ queryData: Data, urlString: String, completion: @escaping (Data?) -> Void) {
        guard let url = URL(string: urlString) else {
            completion(nil)
            return
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        request.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        request.httpBody = queryData

        let task = dohSession.dataTask(with: request) { data, response, error in
            if error != nil {
                completion(nil)
                return
            }
            if let http = response as? HTTPURLResponse, http.statusCode == 200, let data, !data.isEmpty {
                completion(data)
            } else {
                completion(nil)
            }
        }
        task.resume()
    }

    private func forwardDoT(
        _ queryData: Data,
        host: String,
        port: UInt16,
        serverName: String,
        completion: @escaping (Data?) -> Void
    ) {
        guard let nwPort = Network.NWEndpoint.Port(rawValue: port) else {
            completion(nil)
            return
        }

        let tlsOptions = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, serverName)
        let params = NWParameters(tls: tlsOptions)
        let connection = NWConnection(host: Network.NWEndpoint.Host(host), port: nwPort, using: params)

        let lock = NSLock()
        var completed = false
        let finishOnce: (Data?) -> Void = { data in
            lock.lock()
            guard !completed else {
                lock.unlock()
                return
            }
            completed = true
            lock.unlock()
            connection.cancel()
            completion(data)
        }

        workQueue.asyncAfter(deadline: .now() + 5.0) {
            finishOnce(nil)
        }

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                var framed = Data(capacity: 2 + queryData.count)
                framed.append(UInt8((queryData.count >> 8) & 0xFF))
                framed.append(UInt8(queryData.count & 0xFF))
                framed.append(queryData)

                connection.send(content: framed, completion: .contentProcessed { sendErr in
                    if sendErr != nil {
                        finishOnce(nil)
                        return
                    }
                    // Read 2-byte DNS length header
                    connection.receive(minimumIncompleteLength: 2, maximumLength: 2) { lenData, _, _, err in
                        guard err == nil, let lenData, lenData.count == 2 else {
                            finishOnce(nil)
                            return
                        }
                        let respLen = (Int(lenData[0]) << 8) | Int(lenData[1])
                        guard respLen > 0 && respLen <= 65535 else {
                            finishOnce(nil)
                            return
                        }
                        connection.receive(minimumIncompleteLength: respLen, maximumLength: respLen) { body, _, _, bodyErr in
                            guard bodyErr == nil, let body, body.count == respLen else {
                                finishOnce(nil)
                                return
                            }
                            finishOnce(body)
                        }
                    }
                })
            case .failed, .cancelled:
                finishOnce(nil)
            default:
                break
            }
        }
        connection.start(queue: workQueue)
    }

    private func forwardPlainUDP(
        _ queryData: Data,
        to endpoint: Network.NWEndpoint,
        completion: @escaping (Data?) -> Void
    ) {
        let connection = NWConnection(to: endpoint, using: .udp)
        let lock = NSLock()
        var completed = false
        let finishOnce: (Data?) -> Void = { data in
            lock.lock()
            guard !completed else {
                lock.unlock()
                return
            }
            completed = true
            lock.unlock()
            connection.cancel()
            completion(data)
        }

        workQueue.asyncAfter(deadline: .now() + 4.0) {
            finishOnce(nil)
        }

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                connection.send(content: queryData, completion: .contentProcessed { sendErr in
                    if sendErr != nil {
                        finishOnce(nil)
                        return
                    }
                    connection.receiveMessage { data, _, _, err in
                        guard err == nil, let data, !data.isEmpty else {
                            finishOnce(nil)
                            return
                        }
                        finishOnce(data)
                    }
                })
            case .failed, .cancelled:
                finishOnce(nil)
            default:
                break
            }
        }
        connection.start(queue: workQueue)
    }

    private static func endpointHostString(_ endpoint: Network.NWEndpoint) -> String? {
        guard case .hostPort(let host, _) = endpoint else { return nil }
        switch host {
        case .ipv4(let addr):
            return "\(addr)"
        case .ipv6(let addr):
            let s = "\(addr)"
            if let pct = s.firstIndex(of: "%") {
                return String(s[..<pct])
            }
            return s
        case .name(let name, _):
            return name
        @unknown default:
            return nil
        }
    }
}
