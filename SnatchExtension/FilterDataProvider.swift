import Foundation
import Network
import NetworkExtension
import os.log

/// Reference type: the buffer/chunk state mutates across peek rounds while the
/// context stays registered in peekContexts (all access under peekQueue).
private final class PeekFlowContext {
    let process: ProcessIdentity
    let remoteIP: String
    let remotePort: UInt16
    let networkProtocol: String
    /// Accumulated outbound bytes across peek chunks (split ClientHello support).
    var buffer = Data()
    var chunkCount = 0

    init(process: ProcessIdentity, remoteIP: String, remotePort: UInt16, networkProtocol: String) {
        self.process = process
        self.remoteIP = remoteIP
        self.remotePort = remotePort
        self.networkProtocol = networkProtocol
    }
}

final class FilterDataProvider: NEFilterDataProvider {
    private let logger = Logger(subsystem: SharedConstants.extensionBundleID, category: "filter")
    private let peekQueue = DispatchQueue(label: "dev.drcmda.snatch.filter.peek")
    private var peekContexts: [UUID: PeekFlowContext] = [:]

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        let outboundAny = NENetworkRule(
            remoteNetworkEndpoint: nil,
            remotePrefix: 0,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .outbound
        )
        let filterRule = NEFilterRule(networkRule: outboundAny, action: .filterData)
        let settings = NEFilterSettings(rules: [filterRule], defaultAction: .allow)

        apply(settings) { [weak self] error in
            if let error {
                self?.logger.error("Failed to apply filter settings: \(error.localizedDescription, privacy: .public)")
            } else {
                ExtensionCore.shared.setFilterRunning(true)
                self?.logger.info("Snatch FilterDataProvider started")
            }
            completionHandler(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        logger.info("Snatch FilterDataProvider stopping (reason=\(reason.rawValue))")
        ExtensionCore.shared.setFilterRunning(false)
        ExtensionCore.shared.cancelAllPending(fallback: .allow)
        peekQueue.sync { peekContexts.removeAll() }
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow,
              socketFlow.direction == .outbound else {
            return .allow()
        }

        let (remoteIP, remotePort) = extractEndpoint(from: socketFlow)
        let proto = protocolName(for: socketFlow.socketProtocol)

        // Immediate loopback fast path before any audit-token inspection
        if RuleEngine.isLoopbackIP(remoteIP) {
            return .allow()
        }

        let process = ProcessInspector.inspect(
            auditTokenData: socketFlow.sourceAppAuditToken,
            responsibleTokenData: socketFlow.sourceProcessAuditToken
        )

        var hostname: String?
        var hostnameSource: String?
        if let flowHost = socketFlow.remoteHostname, !flowHost.isEmpty {
            hostname = RuleEngine.normalizeDomain(flowHost)
            hostnameSource = "flow"
        } else if let cached = ExtensionCore.shared.lookupDomain(forIP: remoteIP) {
            hostname = cached
            hostnameSource = "dns_cache"
        }

        let (config, compiledRules, agentConnected, hostConnected, controlPlane) = ExtensionCore.shared.currentPolicyState()

        let isTCP = socketFlow.socketProtocol == IPPROTO_TCP
        let needsPeek = RuleEngine.needsHostnamePeek(
            knownHostname: hostname,
            hostnameSource: hostnameSource,
            isTCP: isTCP
        )
        // Do not let unverified DNS-cache attribution decide TCP domain rules
        // sight-unseen: shared CDN IPs make IP->name ambiguous until TLS SNI
        // or HTTP Host confirms the target hostname.
        let evalHostname = needsPeek ? nil : hostname

        if let eval = RuleEngine.evaluate(
            process: process,
            remoteIP: remoteIP,
            remoteHostname: evalHostname,
            remotePort: remotePort,
            networkProtocol: proto,
            compiledRules: compiledRules,
            config: config,
            activeControlPlane: controlPlane
        ) {
            let isUnconditionalFastPath =
                eval.reason == "loopback_fastpath"
                || eval.reason == "snatch_self"
                || eval.reason == "pine_control_plane"
                || eval.reason == "mode_allow_all"

            // If a broader allow matched without a confirmed hostname, still peek
            // when a domain-scoped deny rule applies to this process.
            let deferForDomainDeny = needsPeek
                && !isUnconditionalFastPath
                && eval.action == .allow
                && compiledRules.hasApplicableDomainDenyRule(process: process)

            if !deferForDomainDeny {
                if eval.reason != "loopback_fastpath" && eval.reason != "snatch_self" && eval.reason != "pine_control_plane" {
                    ExtensionCore.shared.recordConnection(ConnectionEvent(
                        process: process,
                        remoteIP: remoteIP,
                        remoteHostname: hostname,
                        hostnameSource: hostnameSource,
                        remotePort: remotePort,
                        networkProtocol: proto,
                        action: eval.action == .allow ? "allowed" : "denied",
                        matchedRuleID: eval.matchedRule?.id,
                        reason: eval.reason
                    ))
                }
                return eval.action == .allow ? .allow() : .drop()
            }
        }

        // Fail-open when in ask_pine mode with no Pine agent subscribed over SSE so the Mac never stalls.
        if config.mode == .askPine && !agentConnected {
            ExtensionCore.shared.recordConnection(ConnectionEvent(
                process: process,
                remoteIP: remoteIP,
                remoteHostname: hostname,
                hostnameSource: hostnameSource,
                remotePort: remotePort,
                networkProtocol: proto,
                action: "allowed",
                reason: "ask_pine_no_agent_connected"
            ))
            return .allow()
        }

        // Peek the first outbound chunk (TLS SNI / HTTP Host) when the hostname is
        // unknown or only DNS-cache-attributed — unless peeking cannot alter the verdict.
        let shouldPeek: Bool
        if !needsPeek {
            shouldPeek = false
        } else if compiledRules.hasApplicableDomainRule(process: process) {
            shouldPeek = true
        } else {
            switch config.mode {
            case .allowAll, .silentAllow, .silentDeny:
                shouldPeek = false
            case .smartGuard, .askUser:
                // If DNS already attributed a hostname and the flow is routine Tier-2
                // even with hostname == nil, SNI cannot flip any rule or risk check.
                let routineTier2 = hostname != nil
                    && RuleEngine.smartGuardSuspicionReason(
                        process: process,
                        remoteIP: remoteIP,
                        remoteHostname: nil,
                        remotePort: remotePort
                    ) == nil
                shouldPeek = !routineTier2
            case .askPine:
                shouldPeek = true
            }
        }

        if shouldPeek {
            let ctx = PeekFlowContext(
                process: process,
                remoteIP: remoteIP,
                remotePort: remotePort,
                networkProtocol: proto
            )
            peekQueue.sync { peekContexts[socketFlow.identifier] = ctx }
            return .filterDataVerdict(
                withFilterInbound: false,
                peekInboundBytes: 0,
                filterOutbound: true,
                peekOutboundBytes: PeekAccumulation.maxPeekBytes
            )
        }

        return verdictForUnknownNewFlow(
            flow: socketFlow,
            mode: config.mode,
            agentConnected: agentConnected,
            hostConnected: hostConnected,
            process: process,
            remoteIP: remoteIP,
            remoteHostname: hostname,
            hostnameSource: hostnameSource,
            remotePort: remotePort,
            networkProtocol: proto
        )
    }

    override func handleOutboundData(
        from flow: NEFilterFlow,
        readBytesStartOffset offset: Int,
        readBytes: Data
    ) -> NEFilterDataVerdict {
        // Single lock acquisition for lookup, accumulation, SNI/Host extraction, and
        // unregistering once we have a hostname or hit the peek stop condition.
        enum PeekAction {
            case notTracking
            case continuePeeking
            case ready(PeekFlowContext, hostname: String?, hostnameSource: String?)
        }

        let action: PeekAction = peekQueue.sync {
            guard let ctx = peekContexts[flow.identifier] else {
                return .notTracking
            }
            let before = ctx.buffer.count
            ctx.buffer = PeekAccumulation.splicedBuffer(existing: ctx.buffer, chunk: readBytes, readOffset: offset)
            ctx.chunkCount += 1

            var hostname: String?
            var hostnameSource: String?
            if let sni = TLSSNIParser.extractSNI(from: ctx.buffer) {
                hostname = sni
                hostnameSource = "tls_sni"
            } else if let httpHost = HTTPHostParser.extractHost(from: ctx.buffer) {
                hostname = httpHost
                hostnameSource = "http_host"
            }

            if hostname == nil && PeekAccumulation.shouldContinuePeeking(
                buffer: ctx.buffer,
                growth: ctx.buffer.count - before,
                chunkCount: ctx.chunkCount
            ) {
                return .continuePeeking
            }

            peekContexts.removeValue(forKey: flow.identifier)
            return .ready(ctx, hostname: hostname, hostnameSource: hostnameSource)
        }

        switch action {
        case .notTracking:
            return .allow()
        case .continuePeeking:
            return NEFilterDataVerdict(
                passBytes: 0,
                peekBytes: PeekAccumulation.maxPeekBytes
            )
        case .ready(let ctx, var hostname, var hostnameSource):
            if hostname == nil, let cached = ExtensionCore.shared.lookupDomain(forIP: ctx.remoteIP) {
                hostname = cached
                hostnameSource = "dns_cache"
            }
            return decideAfterPeek(
                flow: flow,
                ctx: ctx,
                hostname: hostname,
                hostnameSource: hostnameSource,
                allowPause: true
            )
        }
    }

    override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        // Snapshot the buffer inside the same sync that unregisters the context,
        // so a racing handleOutboundData call cannot mutate it while we read.
        let removed: (context: PeekFlowContext, buffer: Data)? = peekQueue.sync {
            guard let ctx = peekContexts.removeValue(forKey: flow.identifier) else { return nil }
            return (ctx, ctx.buffer)
        }
        // A context still registered at complete time means outbound EOF arrived
        // while we were still holding a partial TLS/HTTP header (passBytes: 0).
        // Evaluate rules/mode instead of blindly allowing so denied/suspicious
        // flows never slip through on half-close.
        if let removed, !removed.buffer.isEmpty {
            let ctx = removed.context
            var hostname: String?
            var hostnameSource: String?
            if let sni = TLSSNIParser.extractSNI(from: removed.buffer) {
                hostname = sni
                hostnameSource = "tls_sni"
            } else if let httpHost = HTTPHostParser.extractHost(from: removed.buffer) {
                hostname = httpHost
                hostnameSource = "http_host"
            } else if let cached = ExtensionCore.shared.lookupDomain(forIP: ctx.remoteIP) {
                hostname = cached
                hostnameSource = "dns_cache"
            }
            return decideAfterPeek(
                flow: flow,
                ctx: ctx,
                hostname: hostname,
                hostnameSource: hostnameSource,
                allowPause: false
            )
        }
        return .allow()
    }

    private func decideAfterPeek(
        flow: NEFilterFlow,
        ctx: PeekFlowContext,
        hostname: String?,
        hostnameSource: String?,
        allowPause: Bool
    ) -> NEFilterDataVerdict {
        let (config, compiledRules, agentConnected, hostConnected, controlPlane) = ExtensionCore.shared.currentPolicyState()

        if let eval = RuleEngine.evaluate(
            process: ctx.process,
            remoteIP: ctx.remoteIP,
            remoteHostname: hostname,
            remotePort: ctx.remotePort,
            networkProtocol: ctx.networkProtocol,
            compiledRules: compiledRules,
            config: config,
            activeControlPlane: controlPlane
        ) {
            ExtensionCore.shared.recordConnection(ConnectionEvent(
                process: ctx.process,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                hostnameSource: hostnameSource,
                remotePort: ctx.remotePort,
                networkProtocol: ctx.networkProtocol,
                action: eval.action == .allow ? "allowed" : "denied",
                matchedRuleID: eval.matchedRule?.id,
                reason: eval.reason
            ))
            return eval.action == .allow ? .allow() : .drop()
        }

        switch config.mode {
        case .allowAll, .silentAllow:
            ExtensionCore.shared.recordConnection(ConnectionEvent(
                process: ctx.process,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                hostnameSource: hostnameSource,
                remotePort: ctx.remotePort,
                networkProtocol: ctx.networkProtocol,
                action: "allowed",
                reason: "mode_\(config.mode.rawValue)"
            ))
            return .allow()

        case .silentDeny:
            ExtensionCore.shared.recordConnection(ConnectionEvent(
                process: ctx.process,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                hostnameSource: hostnameSource,
                remotePort: ctx.remotePort,
                networkProtocol: ctx.networkProtocol,
                action: "denied",
                reason: "mode_silent_deny"
            ))
            return .drop()

        case .smartGuard:
            if let risk = RuleEngine.smartGuardSuspicionReason(
                process: ctx.process,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                remotePort: ctx.remotePort
            ) {
                guard agentConnected else {
                    ExtensionCore.shared.recordConnection(ConnectionEvent(
                        process: ctx.process,
                        remoteIP: ctx.remoteIP,
                        remoteHostname: hostname,
                        hostnameSource: hostnameSource,
                        remotePort: ctx.remotePort,
                        networkProtocol: ctx.networkProtocol,
                        action: "allowed",
                        reason: "smart_guard_no_agent:\(risk)"
                    ))
                    return .allow()
                }
                guard allowPause else {
                    ExtensionCore.shared.recordConnection(ConnectionEvent(
                        process: ctx.process,
                        remoteIP: ctx.remoteIP,
                        remoteHostname: hostname,
                        hostnameSource: hostnameSource,
                        remotePort: ctx.remotePort,
                        networkProtocol: ctx.networkProtocol,
                        action: "denied",
                        reason: "peek_incomplete:\(risk)"
                    ))
                    return .drop()
                }
                ExtensionCore.shared.enqueuePausedFlow(
                    provider: self,
                    flow: flow,
                    stage: .outboundData,
                    process: ctx.process,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    suspicionReason: risk
                )
                return .pause()
            } else {
                ExtensionCore.shared.recordConnection(ConnectionEvent(
                    process: ctx.process,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    action: "allowed",
                    reason: "smart_guard_tier2_audit"
                ))
                return .allow()
            }

        case .askUser:
            if let risk = RuleEngine.smartGuardSuspicionReason(
                process: ctx.process,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                remotePort: ctx.remotePort
            ) {
                guard hostConnected else {
                    ExtensionCore.shared.recordConnection(ConnectionEvent(
                        process: ctx.process,
                        remoteIP: ctx.remoteIP,
                        remoteHostname: hostname,
                        hostnameSource: hostnameSource,
                        remotePort: ctx.remotePort,
                        networkProtocol: ctx.networkProtocol,
                        action: "allowed",
                        reason: "ask_user_no_host:\(risk)"
                    ))
                    return .allow()
                }
                guard allowPause else {
                    ExtensionCore.shared.recordConnection(ConnectionEvent(
                        process: ctx.process,
                        remoteIP: ctx.remoteIP,
                        remoteHostname: hostname,
                        hostnameSource: hostnameSource,
                        remotePort: ctx.remotePort,
                        networkProtocol: ctx.networkProtocol,
                        action: "denied",
                        reason: "peek_incomplete:\(risk)"
                    ))
                    return .drop()
                }
                ExtensionCore.shared.enqueuePausedFlow(
                    provider: self,
                    flow: flow,
                    stage: .outboundData,
                    process: ctx.process,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    suspicionReason: risk
                )
                return .pause()
            } else {
                ExtensionCore.shared.recordConnection(ConnectionEvent(
                    process: ctx.process,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    action: "allowed",
                    reason: "ask_user_tier2_allow"
                ))
                return .allow()
            }

        case .askPine:
            guard agentConnected else {
                ExtensionCore.shared.recordConnection(ConnectionEvent(
                    process: ctx.process,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    action: "allowed",
                    reason: "ask_pine_no_agent_connected"
                ))
                return .allow()
            }
            guard allowPause else {
                ExtensionCore.shared.recordConnection(ConnectionEvent(
                    process: ctx.process,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    action: "denied",
                    reason: "peek_incomplete"
                ))
                return .drop()
            }
            ExtensionCore.shared.enqueuePausedFlow(
                provider: self,
                flow: flow,
                stage: .outboundData,
                process: ctx.process,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                hostnameSource: hostnameSource,
                remotePort: ctx.remotePort,
                networkProtocol: ctx.networkProtocol
            )
            return .pause()
        }
    }

    // MARK: - Helpers

    private func verdictForUnknownNewFlow(
        flow: NEFilterSocketFlow,
        mode: FirewallMode,
        agentConnected: Bool,
        hostConnected: Bool,
        process: ProcessIdentity,
        remoteIP: String,
        remoteHostname: String?,
        hostnameSource: String?,
        remotePort: UInt16,
        networkProtocol: String
    ) -> NEFilterNewFlowVerdict {
        switch mode {
        case .allowAll, .silentAllow:
            ExtensionCore.shared.recordConnection(ConnectionEvent(
                process: process,
                remoteIP: remoteIP,
                remoteHostname: remoteHostname,
                hostnameSource: hostnameSource,
                remotePort: remotePort,
                networkProtocol: networkProtocol,
                action: "allowed",
                reason: "mode_\(mode.rawValue)"
            ))
            return .allow()

        case .silentDeny:
            ExtensionCore.shared.recordConnection(ConnectionEvent(
                process: process,
                remoteIP: remoteIP,
                remoteHostname: remoteHostname,
                hostnameSource: hostnameSource,
                remotePort: remotePort,
                networkProtocol: networkProtocol,
                action: "denied",
                reason: "mode_silent_deny"
            ))
            return .drop()

        case .smartGuard:
            if let risk = RuleEngine.smartGuardSuspicionReason(
                process: process,
                remoteIP: remoteIP,
                remoteHostname: remoteHostname,
                remotePort: remotePort
            ) {
                guard agentConnected else {
                    ExtensionCore.shared.recordConnection(ConnectionEvent(
                        process: process,
                        remoteIP: remoteIP,
                        remoteHostname: remoteHostname,
                        hostnameSource: hostnameSource,
                        remotePort: remotePort,
                        networkProtocol: networkProtocol,
                        action: "allowed",
                        reason: "smart_guard_no_agent:\(risk)"
                    ))
                    return .allow()
                }
                ExtensionCore.shared.enqueuePausedFlow(
                    provider: self,
                    flow: flow,
                    stage: .newFlow,
                    process: process,
                    remoteIP: remoteIP,
                    remoteHostname: remoteHostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: networkProtocol,
                    suspicionReason: risk
                )
                return .pause()
            } else {
                ExtensionCore.shared.recordConnection(ConnectionEvent(
                    process: process,
                    remoteIP: remoteIP,
                    remoteHostname: remoteHostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: networkProtocol,
                    action: "allowed",
                    reason: "smart_guard_tier2_audit"
                ))
                return .allow()
            }

        case .askUser:
            if let risk = RuleEngine.smartGuardSuspicionReason(
                process: process,
                remoteIP: remoteIP,
                remoteHostname: remoteHostname,
                remotePort: remotePort
            ) {
                guard hostConnected else {
                    ExtensionCore.shared.recordConnection(ConnectionEvent(
                        process: process,
                        remoteIP: remoteIP,
                        remoteHostname: remoteHostname,
                        hostnameSource: hostnameSource,
                        remotePort: remotePort,
                        networkProtocol: networkProtocol,
                        action: "allowed",
                        reason: "ask_user_no_host:\(risk)"
                    ))
                    return .allow()
                }
                ExtensionCore.shared.enqueuePausedFlow(
                    provider: self,
                    flow: flow,
                    stage: .newFlow,
                    process: process,
                    remoteIP: remoteIP,
                    remoteHostname: remoteHostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: networkProtocol,
                    suspicionReason: risk
                )
                return .pause()
            } else {
                ExtensionCore.shared.recordConnection(ConnectionEvent(
                    process: process,
                    remoteIP: remoteIP,
                    remoteHostname: remoteHostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: networkProtocol,
                    action: "allowed",
                    reason: "ask_user_tier2_allow"
                ))
                return .allow()
            }

        case .askPine:
            guard agentConnected else {
                ExtensionCore.shared.recordConnection(ConnectionEvent(
                    process: process,
                    remoteIP: remoteIP,
                    remoteHostname: remoteHostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: networkProtocol,
                    action: "allowed",
                    reason: "ask_pine_no_agent_connected"
                ))
                return .allow()
            }
            ExtensionCore.shared.enqueuePausedFlow(
                provider: self,
                flow: flow,
                stage: .newFlow,
                process: process,
                remoteIP: remoteIP,
                remoteHostname: remoteHostname,
                hostnameSource: hostnameSource,
                remotePort: remotePort,
                networkProtocol: networkProtocol
            )
            return .pause()
        }
    }

    private func extractEndpoint(from flow: NEFilterSocketFlow) -> (String, UInt16) {
        guard let endpoint = flow.remoteFlowEndpoint else {
            return ("0.0.0.0", 0)
        }
        switch endpoint {
        case .hostPort(let host, let port):
            return (hostString(host), port.rawValue)
        default:
            return (endpoint.debugDescription, 0)
        }
    }

    private func hostString(_ host: Network.NWEndpoint.Host) -> String {
        switch host {
        case .ipv4(let addr):
            return addr.debugDescription
        case .ipv6(let addr):
            // Strip interface scope suffix if present (e.g. "fe80::1%en0")
            let raw = addr.debugDescription
            if let pct = raw.firstIndex(of: "%") {
                return String(raw[..<pct])
            }
            return raw
        case .name(let name, _):
            return name
        @unknown default:
            return host.debugDescription
        }
    }

    private func protocolName(for proto: Int32) -> String {
        switch proto {
        case IPPROTO_TCP: return "tcp"
        case IPPROTO_UDP: return "udp"
        case IPPROTO_ICMP, IPPROTO_ICMPV6: return "icmp"
        default: return "proto\(proto)"
        }
    }
}
