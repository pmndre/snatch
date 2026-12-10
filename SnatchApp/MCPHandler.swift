import Foundation

public protocol SnatchControlDelegate: AnyObject {
    func mcpGetStatus() -> [String: Any]
    func mcpListPending() -> [PendingFlow]
    func mcpListRules() -> [FirewallRule]
    func mcpRecentConnections(limit: Int, processFilter: String?, hostFilter: String?, actionFilter: String?) -> [ConnectionEvent]
    func mcpRecentDNS(limit: Int, domainFilter: String?, actionFilter: String?) -> [DNSLogEntry]
    func mcpDecideFlow(_ decision: FlowDecision) throws -> [String: Any]
    func mcpDecideBatch(_ decisions: [FlowDecision]) throws -> [String: Any]
    func mcpAddRule(_ rule: FirewallRule) throws -> FirewallRule
    func mcpRemoveRule(id: UUID) throws -> Bool
    func mcpSetDNSBlock(domain: String, blocked: Bool) -> [String]
    func mcpSetDNSUpstream(mode: DNSUpstreamMode, dohURL: String?, dotHost: String?, dotServerName: String?, dotPort: UInt16?) -> DNSConfig
    func mcpSetMode(_ mode: FirewallMode) throws -> SnatchConfig
    func mcpReloadRules() -> [String: Any]
    func mcpSetVPN(enabled: Bool, profile: String?) throws -> [String: Any]
    func mcpDNSSubscriptions(action: String, id: String?, name: String?, url: String?) throws -> [String: Any]
}

public final class MCPHandler {
    public weak var delegate: SnatchControlDelegate?

    public init(delegate: SnatchControlDelegate? = nil) {
        self.delegate = delegate
    }

    /// Processes a single JSON-RPC 2.0 request payload. Returns nil for notifications (no `id`).
    public func handleJSONRPC(_ data: Data) -> Data? {
        guard let rawObj = try? JSONSerialization.jsonObject(with: data),
              let req = rawObj as? [String: Any] else {
            return encodeJSON(errorResponse(id: NSNull(), code: -32700, message: "Parse error"))
        }

        let id = req["id"]
        guard let method = req["method"] as? String else {
            guard let id else { return nil }
            return encodeJSON(errorResponse(id: id, code: -32600, message: "Invalid Request: missing method"))
        }

        // Notifications have no id and require no JSON-RPC response body
        if id == nil {
            return nil
        }

        let params = req["params"] as? [String: Any] ?? [:]

        switch method {
        case "initialize":
            let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.4.5"
            let result: [String: Any] = [
                "protocolVersion": "2025-03-26",
                "capabilities": [
                    "tools": [
                        "listChanged": false
                    ]
                ],
                "serverInfo": [
                    "name": "snatch",
                    "version": version
                ],
                "instructions": Self.serverInstructions()
            ]
            return encodeJSON(successResponse(id: id!, result: result))

        case "ping":
            return encodeJSON(successResponse(id: id!, result: [:]))

        case "tools/list":
            return encodeJSON(successResponse(id: id!, result: ["tools": Self.toolDefinitions]))

        case "tools/call":
            guard let toolName = params["name"] as? String else {
                return encodeJSON(errorResponse(id: id!, code: -32602, message: "Missing tool name"))
            }
            let args = params["arguments"] as? [String: Any] ?? [:]
            let toolResult = executeTool(name: toolName, args: args)
            return encodeJSON(successResponse(id: id!, result: toolResult))

        default:
            return encodeJSON(errorResponse(id: id!, code: -32601, message: "Method not found: \(method)"))
        }
    }

    // MARK: - Tool Dispatch

    private func executeTool(name: String, args: [String: Any]) -> [String: Any] {
        guard let delegate else {
            return toolError("Snatch control backend not connected")
        }

        do {
            switch name {
            case "snatch_status":
                return toolJSON(delegate.mcpGetStatus())

            case "snatch_list_pending":
                let pending = delegate.mcpListPending()
                struct Resp: Encodable { let pending: [PendingFlow]; let count: Int }
                return toolEncodable(Resp(pending: pending, count: pending.count))

            case "snatch_list_rules":
                var rules = delegate.mcpListRules()
                if let procFilter = (args["process"] as? String)?.lowercased(), !procFilter.isEmpty {
                    rules = rules.filter {
                        ($0.process.signingID?.lowercased().contains(procFilter) ?? false)
                            || ($0.process.path?.lowercased().contains(procFilter) ?? false)
                            || ($0.process.pathPrefix?.lowercased().contains(procFilter) ?? false)
                    }
                }
                if let hostFilter = (args["host"] as? String)?.lowercased(), !hostFilter.isEmpty {
                    rules = rules.filter {
                        ($0.host.domain?.lowercased().contains(hostFilter) ?? false)
                            || ($0.host.ip?.lowercased().contains(hostFilter) ?? false)
                            || ($0.host.cidr?.lowercased().contains(hostFilter) ?? false)
                    }
                }
                if let actionStr = args["action"] as? String, let action = RuleAction(rawValue: actionStr) {
                    rules = rules.filter { $0.action == action }
                }
                struct Resp: Encodable { let rules: [FirewallRule]; let count: Int }
                return toolEncodable(Resp(rules: rules, count: rules.count))

            case "snatch_recent_connections":
                let limit = min(max(args["limit"] as? Int ?? 50, 1), 500)
                let events = delegate.mcpRecentConnections(
                    limit: limit,
                    processFilter: args["process"] as? String,
                    hostFilter: args["host"] as? String,
                    actionFilter: args["action"] as? String
                )
                struct Resp: Encodable { let connections: [ConnectionEvent]; let count: Int }
                return toolEncodable(Resp(connections: events, count: events.count))

            case "snatch_recent_dns":
                let limit = min(max(args["limit"] as? Int ?? 50, 1), 500)
                let entries = delegate.mcpRecentDNS(
                    limit: limit,
                    domainFilter: args["domain"] as? String,
                    actionFilter: args["action"] as? String
                )
                struct Resp: Encodable { let queries: [DNSLogEntry]; let count: Int }
                return toolEncodable(Resp(queries: entries, count: entries.count))

            case "snatch_inspect_process":
                guard let path = args["path"] as? String, !path.isEmpty else {
                    return toolError("Missing required parameter 'path'")
                }
                let result = ProcessInspector.inspectBinaryOnDisk(path: path)
                return toolEncodable(result)

            case "snatch_decide_flow":
                guard let pendingID = args["id"] as? String, !pendingID.isEmpty else {
                    return toolError("Missing required parameter 'id'")
                }
                guard let actionStr = args["action"] as? String, let action = RuleAction(rawValue: actionStr) else {
                    return toolError("Invalid 'action' (must be 'allow' or 'deny')")
                }
                let remember = RulePersistence(rawValue: args["remember"] as? String ?? "once") ?? .once
                let hostScope = HostScope(rawValue: args["host_scope"] as? String ?? "exact") ?? .exact
                let portScope = PortScope(rawValue: args["port_scope"] as? String ?? "exact") ?? .exact
                let reason = args["reason"] as? String

                let decision = FlowDecision(
                    pendingID: pendingID,
                    action: action,
                    remember: remember,
                    hostScope: hostScope,
                    portScope: portScope,
                    reason: reason,
                    decidedBy: "pine"
                )
                let outcome = try delegate.mcpDecideFlow(decision)
                return toolJSON(outcome)

            case "snatch_decide_batch":
                guard let items = args["decisions"] as? [[String: Any]], !items.isEmpty else {
                    return toolError("Missing required non-empty 'decisions' array")
                }
                guard items.count <= SharedConstants.maxDecideBatchItems else {
                    return toolError("Batch too large: \(items.count) decisions (max \(SharedConstants.maxDecideBatchItems) per call)")
                }
                var parsed: [FlowDecision] = []
                for item in items {
                    guard let pendingID = item["id"] as? String, !pendingID.isEmpty,
                          let actionStr = item["action"] as? String, let action = RuleAction(rawValue: actionStr) else {
                        return toolError("Each item in 'decisions' requires valid 'id' and 'action' ('allow'|'deny')")
                    }
                    let remember = RulePersistence(rawValue: item["remember"] as? String ?? "once") ?? .once
                    let hostScope = HostScope(rawValue: item["host_scope"] as? String ?? "exact") ?? .exact
                    let portScope = PortScope(rawValue: item["port_scope"] as? String ?? "exact") ?? .exact
                    let reason = item["reason"] as? String
                    parsed.append(FlowDecision(
                        pendingID: pendingID,
                        action: action,
                        remember: remember,
                        hostScope: hostScope,
                        portScope: portScope,
                        reason: reason,
                        decidedBy: "pine"
                    ))
                }
                let outcome = try delegate.mcpDecideBatch(parsed)
                return toolJSON(outcome)

            case "snatch_add_rule":
                guard let actionStr = args["action"] as? String, let action = RuleAction(rawValue: actionStr) else {
                    return toolError("Invalid 'action' (must be 'allow' or 'deny')")
                }
                let proc = ProcessMatcher(
                    signingID: nonEmptyString(args["signing_id"]),
                    teamID: nonEmptyString(args["team_id"]),
                    path: nonEmptyString(args["path"]),
                    pathPrefix: nonEmptyString(args["path_prefix"]),
                    platformBinaryOnly: args["platform_binary_only"] as? Bool
                )
                let portVal: UInt16?
                if let p = args["port"] as? Int, p > 0 && p <= 65535 {
                    portVal = UInt16(p)
                } else {
                    portVal = nil
                }
                let host = HostMatcher(
                    domain: nonEmptyString(args["domain"]),
                    ip: nonEmptyString(args["ip"]),
                    cidr: nonEmptyString(args["cidr"]),
                    port: portVal,
                    networkProtocol: nonEmptyString(args["protocol"])
                )
                let persistence = RulePersistence(rawValue: args["persistence"] as? String ?? "permanent") ?? .permanent
                let ttl = args["ttl_seconds"] as? Double
                let expiresAt = ttl.map { Date().addingTimeInterval(max(10, $0)) }
                let rule = FirewallRule(
                    action: action,
                    process: proc,
                    host: host,
                    persistence: persistence == .once ? .session : persistence,
                    immutable: false,
                    createdBy: "pine",
                    reason: nonEmptyString(args["reason"])
                )
                var mutableRule = rule
                mutableRule.expiresAt = expiresAt
                let saved = try delegate.mcpAddRule(mutableRule)
                return toolEncodable(["added": saved])

            case "snatch_remove_rule":
                guard let idStr = args["id"] as? String, let uuid = UUID(uuidString: idStr) else {
                    return toolError("Invalid rule UUID 'id'")
                }
                let removed = try delegate.mcpRemoveRule(id: uuid)
                return toolJSON(["removed": removed, "id": idStr])

            case "snatch_dns_block":
                guard let domain = nonEmptyString(args["domain"]) else {
                    return toolError("Missing required parameter 'domain'")
                }
                let blocked = args["blocked"] as? Bool ?? true
                let list = delegate.mcpSetDNSBlock(domain: domain, blocked: blocked)
                return toolJSON(["domain": domain, "blocked": blocked, "blocklist_count": list.count])

            case "snatch_set_dns_upstream":
                guard let modeStr = args["mode"] as? String, let mode = DNSUpstreamMode(rawValue: modeStr) else {
                    return toolError("Invalid 'mode' (must be 'doh', 'dot', or 'system')")
                }
                let portVal: UInt16? = (args["dot_port"] as? Int).flatMap { $0 > 0 && $0 <= 65535 ? UInt16($0) : nil }
                let updated = delegate.mcpSetDNSUpstream(
                    mode: mode,
                    dohURL: nonEmptyString(args["doh_url"]),
                    dotHost: nonEmptyString(args["dot_host"]),
                    dotServerName: nonEmptyString(args["dot_server_name"]),
                    dotPort: portVal
                )
                return toolEncodable(["dns": updated])

            case "snatch_set_mode":
                guard let modeStr = args["mode"] as? String, let mode = FirewallMode(rawValue: modeStr) else {
                    return toolError("Invalid 'mode' (must be 'smart_guard', 'ask_user', 'ask_pine', or 'silent_deny')")
                }
                let updated = try delegate.mcpSetMode(mode)
                return toolEncodable(["mode": updated.mode.rawValue])

            case "snatch_reload_rules":
                return toolJSON(delegate.mcpReloadRules())

            case "snatch_set_vpn":
                guard let enabled = args["enabled"] as? Bool else {
                    return toolError("Missing required boolean parameter 'enabled'")
                }
                let profile = nonEmptyString(args["profile"])
                let outcome = try delegate.mcpSetVPN(enabled: enabled, profile: profile)
                return toolJSON(outcome)

            case "snatch_dns_subscriptions":
                let action = (args["action"] as? String)?.lowercased() ?? "list"
                let outcome = try delegate.mcpDNSSubscriptions(
                    action: action,
                    id: nonEmptyString(args["id"]),
                    name: nonEmptyString(args["name"]),
                    url: nonEmptyString(args["url"])
                )
                return toolJSON(outcome)

            default:
                return toolError("Unknown tool: \(name)")
            }
        } catch {
            return toolError(error.localizedDescription)
        }
    }

    // MARK: - Formatting Helpers

    private func nonEmptyString(_ value: Any?) -> String? {
        guard let str = value as? String else { return nil }
        let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func successResponse(id: Any, result: [String: Any]) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "result": result]
    }

    private func errorResponse(id: Any, code: Int, message: String) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "error": ["code": code, "message": message]]
    }

    private func toolJSON(_ obj: [String: Any]) -> [String: Any] {
        let text: String
        if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
           let str = String(data: data, encoding: .utf8) {
            text = str
        } else {
            text = "{}"
        }
        return [
            "content": [["type": "text", "text": text]],
            "isError": false
        ]
    }

    private func toolEncodable<T: Encodable>(_ value: T) -> [String: Any] {
        let text: String
        if let data = try? JSONCodec.makeEncoder().encode(value),
           let str = String(data: data, encoding: .utf8) {
            text = str
        } else {
            text = "{}"
        }
        return [
            "content": [["type": "text", "text": text]],
            "isError": false
        ]
    }

    private func toolError(_ message: String) -> [String: Any] {
        [
            "content": [["type": "text", "text": message]],
            "isError": true
        ]
    }

    private func encodeJSON(_ obj: [String: Any]) -> Data? {
        try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
    }

    // MARK: - MCP Tool Schemas + Annotations

    public static let toolDefinitions: [[String: Any]] = [
        [
            "name": "snatch_status",
            "description": "Get Snatch firewall, encrypted DNS, and WireGuard VPN status, mode, active counts, extension health, and SSE subscribers.",
            "inputSchema": ["type": "object", "properties": [:]],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_list_pending",
            "description": "List currently paused outbound connections awaiting a decision.",
            "inputSchema": ["type": "object", "properties": [:]],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_list_rules",
            "description": "List firewall rules, optionally filtered by process, host, or action.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "process": ["type": "string", "description": "Substring match on signing_id or path"],
                    "host": ["type": "string", "description": "Substring match on domain, IP, or CIDR"],
                    "action": ["type": "string", "enum": ["allow", "deny"]]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_recent_connections",
            "description": "Read recent outbound connection decisions (allowed, denied, timed out).",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "limit": ["type": "integer", "description": "Max entries to return (default 50, max 500)"],
                    "process": ["type": "string", "description": "Filter by process name, path, or signing ID"],
                    "host": ["type": "string", "description": "Filter by hostname or remote IP"],
                    "action": ["type": "string", "description": "Filter by action (allowed, denied, timed_out_denied, timed_out_allowed)"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_recent_dns",
            "description": "Read recent DNS queries handled by Snatch's encrypted DNS proxy.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "limit": ["type": "integer", "description": "Max entries to return (default 50, max 500)"],
                    "domain": ["type": "string", "description": "Substring match on queried domain"],
                    "action": ["type": "string", "description": "Filter by action (forwarded, blocked, local_passthrough, error)"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_inspect_process",
            "description": "Inspect a binary on disk: code signature validity, signing ID, Apple Team ID, platform binary flag, entitlements, and SHA-256 hash.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "path": ["type": "string", "description": "Absolute path to the executable binary"]
                ],
                "required": ["path"]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_decide_flow",
            "description": "Allow or deny a paused outbound flow by ID, optionally saving a session or permanent rule.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "id": ["type": "string", "description": "Pending flow ID (e.g. flow-1a2b3c4d)"],
                    "action": ["type": "string", "enum": ["allow", "deny"]],
                    "remember": ["type": "string", "enum": ["once", "session", "permanent"], "description": "Whether to persist the decision as a rule (default: once)"],
                    "host_scope": ["type": "string", "enum": ["exact", "domain_wildcard", "any_host"], "description": "Host scope for remembered rule (default: exact)"],
                    "port_scope": ["type": "string", "enum": ["exact", "any"], "description": "Port scope for remembered rule (default: exact)"],
                    "reason": ["type": "string", "description": "Short rationale recorded with the decision and rule"]
                ],
                "required": ["id", "action"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false]
        ],
        [
            "name": "snatch_decide_batch",
            "description": "Allow or deny multiple paused outbound flows in one call (ideal for handling pending_batch bursts). Saving a permanent rule also immediately resolves all other pending flows matching that rule.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "decisions": [
                        "type": "array",
                        "items": [
                            "type": "object",
                            "properties": [
                                "id": ["type": "string"],
                                "action": ["type": "string", "enum": ["allow", "deny"]],
                                "remember": ["type": "string", "enum": ["once", "session", "permanent"]],
                                "host_scope": ["type": "string", "enum": ["exact", "domain_wildcard", "any_host"]],
                                "port_scope": ["type": "string", "enum": ["exact", "any"]],
                                "reason": ["type": "string"]
                            ],
                            "required": ["id", "action"]
                        ]
                    ]
                ],
                "required": ["decisions"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false]
        ],
        [
            "name": "snatch_add_rule",
            "description": "Create an explicit firewall rule matching a process and/or host. Global allow-all rules are rejected by guardrail.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "action": ["type": "string", "enum": ["allow", "deny"]],
                    "signing_id": ["type": "string"],
                    "team_id": ["type": "string"],
                    "path": ["type": "string"],
                    "path_prefix": ["type": "string"],
                    "platform_binary_only": ["type": "boolean"],
                    "domain": ["type": "string", "description": "Exact domain or wildcard like *.telemetry.example.com"],
                    "ip": ["type": "string"],
                    "cidr": ["type": "string", "description": "IPv4 CIDR block e.g. 10.0.0.0/8"],
                    "port": ["type": "integer"],
                    "protocol": ["type": "string", "enum": ["tcp", "udp", "any"]],
                    "persistence": ["type": "string", "enum": ["session", "permanent"]],
                    "ttl_seconds": ["type": "number", "description": "Optional auto-expiry in seconds"],
                    "reason": ["type": "string"]
                ],
                "required": ["action"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false]
        ],
        [
            "name": "snatch_remove_rule",
            "description": "Remove a non-immutable firewall rule by UUID.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "id": ["type": "string", "description": "UUID of the rule to delete"]
                ],
                "required": ["id"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_dns_block",
            "description": "Block or unblock a domain (exact or *.wildcard) in the encrypted DNS proxy. Unblocking also allowlists the domain so it overrides subscribed blocklists.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "domain": ["type": "string", "description": "Domain or wildcard pattern, e.g. *.doubleclick.net"],
                    "blocked": ["type": "boolean", "description": "true to block (default), false to unblock"]
                ],
                "required": ["domain"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_set_dns_upstream",
            "description": "Configure the encrypted DNS upstream resolver (DoH, DoT, or system passthrough).",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "mode": ["type": "string", "enum": ["doh", "dot", "system"]],
                    "doh_url": ["type": "string", "description": "DoH endpoint URL, e.g. https://9.9.9.9/dns-query or https://1.1.1.1/dns-query"],
                    "dot_host": ["type": "string", "description": "DoT IP address, e.g. 9.9.9.9 or 1.1.1.1"],
                    "dot_server_name": ["type": "string", "description": "TLS SNI for DoT, e.g. dns.quad9.net"],
                    "dot_port": ["type": "integer", "description": "DoT port (default 853)"]
                ],
                "required": ["mode"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_set_mode",
            "description": "Switch firewall mode: 'smart_guard' (recommended 3-tier: allow signed apps + async audit, pause suspicious flows for Pine), 'ask_user' (standalone Little Snitch–style alerts for the user on suspicious flows), 'ask_pine' (pause all unknown for Pine), or 'silent_deny'. Bypass modes ('silent_allow', 'allow_all') are UI-only and rejected here.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "mode": ["type": "string", "enum": ["smart_guard", "ask_user", "ask_pine", "silent_deny"]]
                ],
                "required": ["mode"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_reload_rules",
            "description": "Hot-reload config.json and rules.json from ~/.config/snatch/ and push them to the live System Extension (used after importing rules).",
            "inputSchema": ["type": "object", "properties": [:]],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_set_vpn",
            "description": "Connect, disconnect, or switch a local WireGuard VPN profile auto-discovered from /opt/homebrew/etc/wireguard, /usr/local/etc/wireguard, or /etc/wireguard. Requires wg-quick (`brew install wireguard-tools`); strip `DNS = ...` lines (or use the bundled patch-mullvad-wg.py helper) so Snatch DoH and Tailscale MagicDNS keep working. Fails closed without passwordless sudo (don't add sudoers for wg-quick; users toggle VPN from Snatch's menu bar).",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "enabled": ["type": "boolean", "description": "true to connect the WireGuard tunnel, false to disconnect"],
                    "profile": ["type": "string", "description": "Optional WireGuard profile name (e.g. mullvad-zrh); defaults to the active or first discovered profile"]
                ],
                "required": ["enabled"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_dns_subscriptions",
            "description": "List, enable, disable, add, remove, or refresh open-source DNS blocklist subscriptions (HaGeZi, OISD, or custom HTTPS domain/hosts/AdBlock lists).",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "action": ["type": "string", "enum": ["list", "enable", "disable", "add", "remove", "refresh"], "description": "Operation to perform (default: list)"],
                    "id": ["type": "string", "description": "Subscription ID for enable/disable/remove (e.g. hagezi-light, hagezi-tif-mini, oisd-small, hagezi-pro)"],
                    "name": ["type": "string", "description": "Display name when adding a custom subscription"],
                    "url": ["type": "string", "description": "HTTPS URL of a domain, hosts, or AdBlock blocklist when action is 'add'"]
                ],
                "required": ["action"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true]
        ]
    ]

    public static func serverInstructions() -> String {
        let wgHelper = Bundle.main.url(forResource: "patch-mullvad-wg", withExtension: "py")?.path
            ?? "/Applications/Snatch.app/Contents/Resources/patch-mullvad-wg.py"
        let lsHelper = Bundle.main.url(forResource: "import-littlesnitch", withExtension: "py")?.path
            ?? "/Applications/Snatch.app/Contents/Resources/import-littlesnitch.py"
        return """
        Snatch controls a local macOS application firewall, encrypted DNS proxy, and optional WireGuard VPN.

        WireGuard VPN setup (if the user asks):
        1. Install wg-quick with `brew install wireguard-tools`.
        2. Put a standard WireGuard .conf file (mode 0600) in `/opt/homebrew/etc/wireguard/`, `/usr/local/etc/wireguard/`, or `/etc/wireguard/`.
        3. Remove any `DNS = ...` line from the .conf so Snatch's encrypted DoH/DoT proxy and Tailscale MagicDNS keep working. You can run the bundled helper `python3 \(wgHelper) <input.conf|zip> [output.conf]` to strip DNS, add PersistentKeepalive, and write mode 0600 without printing private keys.
        4. Security: don't print WireGuard private keys, and don't add a passwordless sudoers rule for wg-quick (config files can run root PreUp/PostUp hooks). Have the user toggle the VPN in Snatch's menu bar, which prompts for Touch ID or admin password.

        Little Snitch 6 import (if the user asks):
        Export with `sudo littlesnitch export-model > /tmp/ls-model.json`, import with `python3 \(lsHelper) /tmp/ls-model.json`, remove `/tmp/ls-model.json`, and call `snatch_reload_rules`.

        Real-time decisions:
        Snatch pushes live `pending_batch` alerts over SSE at `http://127.0.0.1:47717/events`. If no SSE subscriber is connected, suggest `ask_user` mode for interactive desktop alerts.
        """
    }
}
