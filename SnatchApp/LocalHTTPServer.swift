import Foundation
import Network
import os.log

/// Localhost-only HTTP/1.1 server exposing:
/// - POST /mcp    : Authenticated Streamable HTTP MCP endpoint
/// - GET  /events : Authenticated Server-Sent Events stream for Pine
/// - GET  /health : Unauthenticated minimal liveness check
final class LocalHTTPServer {
    private let logger = Logger(subsystem: SharedConstants.appBundleID, category: "http")
    private let queue = DispatchQueue(label: "dev.drcmda.snatch.http")
    private let mcpQueue = DispatchQueue(label: "dev.drcmda.snatch.mcp", qos: .userInitiated, attributes: .concurrent)
    private let countLock = NSLock()
    private var _sseClientCount = 0
    private var _controlPlaneIdentity = ControlPlaneIdentity()
    private let port: UInt16
    private let bearerToken: String
    private let mcpHandler: MCPHandler

    private var listener: NWListener?
    private var sseClients: [UUID: NWConnection] = [:]
    private var sseClientPIDs: [UUID: Int32] = [:]
    private var keepaliveTimer: DispatchSourceTimer?
    /// Hard cap on one HTTP request (headers + body), enforced both while
    /// accumulating and against the declared Content-Length.
    private static let maxRequestBytes = 4 * 1024 * 1024
    /// Idle deadline for receiving complete request headers+body. Cancelled as
    /// soon as routing begins, so long-lived SSE streams are exempt. Without it
    /// a stalled/slow connection holds its slot forever.
    private static let requestTimeoutSeconds: TimeInterval = 15
    /// Cap on simultaneous pre-routing requests plus open SSE streams. Excess
    /// connections are refused immediately instead of accumulating
    /// timers/buffers (each pending request may hold up to maxRequestBytes).
    private static let maxConcurrentConnections = 64
    private var requestTimers: [ObjectIdentifier: DispatchSourceTimer] = [:]

    var onSSEClientCountChanged: ((Int) -> Void)?
    var onControlPlaneIdentityChanged: ((ControlPlaneIdentity) -> Void)?

    init(port: UInt16, bearerToken: String, mcpHandler: MCPHandler) {
        self.port = port
        self.bearerToken = bearerToken
        self.mcpHandler = mcpHandler
    }

    func start() throws {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw NSError(domain: "LocalHTTPServer", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid port \(port)"])
        }

        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: nwPort)
        params.allowLocalEndpointReuse = true

        let newListener = try NWListener(using: params)
        newListener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.logger.info("Snatch MCP/SSE server listening on http://127.0.0.1:\(self?.port ?? 0)")
            case .failed(let error):
                self?.logger.error("LocalHTTPServer failed: \(error.localizedDescription, privacy: .public)")
            default:
                break
            }
        }
        newListener.newConnectionHandler = { [weak self] connection in
            self?.handleConnection(connection)
        }
        newListener.start(queue: queue)
        self.listener = newListener
    }

    private func updateKeepaliveTimerLocked() {
        if sseClients.isEmpty {
            keepaliveTimer?.cancel()
            keepaliveTimer = nil
        } else if keepaliveTimer == nil {
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + 25, repeating: 25)
            timer.setEventHandler { [weak self] in
                self?.broadcastRawSSE(": keepalive\n\n")
            }
            timer.resume()
            self.keepaliveTimer = timer
        }
    }

    func stop() {
        queue.async { [weak self] in
            self?.keepaliveTimer?.cancel()
            self?.keepaliveTimer = nil
            for (_, timer) in self?.requestTimers ?? [:] { timer.cancel() }
            self?.requestTimers.removeAll()
            self?.listener?.cancel()
            self?.listener = nil
            for (_, conn) in self?.sseClients ?? [:] {
                conn.cancel()
            }
            self?.sseClients.removeAll()
            self?.sseClientPIDs.removeAll()
            self?.notifyClientCount()
        }
    }

    var sseClientCount: Int {
        countLock.lock()
        defer { countLock.unlock() }
        return _sseClientCount
    }

    var currentControlPlaneIdentity: ControlPlaneIdentity {
        countLock.lock()
        defer { countLock.unlock() }
        return _controlPlaneIdentity
    }

    func broadcastEvent<T: Encodable>(name: String, id: String? = nil, payload: T) {
        guard let jsonData = try? JSONCodec.makeEncoder().encode(payload),
              let jsonString = String(data: jsonData, encoding: .utf8) else {
            return
        }
        var frame = "event: \(name)\n"
        if let id {
            frame += "id: \(id)\n"
        }
        frame += "data: \(jsonString)\n\n"
        queue.async { [weak self] in
            self?.broadcastRawSSE(frame)
        }
    }

    private func broadcastRawSSE(_ frame: String) {
        guard let data = frame.data(using: .utf8), !sseClients.isEmpty else { return }
        for (clientID, conn) in sseClients {
            conn.send(content: data, completion: .contentProcessed { [weak self] error in
                if error != nil {
                    self?.removeSSEClient(id: clientID)
                }
            })
        }
    }

    private func removeSSEClient(id: UUID) {
        sseClientPIDs.removeValue(forKey: id)
        if let conn = sseClients.removeValue(forKey: id) {
            conn.cancel()
            notifyClientCount()
        }
    }

    private func notifyClientCount() {
        updateKeepaliveTimerLocked()
        let count = sseClients.count
        let identity = ProcessInspector.controlPlaneIdentity(forPeerPIDs: Array(sseClientPIDs.values))
        countLock.lock()
        let identityChanged = _controlPlaneIdentity != identity
        _sseClientCount = count
        _controlPlaneIdentity = identity
        countLock.unlock()
        if identityChanged, let idCb = onControlPlaneIdentityChanged {
            DispatchQueue.main.async { idCb(identity) }
        }
        if let cb = onSSEClientCountChanged {
            DispatchQueue.main.async { cb(count) }
        }
    }

    private func resolveLoopbackPeerPID(for connection: NWConnection) -> Int32? {
        guard case .hostPort(_, let remotePort) = connection.endpoint else { return nil }
        return ProcessInspector.findLoopbackTCPClientPID(clientPort: remotePort.rawValue, serverPort: port)
    }

    // MARK: - HTTP Connection Framing

    private func handleConnection(_ connection: NWConnection) {
        // requestTimers holds pre-routing connections; sseClients holds routed
        // streams. Both are only mutated on `queue`, as is this handler.
        guard requestTimers.count + sseClients.count < Self.maxConcurrentConnections else {
            connection.cancel()
            return
        }
        connection.start(queue: queue)
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + Self.requestTimeoutSeconds)
        let key = ObjectIdentifier(connection)
        timer.setEventHandler { [weak self, weak connection] in
            self?.requestTimers.removeValue(forKey: key)?.cancel()
            connection?.cancel()
        }
        requestTimers[key] = timer
        timer.resume()
        readHTTPRequest(from: connection, buffer: Data())
    }

    private func cancelRequestTimer(for connection: NWConnection) {
        requestTimers.removeValue(forKey: ObjectIdentifier(connection))?.cancel()
    }

    private func readHTTPRequest(from connection: NWConnection, buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] chunk, _, isComplete, error in
            guard let self else { return }
            if error != nil {
                self.cancelRequestTimer(for: connection)
                connection.cancel()
                return
            }

            var accumulated = buffer
            if let chunk {
                accumulated.append(chunk)
            }

            if accumulated.count > Self.maxRequestBytes {
                self.sendResponse(connection, status: "413 Payload Too Large", contentType: "text/plain", body: Data("Payload too large".utf8))
                return
            }

            if let headerRange = accumulated.range(of: Data("\r\n\r\n".utf8)) {
                let headerData = accumulated[..<headerRange.lowerBound]
                guard let headerText = String(data: headerData, encoding: .utf8) else {
                    self.sendResponse(connection, status: "400 Bad Request", contentType: "text/plain", body: Data("Bad headers".utf8))
                    return
                }

                let lines = headerText.components(separatedBy: "\r\n")
                guard let requestLine = lines.first else {
                    self.cancelRequestTimer(for: connection)
                    connection.cancel()
                    return
                }
                let parts = requestLine.split(separator: " ")
                guard parts.count >= 2 else {
                    self.sendResponse(connection, status: "400 Bad Request", contentType: "text/plain", body: Data("Malformed request line".utf8))
                    return
                }

                let method = String(parts[0]).uppercased()
                let rawPath = String(parts[1])
                let path = rawPath.split(separator: "?", maxSplits: 1).first.map(String.init) ?? rawPath

                var headers: [String: String] = [:]
                for line in lines.dropFirst() {
                    if let colon = line.firstIndex(of: ":") {
                        let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                        let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        headers[key] = val
                    }
                }

                // Validate Content-Length strictly: a negative or oversized value must
                // never reach the body slice below (negative traps the process).
                var contentLength = 0
                if let rawCL = headers["content-length"] {
                    guard let parsed = Int(rawCL), parsed >= 0 else {
                        self.sendResponse(connection, status: "400 Bad Request", contentType: "text/plain", body: Data("Invalid Content-Length".utf8))
                        return
                    }
                    guard parsed <= Self.maxRequestBytes else {
                        self.sendResponse(connection, status: "413 Payload Too Large", contentType: "text/plain", body: Data("Payload too large".utf8))
                        return
                    }
                    contentLength = parsed
                }
                let bodyStart = headerRange.upperBound
                let availableBody = accumulated.count - bodyStart

                if availableBody < contentLength {
                    if isComplete {
                        self.cancelRequestTimer(for: connection)
                        connection.cancel()
                        return
                    }
                    self.readHTTPRequest(from: connection, buffer: accumulated)
                    return
                }

                guard bodyStart + contentLength <= accumulated.count else {
                    self.cancelRequestTimer(for: connection)
                    connection.cancel()
                    return
                }
                let body = Data(accumulated[bodyStart..<(bodyStart + contentLength)])
                self.routeRequest(connection: connection, method: method, path: path, headers: headers, body: body)
                return
            }

            if isComplete {
                self.cancelRequestTimer(for: connection)
                connection.cancel()
            } else {
                self.readHTTPRequest(from: connection, buffer: accumulated)
            }
        }
    }

    private func routeRequest(
        connection: NWConnection,
        method: String,
        path: String,
        headers: [String: String],
        body: Data
    ) {
        // Request fully received: the idle deadline no longer applies
        // (in particular, long-lived SSE streams routed from here are exempt).
        cancelRequestTimer(for: connection)
        if method == "GET" && path == "/health" {
            let payload = Data("{\"ok\":true,\"service\":\"snatch\"}\n".utf8)
            sendResponse(connection, status: "200 OK", contentType: "application/json", body: payload)
            return
        }

        guard isAuthorized(headers: headers) else {
            let payload = Data("{\"error\":\"unauthorized\"}\n".utf8)
            sendResponse(connection, status: "401 Unauthorized", contentType: "application/json", body: payload)
            return
        }

        if method == "POST" && path == "/mcp" {
            mcpQueue.async { [weak self] in
                guard let self else { return }
                let responseData = self.mcpHandler.handleJSONRPC(body)
                self.queue.async {
                    if let responseData {
                        self.sendResponse(connection, status: "200 OK", contentType: "application/json", body: responseData)
                    } else {
                        self.sendResponse(connection, status: "202 Accepted", contentType: "application/json", body: Data())
                    }
                }
            }
            return
        }

        if method == "GET" && path == "/events" {
            openSSEStream(connection)
            return
        }

        let payload = Data("{\"error\":\"not_found\"}\n".utf8)
        sendResponse(connection, status: "404 Not Found", contentType: "application/json", body: payload)
    }

    private func openSSEStream(_ connection: NWConnection) {
        let clientID = UUID()
        let header = """
        HTTP/1.1 200 OK\r
        Content-Type: text/event-stream\r
        Cache-Control: no-cache\r
        Connection: keep-alive\r
        X-Accel-Buffering: no\r
        \r
        : snatch-connected\n\n
        """
        sseClients[clientID] = connection
        if let peerPID = resolveLoopbackPeerPID(for: connection) {
            sseClientPIDs[clientID] = peerPID
            logger.info("Authenticated SSE control-plane client connected (pid=\(peerPID))")
        }
        notifyClientCount()

        connection.stateUpdateHandler = { [weak self] state in
            if case .failed = state {
                self?.removeSSEClient(id: clientID)
            } else if case .cancelled = state {
                self?.removeSSEClient(id: clientID)
            }
        }

        connection.send(content: Data(header.utf8), completion: .contentProcessed { [weak self] error in
            if error != nil {
                self?.removeSSEClient(id: clientID)
                return
            }
            // Monitor for client disconnect
            self?.monitorSSEDisconnect(connection: connection, clientID: clientID)
        })
    }

    private func monitorSSEDisconnect(connection: NWConnection, clientID: UUID) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1024) { [weak self] _, _, isComplete, error in
            if isComplete || error != nil {
                self?.removeSSEClient(id: clientID)
            } else {
                self?.monitorSSEDisconnect(connection: connection, clientID: clientID)
            }
        }
    }

    private func sendResponse(_ connection: NWConnection, status: String, contentType: String, body: Data) {
        // Terminal for this connection (Connection: close): release its
        // pre-routing slot immediately instead of at timer fire.
        cancelRequestTimer(for: connection)
        let headers = """
        HTTP/1.1 \(status)\r
        Content-Type: \(contentType)\r
        Content-Length: \(body.count)\r
        Connection: close\r
        \r\n
        """
        var response = Data(headers.utf8)
        response.append(body)
        connection.send(content: response, completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    private func isAuthorized(headers: [String: String]) -> Bool {
        guard let auth = headers["authorization"],
              auth.lowercased().hasPrefix("bearer ") else {
            return false
        }
        let provided = String(auth.dropFirst(7)).trimmingCharacters(in: .whitespaces)
        return constantTimeEquals(provided, bearerToken)
    }

    private func constantTimeEquals(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.utf8)
        let bb = Array(b.utf8)
        guard ab.count == bb.count, !ab.isEmpty else { return false }
        var diff: UInt8 = 0
        for i in 0..<ab.count {
            diff |= ab[i] ^ bb[i]
        }
        return diff == 0
    }
}
