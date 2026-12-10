import Foundation
import Darwin
import Network
import NetworkExtension
import WireGuardGo
import os.log

private let wgTunnelLogger = Logger(subsystem: SharedConstants.extensionBundleID, category: "vpn")

private func snatchWGLogCallback(context: UnsafeMutableRawPointer?, level: Int32, msg: UnsafePointer<CChar>?) {
    guard let msg else { return }
    let text = String(cString: msg)
    if level >= 1 {
        wgTunnelLogger.error("\(text, privacy: .public)")
    } else {
        wgTunnelLogger.debug("\(text, privacy: .public)")
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = wgTunnelLogger
    private let stateQueue = DispatchQueue(label: "dev.drcmda.snatch.vpn.state")
    private let pathQueue = DispatchQueue(label: "dev.drcmda.snatch.vpn.path")

    private var wgHandle: Int32?
    private var activeProfileName: String?
    private var pathMonitor: NWPathMonitor?
    private var lastPathSignature: String?

    override init() {
        super.init()
        wgSetLogger(nil, snatchWGLogCallback)
    }

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        stateQueue.async { [weak self] in
            guard let self else {
                completionHandler(NSError(domain: "dev.drcmda.snatch.vpn", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "Tunnel provider deallocated."
                ]))
                return
            }

            if let existing = self.wgHandle {
                wgTurnOff(existing)
                self.wgHandle = nil
            }
            self.stopPathMonitor()

            guard let configData = options?["wgConfigJSON"] as? Data else {
                self.logger.error("startTunnel called without wgConfigJSON in options")
                completionHandler(NSError(domain: "dev.drcmda.snatch.vpn", code: 2, userInfo: [
                    NSLocalizedDescriptionKey: "Start WireGuard VPN from Snatch's menu bar so the profile configuration is provided securely."
                ]))
                return
            }

            let profileName = (options?["profileName"] as? String) ?? "wireguard"
            let config: WireGuardTunnelConfig
            do {
                config = try JSONDecoder().decode(WireGuardTunnelConfig.self, from: configData)
            } catch {
                self.logger.error("Failed to decode WireGuard config: \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
                return
            }

            // Resolve peer endpoint hostnames BEFORE installing tunnel routes so we can
            // exclude the exact endpoint IP(s) and avoid any encapsulation routing loop.
            var resolvedEndpoints: [String: String] = [:]
            var resolvedEndpointIPv4s: [String] = []
            var resolvedEndpointIPv6s: [String] = []

            for peer in config.peers {
                let resolved = Self.resolveEndpointHost(peer.endpointHost)
                resolvedEndpoints[peer.endpointHost] = resolved.ip
                if resolved.isIPv6 {
                    resolvedEndpointIPv6s.append(resolved.ip)
                } else {
                    resolvedEndpointIPv4s.append(resolved.ip)
                }
            }

            let primaryRemoteIP = resolvedEndpointIPv4s.first ?? resolvedEndpointIPv6s.first ?? "127.0.0.1"
            let settings = Self.makeNetworkSettings(
                config: config,
                tunnelRemoteAddress: primaryRemoteIP,
                excludedEndpointIPv4s: resolvedEndpointIPv4s,
                excludedEndpointIPv6s: resolvedEndpointIPv6s
            )

            self.logger.info("Applying native WireGuard settings for profile '\(profileName, privacy: .public)' (remote=\(primaryRemoteIP, privacy: .public), mtu=\(config.effectiveMTU))")

            self.setTunnelNetworkSettings(settings) { [weak self] settingsError in
                guard let self else {
                    completionHandler(settingsError)
                    return
                }
                self.stateQueue.async {
                    if let settingsError {
                        self.logger.error("setTunnelNetworkSettings failed: \(settingsError.localizedDescription, privacy: .public)")
                        completionHandler(settingsError)
                        return
                    }

                    guard let tunFD = self.resolveTunnelFileDescriptor() else {
                        self.logger.error("Unable to locate utun file descriptor for NEPacketTunnelFlow")
                        completionHandler(NSError(domain: "dev.drcmda.snatch.vpn", code: 3, userInfo: [
                            NSLocalizedDescriptionKey: "Unable to locate macOS utun file descriptor for WireGuard."
                        ]))
                        return
                    }

                    let uapi = config.toUAPIConfiguration(resolvedEndpoints: resolvedEndpoints)
                    let handle = uapi.withCString { cstr in
                        wgTurnOn(cstr, tunFD)
                    }
                    guard handle >= 0 else {
                        self.logger.error("wgTurnOn failed with handle=\(handle)")
                        completionHandler(NSError(domain: "dev.drcmda.snatch.vpn", code: 4, userInfo: [
                            NSLocalizedDescriptionKey: "Embedded wireguard-go failed to start the tunnel."
                        ]))
                        return
                    }

                    self.wgHandle = handle
                    self.activeProfileName = profileName
                    ExtensionCore.shared.setNativeVPNRunning(true)
                    self.startPathMonitor()
                    self.logger.info("Native WireGuard tunnel '\(profileName, privacy: .public)' started (handle=\(handle), fd=\(tunFD))")
                    completionHandler(nil)
                }
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        stateQueue.async { [weak self] in
            guard let self else {
                completionHandler()
                return
            }
            self.logger.info("Stopping native WireGuard tunnel (reason=\(reason.rawValue))")
            self.stopPathMonitor()
            if let handle = self.wgHandle {
                wgTurnOff(handle)
                self.wgHandle = nil
            }
            self.activeProfileName = nil
            ExtensionCore.shared.setNativeVPNRunning(false)
            completionHandler()
        }
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        stateQueue.async { [weak self] in
            guard let self else {
                completionHandler?(nil)
                return
            }
            let cmd = String(data: messageData, encoding: .utf8) ?? ""
            guard cmd == "stats" else {
                completionHandler?(nil)
                return
            }
            var payload: [String: Any] = [
                "connected": self.wgHandle != nil,
                "profile": self.activeProfileName ?? ""
            ]
            if let handle = self.wgHandle, let ptr = wgGetStats(handle) {
                defer { free(ptr) }
                let text = String(cString: ptr)
                var rxBytes: UInt64 = 0
                var txBytes: UInt64 = 0
                var lastHandshake: UInt64 = 0
                var endpoint = ""
                for line in text.split(separator: "\n") {
                    if line.hasPrefix("rx_bytes="), let v = UInt64(line.dropFirst(9)) {
                        rxBytes += v
                    } else if line.hasPrefix("tx_bytes="), let v = UInt64(line.dropFirst(9)) {
                        txBytes += v
                    } else if line.hasPrefix("last_handshake_time_sec="), let v = UInt64(line.dropFirst(24)) {
                        lastHandshake = max(lastHandshake, v)
                    } else if line.hasPrefix("endpoint=") {
                        endpoint = String(line.dropFirst(9))
                    }
                }
                payload["rx_bytes"] = rxBytes
                payload["tx_bytes"] = txBytes
                payload["last_handshake_sec"] = lastHandshake
                if !endpoint.isEmpty {
                    payload["endpoint"] = endpoint
                }
            }
            let data = try? JSONSerialization.data(withJSONObject: payload, options: [])
            completionHandler?(data)
        }
    }

    // MARK: - Network Settings

    private static func makeNetworkSettings(
        config: WireGuardTunnelConfig,
        tunnelRemoteAddress: String,
        excludedEndpointIPv4s: [String],
        excludedEndpointIPv6s: [String]
    ) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelRemoteAddress)
        settings.mtu = NSNumber(value: config.effectiveMTU)
        // Deliberately omit settings.dnsSettings so Snatch's Encrypted DNS Proxy (DoH/DoT)
        // and Tailscale MagicDNS remain authoritative without fighting over resolv.conf.

        let ipv4Addrs = config.interface.ipv4Addresses
        let ipv4Allowed = config.allIPv4AllowedIPs
        if !ipv4Addrs.isEmpty {
            let v4 = NEIPv4Settings(
                addresses: ipv4Addrs.map(\.address),
                subnetMasks: ipv4Addrs.map { $0.ipv4SubnetMask ?? "255.255.255.255" }
            )
            var included: [NEIPv4Route] = []
            for cidr in ipv4Allowed {
                if cidr.prefixLength == 0 {
                    included.append(NEIPv4Route.default())
                } else if let mask = cidr.ipv4SubnetMask {
                    included.append(NEIPv4Route(destinationAddress: cidr.address, subnetMask: mask))
                }
            }
            if !included.isEmpty {
                v4.includedRoutes = included
            }

            // Keep loopback and link-local off the WireGuard tunnel.
            // Do NOT add Tailscale's 100.64.0.0/10 to excludedRoutes: on macOS,
            // NEPacketTunnelNetworkSettings.excludedRoutes installs a static route via the
            // physical gateway (en0), which would clobber Tailscale's own utun routes.
            // Tailscale's /10 and /32 routes on its utun naturally take precedence over 0.0.0.0/0.
            var excluded: [NEIPv4Route] = [
                NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
                NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0")
            ]
            for epIP in excludedEndpointIPv4s {
                excluded.append(NEIPv4Route(destinationAddress: epIP, subnetMask: "255.255.255.255"))
            }
            v4.excludedRoutes = excluded
            settings.ipv4Settings = v4
        }

        let ipv6Addrs = config.interface.ipv6Addresses
        let ipv6Allowed = config.allIPv6AllowedIPs
        if !ipv6Addrs.isEmpty && !ipv6Allowed.isEmpty {
            let v6 = NEIPv6Settings(
                addresses: ipv6Addrs.map(\.address),
                networkPrefixLengths: ipv6Addrs.map { NSNumber(value: $0.prefixLength) }
            )
            var included6: [NEIPv6Route] = []
            for cidr in ipv6Allowed {
                if cidr.prefixLength == 0 {
                    included6.append(NEIPv6Route.default())
                } else {
                    included6.append(NEIPv6Route(
                        destinationAddress: cidr.address,
                        networkPrefixLength: NSNumber(value: cidr.prefixLength)
                    ))
                }
            }
            v6.includedRoutes = included6

            // Do NOT add fd7a:115c:a1e0::/48 to excludedRoutes (would route Tailscale IPv6 to en0).
            var excluded6: [NEIPv6Route] = []
            for epIP6 in excludedEndpointIPv6s {
                excluded6.append(NEIPv6Route(destinationAddress: epIP6, networkPrefixLength: 128))
            }
            if !excluded6.isEmpty {
                v6.excludedRoutes = excluded6
            }
            settings.ipv6Settings = v6
        }

        return settings
    }

    // MARK: - Path Monitoring (Wi-Fi switch / wake from sleep)

    private func startPathMonitor() {
        stopPathMonitor()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let sig = path.availableInterfaces
                .filter { !$0.name.hasPrefix("utun") }
                .map { "\($0.name):\($0.index)" }
                .sorted()
                .joined(separator: ",") + "|status=\(path.status)"
            self.stateQueue.async {
                let prev = self.lastPathSignature
                self.lastPathSignature = sig
                if let prev, prev != sig, let handle = self.wgHandle, path.status == .satisfied {
                    self.logger.info("Underlying network path changed (\(sig, privacy: .public)); bumping WireGuard sockets")
                    wgBumpSockets(handle)
                }
            }
        }
        pathMonitor = monitor
        monitor.start(queue: pathQueue)
    }

    private func stopPathMonitor() {
        pathMonitor?.cancel()
        pathMonitor = nil
        lastPathSignature = nil
    }

    // MARK: - Helpers

    private func resolveTunnelFileDescriptor() -> Int32? {
        // Safely locate the utun control socket created by NEPacketTunnelProvider without
        // touching private KVC keys (which can throw uncatchable Obj-C exceptions across macOS versions).
        // SYSPROTO_CONTROL == 2, UTUN_OPT_IFNAME == 2 on Darwin.
        var ifname = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        for fd: Int32 in 0..<2048 {
            var len = socklen_t(ifname.count)
            if getsockopt(fd, SYSPROTO_CONTROL, 2 /* UTUN_OPT_IFNAME */, &ifname, &len) == 0 {
                let name = String(cString: ifname)
                if name.hasPrefix("utun") {
                    return fd
                }
            }
        }
        return nil
    }

    private static func resolveEndpointHost(_ host: String) -> (ip: String, isIPv6: Bool) {
        var addr4 = in_addr()
        if inet_pton(AF_INET, host, &addr4) == 1 {
            return (host, false)
        }
        var addr6 = in6_addr()
        if inet_pton(AF_INET6, host, &addr6) == 1 {
            return (host, true)
        }

        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else {
            return (host, false)
        }
        defer { freeaddrinfo(first) }

        var ipv6Fallback: String?
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur {
            if info.pointee.ai_family == AF_INET, let sa = info.pointee.ai_addr {
                var sin = sockaddr_in()
                memcpy(&sin, sa, MemoryLayout<sockaddr_in>.size)
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    return (String(cString: buf), false)
                }
            } else if info.pointee.ai_family == AF_INET6, ipv6Fallback == nil, let sa = info.pointee.ai_addr {
                var sin6 = sockaddr_in6()
                memcpy(&sin6, sa, MemoryLayout<sockaddr_in6>.size)
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &sin6.sin6_addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    ipv6Fallback = String(cString: buf)
                }
            }
            cur = info.pointee.ai_next
        }
        if let ipv6Fallback {
            return (ipv6Fallback, true)
        }
        return (host, false)
    }
}
