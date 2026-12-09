import AppKit
import Combine
import SwiftUI

// MARK: - Floating Little Snitch–Style Connection Alert Coordinator

final class ConnectionAlertCoordinator {
    private var panel: NSPanel?
    private var hostingView: NSHostingView<ConnectionAlertRootView>?
    private var savedOrigin: NSPoint?
    private var cancellables = Set<AnyCancellable>()

    init(controller: AppController) {
        Publishers.CombineLatest(controller.$pendingFlows, controller.$config)
            .receive(on: DispatchQueue.main)
            .sink { [weak self, weak controller] pending, config in
                guard let self, let controller else { return }
                if config.mode == .askUser && !pending.isEmpty {
                    self.showOrUpdate(controller: controller)
                } else {
                    self.hide()
                }
            }
            .store(in: &cancellables)
    }

    private func showOrUpdate(controller: AppController) {
        if let panel, let hostingView {
            hostingView.rootView = ConnectionAlertRootView(controller: controller)
            resizePanel(panel, toFit: hostingView)
            if !panel.isVisible {
                positionPanel(panel)
                panel.orderFrontRegardless()
            }
            return
        }

        let rootView = ConnectionAlertRootView(controller: controller)
        let hosting = NSHostingView(rootView: rootView)
        hosting.appearance = NSAppearance(named: .darkAqua)
        let size = hosting.fittingSize

        let newPanel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: max(388, size.width), height: max(260, size.height)),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        newPanel.level = .floating
        newPanel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        newPanel.isOpaque = false
        newPanel.backgroundColor = .clear
        newPanel.hasShadow = true
        newPanel.isMovableByWindowBackground = true
        newPanel.hidesOnDeactivate = false
        newPanel.appearance = NSAppearance(named: .darkAqua)
        newPanel.contentView = hosting

        self.panel = newPanel
        self.hostingView = hosting

        resizePanel(newPanel, toFit: hosting)
        positionPanel(newPanel)
        newPanel.orderFrontRegardless()
    }

    private func resizePanel(_ panel: NSPanel, toFit hosting: NSHostingView<ConnectionAlertRootView>) {
        hosting.layoutSubtreeIfNeeded()
        let fitting = hosting.fittingSize
        let width: CGFloat = 388
        let height = max(240, fitting.height)
        var frame = panel.frame
        let topY = frame.maxY
        frame.size = NSSize(width: width, height: height)
        if panel.isVisible {
            frame.origin.y = topY - height
        }
        panel.setFrame(frame, display: true)
    }

    private func positionPanel(_ panel: NSPanel) {
        if let savedOrigin {
            panel.setFrameOrigin(savedOrigin)
            return
        }
        let screen = NSScreen.main ?? NSScreen.screens.first
        let visible = screen?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let margin: CGFloat = 18
        let x = visible.maxX - panel.frame.width - margin
        let y = visible.maxY - panel.frame.height - margin
        panel.setFrameOrigin(NSPoint(x: x, y: y))
    }

    func hide() {
        guard let panel, panel.isVisible else { return }
        savedOrigin = panel.frame.origin
        panel.orderOut(nil)
    }
}

// MARK: - pmndre Alert Palette & Backdrop

private enum AlertTheme {
    static let surface   = Color(hex: 0x1E212C)
    static let raised    = Color(hex: 0x232633)
    static let sunk      = Color(hex: 0x171922)
    static let side      = Color(hex: 0x13151D)
    static let line      = Color(hex: 0x2B2E3C)
    static let lineSoft  = Color(hex: 0x242734)
    static let text      = Color(hex: 0xD4E0EC)
    static let textMuted = Color(hex: 0x9CA2C2)
    static let faint     = Color(hex: 0x707695)
    static let brand     = Color(hex: 0x5DE4C7)
    static let onAccent  = Color(hex: 0x171922)
    static let warn      = Color(hex: 0xFFFAC2)
    static let bad       = Color(hex: 0xD0679D)
    static let info      = Color(hex: 0xADD7FF)
}

private extension Color {
    init(hex: UInt32, alpha: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: alpha)
    }
}

private struct AlertGlassBackdrop: NSViewRepresentable {
    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = .hudWindow
        view.blendingMode = .behindWindow
        view.state = .active
        view.appearance = NSAppearance(named: .darkAqua)
        return view
    }
    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {}
}

// MARK: - Alert SwiftUI View

struct ConnectionAlertRootView: View {
    @ObservedObject var controller: AppController

    var body: some View {
        if let flow = controller.pendingFlows.first {
            ConnectionAlertCard(
                flow: flow,
                totalPending: controller.pendingFlows.count,
                timeoutFallback: controller.config.timeoutFallback
            ) { action, persistence, hostScope in
                controller.decideFromUI(
                    pending: flow,
                    action: action,
                    remember: persistence,
                    hostScope: hostScope,
                    portScope: hostScope == .anyHost ? .any : .exact
                )
            }
            .id(flow.id)
        }
    }
}

private struct ConnectionAlertCard: View {
    let flow: PendingFlow
    let totalPending: Int
    let timeoutFallback: TimeoutFallback
    let onDecide: (RuleAction, RulePersistence, HostScope) -> Void

    @State private var hostScope: HostScope = .exact
    @State private var persistence: RulePersistence = .permanent
    @State private var denyHovered = false
    @State private var allowHovered = false

    private var appIcon: NSImage {
        NSWorkspace.shared.icon(forFile: flow.process.path)
    }

    private var hasHostname: Bool {
        if let h = flow.remoteHostname, !h.isEmpty { return true }
        return false
    }

    private var wildcardDomainLabel: String {
        if let h = flow.remoteHostname, !h.isEmpty {
            return RuleEngine.wildcardDomain(for: h)
        }
        return "Domain"
    }

    private var signingLabel: (text: String, color: Color) {
        if flow.process.isPlatformBinary {
            return ("Apple", AlertTheme.info)
        }
        if let sig = flow.process.signingID, !sig.isEmpty, !flow.process.isAdHocSigned {
            return (flow.process.teamID.map { "Signed · \($0)" } ?? "Signed", AlertTheme.brand)
        }
        if flow.process.isAdHocSigned {
            return ("Ad-hoc", AlertTheme.warn)
        }
        return ("Unsigned", AlertTheme.bad)
    }

    private var suspicionLabel: String {
        switch flow.suspicionReason {
        case "suspicious_path":
            return "Running from untrusted folder"
        case "script_or_shell":
            return "Shell / script / CLI tool"
        case "unsigned_or_adhoc":
            return "Unsigned or ad-hoc binary"
        case "raw_ip_unusual_port":
            return "Direct IP on non-standard port"
        case "untrusted_install_location":
            return "Outside standard app folders"
        default:
            return "Suspicious outbound connection"
        }
    }

    private var sourceTag: String {
        switch flow.hostnameSource {
        case "tls_sni": return "TLS SNI"
        case "http_host": return "HTTP Host"
        case "dns_cache": return "DNS"
        case "flow": return "Host"
        default: return "Raw IP"
        }
    }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 0.25)) { timeline in
            let totalDuration = max(1.0, flow.expiresAt.timeIntervalSince(flow.createdAt))
            let remaining = max(0.0, flow.expiresAt.timeIntervalSince(timeline.date))
            let progress = min(1.0, max(0.0, remaining / totalDuration))
            let barColor = remaining <= 10.0 ? AlertTheme.bad : AlertTheme.warn

            VStack(alignment: .leading, spacing: 0) {
                // Countdown progress strip
                GeometryReader { geo in
                    ZStack(alignment: .leading) {
                        AlertTheme.sunk.opacity(0.6)
                        barColor.opacity(0.85)
                            .frame(width: geo.size.width * progress)
                            .animation(.linear(duration: 0.25), value: progress)
                    }
                }
                .frame(height: 2.5)

                VStack(alignment: .leading, spacing: 11) {
                    // Header: Icon + Process + Countdown & Queue
                    HStack(alignment: .center, spacing: 10) {
                        Image(nsImage: appIcon)
                            .resizable()
                            .interpolation(.high)
                            .frame(width: 34, height: 34)
                            .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(flow.process.name)
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(AlertTheme.text)
                                    .lineLimit(1)

                                if flow.flowCount > 1 {
                                    Text("×\(flow.flowCount)")
                                        .font(.system(size: 10, weight: .semibold).monospacedDigit())
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(AlertTheme.warn.opacity(0.16), in: Capsule())
                                        .foregroundStyle(AlertTheme.warn)
                                }
                            }

                            HStack(spacing: 5) {
                                let sig = signingLabel
                                Text(sig.text)
                                    .font(.system(size: 10, weight: .medium))
                                    .foregroundStyle(sig.color)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1)
                                    .background(sig.color.opacity(0.13), in: Capsule())

                                if let parent = flow.process.parentName, !parent.isEmpty {
                                    Text("via \(parent)")
                                        .font(.system(size: 10.5))
                                        .foregroundStyle(AlertTheme.textMuted)
                                        .lineLimit(1)
                                }
                            }
                        }

                        Spacer(minLength: 6)

                        VStack(alignment: .trailing, spacing: 3) {
                            HStack(spacing: 4) {
                                if totalPending > 1 {
                                    Text("1 / \(totalPending)")
                                        .font(.system(size: 10, weight: .semibold).monospacedDigit())
                                        .foregroundStyle(AlertTheme.textMuted)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1.5)
                                        .background(AlertTheme.raised, in: Capsule())
                                }
                                Text("\(Int(ceil(remaining)))s")
                                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(barColor)
                            }
                            Text(timeoutFallback == .deny ? "auto-deny" : "auto-allow")
                                .font(.system(size: 9.5))
                                .foregroundStyle(AlertTheme.faint)
                        }
                    }

                    // Suspicion reason banner
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.shield.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(AlertTheme.warn)
                        Text(suspicionLabel)
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(AlertTheme.warn)
                        Spacer()
                        Text("Snatch Alert")
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(AlertTheme.faint)
                    }
                    .padding(.horizontal, 9)
                    .padding(.vertical, 6)
                    .background(AlertTheme.warn.opacity(0.08), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .strokeBorder(AlertTheme.warn.opacity(0.22), lineWidth: 0.5)
                    )

                    // Target & Process Details Card
                    VStack(alignment: .leading, spacing: 7) {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text("TO")
                                .font(.system(size: 9.5, weight: .semibold))
                                .foregroundStyle(AlertTheme.faint)
                                .frame(width: 34, alignment: .leading)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(flow.displayTarget)
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(AlertTheme.info)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                HStack(spacing: 6) {
                                    Text(flow.networkProtocol.uppercased())
                                        .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                                        .foregroundStyle(AlertTheme.textMuted)
                                    Text("·")
                                        .foregroundStyle(AlertTheme.faint)
                                    Text(sourceTag)
                                        .font(.system(size: 10))
                                        .foregroundStyle(AlertTheme.textMuted)
                                    if flow.remoteHostname != nil {
                                        Text("·")
                                            .foregroundStyle(AlertTheme.faint)
                                        Text(flow.remoteIP)
                                            .font(.system(size: 10, design: .monospaced))
                                            .foregroundStyle(AlertTheme.faint)
                                    }
                                }
                            }
                            Spacer(minLength: 0)
                        }

                        Rectangle()
                            .fill(AlertTheme.lineSoft)
                            .frame(height: 0.5)

                        HStack(alignment: .top, spacing: 6) {
                            Text("PATH")
                                .font(.system(size: 9.5, weight: .semibold))
                                .foregroundStyle(AlertTheme.faint)
                                .frame(width: 34, alignment: .leading)
                                .padding(.top, 1)
                            Text(flow.process.path)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(AlertTheme.textMuted)
                                .lineLimit(2)
                                .truncationMode(.middle)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        if let cmd = flow.process.commandLine, !cmd.isEmpty, cmd != flow.process.path {
                            HStack(alignment: .top, spacing: 6) {
                                Text("CMD")
                                    .font(.system(size: 9.5, weight: .semibold))
                                    .foregroundStyle(AlertTheme.faint)
                                    .frame(width: 34, alignment: .leading)
                                    .padding(.top, 1)
                                Text(cmd)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(AlertTheme.text)
                                    .lineLimit(2)
                                    .truncationMode(.tail)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }

                        if let extras = flow.additionalTargets, !extras.isEmpty {
                            HStack(alignment: .top, spacing: 6) {
                                Text("ALSO")
                                    .font(.system(size: 9.5, weight: .semibold))
                                    .foregroundStyle(AlertTheme.faint)
                                    .frame(width: 34, alignment: .leading)
                                Text(extras.prefix(3).joined(separator: ", "))
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(AlertTheme.faint)
                                    .lineLimit(1)
                                    .truncationMode(.tail)
                            }
                        }
                    }
                    .padding(10)
                    .background(AlertTheme.surface.opacity(0.75), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                            .strokeBorder(AlertTheme.line.opacity(0.85), lineWidth: 0.5)
                    )

                    // Scope & Duration pickers
                    VStack(spacing: 6) {
                        HStack(spacing: 6) {
                            Text("Scope")
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(AlertTheme.textMuted)
                                .frame(width: 54, alignment: .leading)
                            scopePicker
                        }

                        HStack(spacing: 6) {
                            Text("Duration")
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(AlertTheme.textMuted)
                                .frame(width: 54, alignment: .leading)
                            durationPicker
                        }
                    }

                    // Primary Actions: Deny & Allow
                    HStack(spacing: 8) {
                        Button {
                            onDecide(.deny, persistence, hostScope)
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "xmark.shield.fill")
                                    .font(.system(size: 11.5, weight: .semibold))
                                Text("Deny")
                                    .font(.system(size: 12, weight: .semibold))
                            }
                            .foregroundStyle(AlertTheme.bad)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                            .background(
                                AlertTheme.bad.opacity(denyHovered ? 0.24 : 0.14),
                                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .strokeBorder(AlertTheme.bad.opacity(denyHovered ? 0.55 : 0.35), lineWidth: 0.75)
                            )
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .onHover { denyHovered = $0 }

                        Button {
                            onDecide(.allow, persistence, hostScope)
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "checkmark.shield.fill")
                                    .font(.system(size: 11.5, weight: .semibold))
                                Text("Allow")
                                    .font(.system(size: 12, weight: .semibold))
                            }
                            .foregroundStyle(AlertTheme.onAccent)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                            .background(
                                allowHovered ? AlertTheme.brand.opacity(0.90) : AlertTheme.brand,
                                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                            )
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .onHover { allowHovered = $0 }
                    }
                }
                .padding(14)
            }
            .frame(width: 388)
            .background {
                ZStack {
                    AlertGlassBackdrop()
                    AlertTheme.side.opacity(0.84)
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(AlertTheme.textMuted.opacity(0.24), lineWidth: 0.75)
            )
            .preferredColorScheme(.dark)
        }
    }

    private var scopePicker: some View {
        let options: [(HostScope, String)] = hasHostname
            ? [(.exact, "This Host"), (.domainWildcard, wildcardDomainLabel), (.anyHost, "Any Host")]
            : [(.exact, "This IP"), (.anyHost, "Any Host")]
        return HStack(spacing: 2) {
            ForEach(options, id: \.0) { scope, title in
                let selected = (hostScope == scope)
                Button {
                    hostScope = scope
                } label: {
                    Text(title)
                        .font(.system(size: 10.5, weight: selected ? .semibold : .medium))
                        .foregroundStyle(selected ? AlertTheme.text : AlertTheme.textMuted)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                        .padding(.horizontal, 4)
                        .background(
                            selected ? AlertTheme.raised : Color.clear,
                            in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                        )
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(2)
        .background(AlertTheme.sunk.opacity(0.82), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .strokeBorder(AlertTheme.line.opacity(0.85), lineWidth: 0.5)
        )
    }

    private var durationPicker: some View {
        let options: [(RulePersistence, String)] = [
            (.once, "Once"),
            (.session, "Until Quit"),
            (.permanent, "Forever")
        ]
        return HStack(spacing: 2) {
            ForEach(options, id: \.0) { item, title in
                let selected = (persistence == item)
                Button {
                    persistence = item
                } label: {
                    Text(title)
                        .font(.system(size: 10.5, weight: selected ? .semibold : .medium))
                        .foregroundStyle(selected ? AlertTheme.text : AlertTheme.textMuted)
                        .lineLimit(1)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                        .background(
                            selected ? AlertTheme.raised : Color.clear,
                            in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                        )
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(2)
        .background(AlertTheme.sunk.opacity(0.82), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .strokeBorder(AlertTheme.line.opacity(0.85), lineWidth: 0.5)
        )
    }
}
