<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo-light.svg" alt="Snatch" width="480">
  </picture>
</h1>

Snatch is a macOS application firewall, encrypted DNS proxy, and optional WireGuard VPN controller built for AI agents.

It's made for [Pine](https://pine.pmnd.re), though any MCP client can connect to it. Standard clients only act when you prompt them: they can inspect traffic, edit rules, or toggle your DNS and VPN on demand. Pine is different. Because it subscribes to the live SSE events Snatch emits, your agent wakes up on its own when something suspicious tries to connect, decides whether to allow or reject it, and automatically blocks malware, telemetry, and other harmful traffic.

<p align="center">
  <img src="docs/images/panel.png" alt="The Snatch menu bar panel" width="380">
</p>

## What is an application firewall?

A regular router firewall blocks incoming traffic by port. An application firewall works the other way around: it watches *outgoing* connections from individual apps and scripts on your Mac, so you control which programs can talk to which servers.

Most Mac firewalls pop up alerts all day asking you to click Allow or Deny. Snatch handles normal traffic on its own and only asks an AI agent when something unknown or unusual tries to connect. All filtering runs locally in fast, in-memory Swift code inside macOS's Network Extension framework. Your agent connects over a localhost-only API (MCP tools and Server-Sent Events) to decide on new connections, block trackers, or toggle your VPN.

## What Snatch Does

### App firewall (Smart Guard)

Snatch checks every outgoing connection in microseconds. You can match rules by app identity (code-signing ID, Apple Team ID, or file path/prefix) and destination (domain, wildcard, IP, CIDR range, port, or protocol). Even when an app connects by IP, Snatch peeks at encrypted HTTPS handshakes (TLS ClientHello SNI) and HTTP `Host` headers to see the domain. It also inspects command-line arguments (`KERN_PROCARGS2`) so it can tell scripts apart.

### Standalone mode (Ask Me)

Don't use Pine? Switch to **Ask Me** (`ask_user`) right from the menu bar.

It runs the exact same 3-tier Smart Guard filter, so signed apps stay quiet while suspicious routes pop up in a floating desktop alert for you, Little Snitch style. Each alert shows the app, signing status, parent process, full command line, and target host. Pick a scope (`This Host`, `*.domain`, or `Any Host`), choose a duration (`Once`, `Until Quit`, or `Forever`), and hit **Allow** or **Deny**. No AI agent needed.

<p align="center">
  <img src="docs/images/alert.png" alt="Snatch floating connection alert in Ask Me mode" width="410">
</p>

### Encrypted DNS and blocklists

Every time an app opens a website, DNS turns the domain name into an IP address. Standard DNS sends those lookups in plain text. Snatch encrypts them system-wide using DNS-over-HTTPS (DoH, RFC 8484, defaulting to the Swiss nonprofit Quad9 at `9.9.9.9`) or DNS-over-TLS (DoT, TLS:853).

It also blocks ads, trackers, and malware right at lookup time with `O(labels)` lookups:

- **On by default:** HaGeZi Multi Light and HaGeZi Threat Intel.
- **One click to enable:** OISD Small and HaGeZi Multi Pro.
- **Custom lists:** Subscribe to any HTTPS domain, hosts, or AdBlock list.
- **Smart exceptions:** Your allowlist always overrides blocklists, and local or split DNS names (like `.local` and Tailscale MagicDNS) pass straight through.

Because the DNS proxy runs in the same System Extension process as the firewall, they share an in-memory IP→domain cache directly.

### Built-In Native WireGuard VPN

Import any standard WireGuard `.conf` file or provider `.zip` archive (Mullvad, IVPN, ProtonVPN, or self-hosted) directly in Snatch's menu bar (**WireGuard VPN → Import…**) or via the `snatch_import_vpn_config` MCP tool. Snatch runs an embedded `wireguard-go` `NEPacketTunnelProvider` inside its macOS System Extension — zero Homebrew, zero `wg-quick`, zero `sudo`, and zero Touch ID prompts on toggle. **Auto-Connect VPN on Launch** and **Launch at Login** (`SMAppService`) are optional.

### Built to stay out of your way

Locked anti-deadlock rules keep core macOS networking and Pine working, so the firewall can't lock itself out. If no agent is connected, Snatch lets traffic pass instead of breaking your internet. It also collapses connection bursts per app and batches events (`pending_batch` and `audit_digest`) so your agent isn't flooded.

### Little Snitch 6 importer

Already using Little Snitch 6? One command brings over your allow and deny rules, `via` CLI rules, and DNS encryption exceptions.

## How Smart Guard Works

Snatch runs in **`smart_guard`** mode by default. Normal traffic never waits for the AI. Only connections in tier 3 pause for a decision.

| Tier | What it covers | What happens | Asks the AI? |
|---|---|---|---|
| **1. Instant** | Your saved rules, Apple system binaries, local traffic (loopback and LAN/RFC1918), Tailscale (`100.64.0.0/10`), Snatch, and Pine's control plane | Allowed or denied in microseconds | Never |
| **2. Allow & Log** | Signed apps and VPN extensions on standard ports | Allowed immediately with zero pause; repeated `(app, base_domain)` pairs are grouped | Quiet `audit_digest` every 45s |
| **3. Pause & Ask** | Unsigned or ad-hoc binaries, shells and scripts (`bash`, `curl`, `python`, `node`, `osascript`), files run from `/tmp` or `~/Downloads`, and direct IP connections on non-standard ports | Paused briefly (25s TCP / 8s UDP) while waiting for a decision | Immediate `pending_batch` |

If no SSE client is connected (`sse_clients == 0`), Snatch automatically fails open so traffic isn't stuck waiting.

## Install

Grab the latest Developer ID signed, Apple-notarized universal build (Apple Silicon + Intel, macOS 15+) from [Releases](https://github.com/pmndre/snatch/releases/latest).

1. Unzip the archive and drag `Snatch.app` into `/Applications`. macOS won't load a System Extension from `~/Downloads`.
2. Open Snatch, click the shield icon in the menu bar, and select **Install & Activate System Extension**.
3. Approve Snatch in **System Settings → General → Login Items & Extensions → Network Extensions**.
4. Click **Allow** on both the Filter and DNS Proxy prompts.

### Build from source

Want to build and sign Snatch yourself? You'll need macOS 15+, Xcode, `xcodegen`, and a paid Apple Developer account with the Network Extension capability (`content-filter-provider` and `dns-proxy`). Update `DEVELOPMENT_TEAM` in [project.yml](project.yml) and `teamID` in [Shared/SharedConstants.swift](Shared/SharedConstants.swift) to your own team, then run:

```bash
# Run unit tests
make test

# Build, sign, install to /Applications/Snatch.app, and launch
make run

# Archive, Developer ID sign, notarize with Apple, and package a universal release zip
make release
```

## Connecting to a Pine Agent

1. Click **Copy Pine Info** in the Snatch menu bar popover and paste it into your Pine firewall agent. See [PINE_AGENT_SETUP.md](PINE_AGENT_SETUP.md) for the full guide.
2. For security, the agent doesn't read `~/.config/snatch/token` directly. It gives you a `pbcopy < ~/.config/snatch/token` command to run, then opens Pine's native secret dialogs (`add_mcp_server` and `add_source`) so you can paste the token (`⌘V`) yourself.
3. **Other MCP clients:** For Claude Desktop, Cursor, Claude Code, Codex, or other MCP clients, open **More → Copy MCP Config** in the menu bar to copy a ready-to-paste `mcpServers` JSON snippet using the bundled stdio bridge (`/Applications/Snatch.app/Contents/Resources/snatch-mcp-stdio.py`). The bridge reads `~/.config/snatch/token` automatically, so you don't need to put the token in your config file. Streamable HTTP clients can connect directly to `http://127.0.0.1:47717/mcp` with `Authorization: Bearer <token>`.

## Built-In WireGuard VPN + Tailscale

Snatch includes a native WireGuard VPN (`NEPacketTunnelProvider` powered by embedded `wireguard-go`) inside its System Extension:

- **One-click `.conf` / `.zip` import:** Click **Import…** in the menu bar (or ask your Pine agent to call `snatch_import_vpn_config(path: "~/Downloads/mullvad.zip", activate: true)`). Snatch validates the config, strips `DNS =` and all shell hooks (`PreUp`/`PostUp`/`PreDown`/`PostDown`), and stores the sanitized profile in `~/.config/snatch/vpn/` with mode `0600`. Private keys are never logged, never returned over MCP, and never written to `/Library/Preferences`.
- **Zero external tools or `sudo`:** No Homebrew, no `wg-quick`, and no Touch ID/admin prompts on toggle (only macOS's one-time "Allow Snatch to add VPN configurations" dialog on first connect).
- **Works natively alongside Tailscale:** Uses macOS `NEPacketTunnelNetworkSettings` with `excludeLocalNetworks = true` plus explicit exclusions for Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and peer endpoints. Normal internet traffic goes through WireGuard, Tailscale and LAN stay direct, and Snatch Encrypted DNS (DoH/DoT) encrypts public DNS while passing `*.ts.net` through to Tailscale MagicDNS.

## Importing Little Snitch 6 Rules

You can import existing Little Snitch 6 rules, including `via` CLI rules, personal deny rules, and DNS encryption exceptions like Tailscale MagicDNS.

1. Turn on **Allow access via command-line interface** in **Little Snitch → Settings → Security**.
2. Run the export and import command:
   ```bash
   sudo littlesnitch export-model > /tmp/ls-model.json && python3 scripts/import-littlesnitch.py /tmp/ls-model.json && rm -f /tmp/ls-model.json
   ```
3. Turn that CLI setting back off in Little Snitch once the import finishes.

## Security & Guardrails

- **Can't lock itself out (immutable rules):** Core traffic (loopback, Snatch itself, `mDNSResponder`, `trustd`, and Pine's control plane) is always allowed. The agent can't cut off its own connection while deciding on a flow.
- **Agent guardrails:** MCP guardrails stop agents from turning on `allow_all` bypass mode, deleting immutable rules, or creating a blanket `any_process + any_host` allow rule.
- **Kernel-verified XPC:** The System Extension uses `NSXPCConnection.setCodeSigningRequirement`, so macOS only lets the signed `Snatch.app` binary connect.
- **Localhost-only API:** The HTTP/MCP/SSE server binds only to `127.0.0.1` and requires a random 256-bit bearer token stored with `0600` permissions.

## MCP Tools Reference (18 Tools)

Every tool includes MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`) for Pine's `approve: "tainted"` policy.

| Tool | Access | What it does |
|---|---|---|
| `snatch_status` | Read-only | Firewall mode, extension health, DNS settings, WireGuard VPN status, counts, and SSE subscribers |
| `snatch_list_pending` | Read-only | Outgoing connections currently paused and waiting for a decision |
| `snatch_list_rules` | Read-only | Saved rules (filter by `process`, `host`, or `action`) |
| `snatch_recent_connections` | Read-only | Recent connection log entries |
| `snatch_recent_dns` | Read-only | Recent encrypted DNS queries |
| `snatch_inspect_process` | Read-only | Inspect a binary on disk (code signature, Team ID, entitlements, SHA-256) |
| `snatch_decide_flow` | Write | Allow or deny one paused connection (`once`, `session`, or `permanent`) |
| `snatch_decide_batch` | Write | Resolve multiple paused connections in one call (saving a rule unblocks matching pending flows immediately) |
| `snatch_add_rule` | Write | Add a process/host rule (with an optional TTL) |
| `snatch_remove_rule` | Write | Delete a non-immutable rule by UUID |
| `snatch_dns_block` | Write | Block or unblock a domain (`exact` or `*.wildcard`); unblocking also allowlists it over subscribed lists |
| `snatch_dns_subscriptions` | Write | List, enable, disable, add, remove, or refresh DNS blocklists (HaGeZi, OISD, custom HTTPS lists) |
| `snatch_set_dns_upstream` | Write | Switch encrypted DNS upstream (`doh`, `dot`, or `system`) |
| `snatch_set_mode` | Write | Switch firewall mode (`smart_guard`, `ask_user`, `ask_pine`, `silent_deny`; bypass modes are UI-only) |
| `snatch_reload_rules` | Write | Hot-reload `config.json` and `rules.json` from `~/.config/snatch/` |
| `snatch_import_vpn_config` | Write | Import a WireGuard `.conf` or provider `.zip` into `~/.config/snatch/vpn/` (strips DNS & scripts; optional `activate`) |
| `snatch_remove_vpn_config` | Write | Remove an imported WireGuard VPN profile |
| `snatch_set_vpn` | Write | Connect, disconnect, or switch Snatch's native WireGuard VPN (`{enabled, profile?}`) |

## Architecture

Snatch has two parts: the menu bar app (`Snatch.app`) and a single macOS Network System Extension that runs the firewall (`NEFilterDataProvider`), encrypted DNS (`NEDNSProxyProvider`), and native WireGuard VPN (`NEPacketTunnelProvider` with embedded `wireguard-go`). They talk over a kernel-verified Mach XPC connection.

```text
┌──────────────────────────────────────────────────────────────────────────┐
│  Snatch.app (Menu Bar Host + Local Control Plane)                        │
│  ├─ MenuBarView + SystemExtensionManager + WireGuardManager              │
│  ├─ RuleStore (~/.config/snatch/{config.json,rules.json,token,vpn/})     │
│  └─ LocalHTTPServer (127.0.0.1:47717, Bearer auth)                       │
│     ├─ POST /mcp     (18 MCP tools, readOnlyHint annotations)            │
│     ├─ GET  /events  (SSE: pending_batch, audit_digest, flow_resolved,   │
│     │                      dns_blocked, mode_changed, vpn_changed)       │
│     └─ GET  /health                                                      │
└──────────────────────────────▲───────────────────────────────────────────┘
                               │ Mach XPC + NETunnelProviderSession
┌──────────────────────────────▼───────────────────────────────────────────┐
│  dev.drcmda.snatch.network.systemextension (Single NE Process)           │
│  ├─ FilterDataProvider   (NEFilterDataProvider — SNI/Host peek + pause)  │
│  ├─ DNSProxyProvider     (NEDNSProxyProvider — DoH/DoT + blocklist)      │
│  ├─ PacketTunnelProvider (NEPacketTunnelProvider — embedded wireguard-go)│
│  └─ ExtensionCore        (shared IP→domain cache, rule engine, queues)   │
└──────────────────────────────────────────────────────────────────────────┘
```

### Repository Layout

- `SnatchApp/`: The SwiftUI menu bar app (`SystemExtensionManager`, `WireGuardManager`, `RuleStore`, `LocalHTTPServer`, `MCPHandler`, `ExtensionClient`).
- `SnatchExtension/`: The Network System Extension running `FilterDataProvider`, `DNSProxyProvider`, `PacketTunnelProvider`, and `ExtensionCore`.
- `WireGuardGo/`: Embedded universal (`arm64` + `x86_64`) `wireguard-go` static library & C bridge.
- `Shared/`: Pure Swift models, `WireGuardConfig` parser/importer, the specificity-ranked `RuleEngine`, TLS/HTTP/DNS `PacketParsers`, `ProcessInspector` (`SecCode`, `libproc`, `KERN_PROCARGS2`), and the XPC protocol.
- `scripts/`: `build-wireguard-go.sh`, `snatch-mcp-stdio.py` (bundled stdio MCP bridge), `import-littlesnitch.py` (Little Snitch 6 importer), and `patch-mullvad-wg.py` (legacy `wg-quick` helper).
- `Tests/`: The `SnatchCoreTests` unit test suite covering rule specificity, TLS SNI / HTTP Host / DNS parsing, WireGuard `.conf`/`.zip` parsing & redaction, Smart Guard classification, Pine anti-deadlock rules, and MCP guardrails.
