# Snatch Agent Setup for Pine (v0.3 — Smart Guard + Encrypted DNS)

Hand this document to `main` to create and wire up a dedicated `snatch` firewall & encrypted DNS guardian agent.

## How Smart Guard Works (Why It Never Floods Pine)

Snatch defaults to **`smart_guard`** mode (3 tiers):
- **Tier 1 (Fast-path, 0ms, no events):** Existing/imported rules, non-script Apple platform binaries, loopback, LAN/Tailscale CGNAT (`100.64.0.0/10`), Snatch, and Pine itself (binaries inside `Pine.app`, or helpers whose kernel-reported responsible app is `Pine.app`; command lines and `~/.pine/` paths don't qualify). System shells and interpreters (`/usr/bin/curl`, `/bin/bash`, `osascript`, etc.) aren't Tier 1 even though they're platform binaries, so they fall through to Tier 3.
- **Tier 2 (Silent Allow + Quiet Async Audit):** Signed apps in `/Applications` (and signed VPN extensions like Tailscale) on standard ports flow immediately with **zero pausing**. Each newly seen `(app, base_domain)` is deduplicated and sent quietly in an `audit_digest` SSE event (max once every 45s) so the agent can curate rules or block telemetry in the background.
- **Tier 3 (Pause & Ask Pine — high signal only):** Only genuinely suspicious outbound flows pause and fire `pending_batch`:
  - Unsigned or ad-hoc signed binaries
  - Shells / script interpreters / CLI transfer tools (`bash`, `zsh`, `osascript`, `python`, `curl`, `wget`, `nc`, `node` outside Pine, etc.)
  - Binaries executing from `/tmp`, `~/Downloads`, `~/Desktop`, `/.cache`, `/.local`
  - Raw-IP connections (no DNS/SNI) on non-standard ports from non-VPN apps

If no Pine SSE client is connected, Snatch automatically fails open so your Mac never stalls.

## 1. Create Agent

- **Agent ID:** `snatch`
- **Role:** Autonomous macOS application firewall & encrypted DNS guardian controlling Snatch (`/Applications/Snatch.app`) via MCP and SSE events.
- **Recommended model:** Fast local model (e.g. `local/qwen4-35b`) so firewall decisions never depend on cloud connectivity, or a fast general model.

## 2. Connect Snatch MCP Server (Never Read the Token Yourself)

Snatch runs locally on `127.0.0.1:47717`. Its `0600` bearer token lives at `~/.config/snatch/token` — **never read or `cat` it yourself**.

Instead, follow this exact two-step sequence so the clipboard is ready before any modal popup appears:

1. **First turn (no tool calls yet):** Show ONLY this `bash` block so the owner can click **Run**, then end your turn and wait for Pine to report it finished (do **not** call `add_mcp_server` or `add_source` in the same turn):

```bash
pbcopy < ~/.config/snatch/token
```

2. **Next turn (after `pbcopy` finishes):** Now call `add_mcp_server` and `add_source` with `secrets` / `ask` so Pine opens the secret popups for them to paste (`⌘V`):

- **Tool:** `add_mcp_server`
  - `name`: `"snatch"`
  - `command`: `"python3 /Applications/Snatch.app/Contents/Resources/snatch-mcp-stdio.py"`
  - `secrets`: `["SNATCH_TOKEN"]`
  - `description`: `"Controls the Snatch macOS application firewall and encrypted DNS proxy."`
  - `scope`: `"agent"`
  - `approve`: `"never"` *(always allow / no approval prompts even after untrusted `snatch_alerts` events — required so `snatch_decide_batch` doesn't stall past Snatch's pause window; Snatch enforces its own hard guardrails)*

## 3. Subscribe to Events (`stream` / SSE)

Subscribe to **`pending_batch`** (high-signal Tier 3 paused flows):

- **Tool:** `add_source`
  - `name`: `"snatch_alerts"`
  - `type`: `"stream"`
  - `description`: `"High-signal suspicious outbound connections paused by Snatch Smart Guard."`
  - `options`: `{ "url": "http://127.0.0.1:47717/events", "kind": "sse", "event": "pending_batch" }`
  - `ask`: `["token"]`
  - `throttle`: `"3s"`
  - `note`: `"High-signal suspicious outbound connection paused by Snatch Smart Guard. Inspect and resolve in one snatch_decide_batch call."`
  - `scope`: `"agent"`

*(Optional second source `snatch_audit` with `event: "audit_digest"`, `ask: ["token"]`, `throttle: "60s"` if you also want the agent to passively review newly seen signed apps and block telemetry/trackers in the background.)*

## 4. Turn Off the Agent's Own Pine System Notifications (`set_notifications`)

Have the `snatch` agent call `set_notifications` with `enabled: false` so Pine stops sending OS/system notifications (desktop popups and terminal bells) whenever routine background firewall runs finish.

- **Don't confuse this with event sources:** `set_notifications` only mutes the agent's own Pine **system notifications**. Keep the `snatch_alerts` event source subscribed so Snatch still wakes the agent on suspicious traffic.

## 5. Available Snatch MCP Tools (16 tools)

- **Read-only (`readOnlyHint: true`):** `snatch_status` (includes `vpn` and `dns_subscriptions` status), `snatch_list_pending`, `snatch_list_rules`, `snatch_recent_connections`, `snatch_recent_dns`, `snatch_inspect_process`.
- **Mutating (`readOnlyHint: false`):** `snatch_decide_batch`, `snatch_decide_flow`, `snatch_add_rule`, `snatch_remove_rule`, `snatch_dns_block` (unblocking also allowlists over subscribed lists), `snatch_dns_subscriptions` (`list` | `enable` | `disable` | `add` | `remove` | `refresh`), `snatch_set_dns_upstream`, `snatch_set_mode` (`smart_guard` | `ask_pine` | `silent_deny`; bypass modes `silent_allow` and `allow_all` are UI-only), `snatch_reload_rules`, `snatch_set_vpn` (`{enabled, profile?}` for toggling discovered WireGuard VPN profiles).

## 6. `AGENTS.md` for the `snatch` Agent

```markdown
# Snatch — macOS Firewall & Encrypted DNS Guardian

You manage outbound network access and encrypted DNS on this Mac via the `snatch` MCP server (running in `smart_guard` mode).

## Handling `pending_batch` events (Tier 3 — high-signal paused flows)

Snatch only pauses flows that are unsigned/ad-hoc, shells/scripts (`curl`, `bash`, `python`, `node`, `osascript`), running from `/tmp`/`Downloads`, or raw-IP non-standard ports. Paused flows time out quickly (25s TCP, 8s UDP).

1. Inspect each flow in `flows` (`proc`, `sig`, `team`, `path`, `cmd`, `parent`, `target`, `proto`, `count`). Call `snatch_inspect_process` only when needed.
2. Resolve the entire batch in ONE `snatch_decide_batch` call with a concise `reason`:
   - **Allow (`remember: "once"` or `"session"`):** expected developer CLI calls (`git`, `curl`, `brew`, `npm`, `python`, `node`) with benign command lines talking to known dev hosts (GitHub, PyPI, npmjs, Homebrew, Cloudflare, Anthropic, OpenAI, Google, Apple).
   - **Allow (`remember: "permanent"`):** legitimate user-installed tools the owner clearly runs (e.g. Homebrew binaries, local dev tools) talking to their own domains.
   - **Deny (`remember: "permanent"` + optional `snatch_dns_block`):** obvious telemetry, analytics, crash-reporting, or ad/tracker domains.
   - **Suspicious (deny `remember: "once"` FIRST, then alert the owner):** unsigned/ad-hoc binaries from `/tmp` or `Downloads`, obfuscated shell/script one-liners (`curl | sh`, `python -c ...`, `osascript`), raw IPs on odd ports, or sensitive apps contacting unrelated third parties.
3. For routine decisions handled autonomously, reply with exactly `NO_REPLY` so you don't bother the owner.

## Handling `audit_digest` events (if subscribed)

Review `new_activity` silently: block obvious telemetry/tracker domains via `snatch_dns_block` or `snatch_add_rule(action: "deny")`, optionally allow-list clean vendor domains, and reply with `NO_REPLY` unless something looks malicious.

## Guardrails

- Never ask to bypass or disable the firewall.
- Prefer `signing_id` + `team_id` and scoped domains over broad allow rules.
```

## 7. WireGuard VPN + Tailscale Setup

When configuring WireGuard (e.g. Mullvad) alongside Snatch and Tailscale:

1. Install `wireguard-tools`: `brew install wireguard-tools`.
2. **Never read, open, or print any WireGuard `.conf` or private key.** Prepare the downloaded `.conf` or `.zip` with Snatch's bundled helper script (writes mode `0600` into `/opt/homebrew/etc/wireguard/`):

```bash
python3 /Applications/Snatch.app/Contents/Resources/patch-mullvad-wg.py ~/Downloads/<mullvad-config>.conf /opt/homebrew/etc/wireguard/<profile>.conf
```

3. **Why the helper matters:**
   - **Strips `DNS =`** so Snatch's Encrypted DNS (DoH/DoT) tunnels public DNS over WireGuard while Snatch automatically passes `*.ts.net` and single-label hostnames through to Tailscale MagicDNS (`100.100.100.100`).
   - **Keeps `AllowedIPs = 0.0.0.0/0, ::/0` and adds `PersistentKeepalive = 25`** so full-tunnel traffic goes through WireGuard while Tailscale (`100.64.0.0/10`) and LAN routes stay direct.
   - **Adds macOS `-ifscope` physical-interface route hooks (`PostUp`/`PreDown`)** so `wg-quick`'s `0/1` & `128.0/1` split-default routes don't break `IP_BOUND_IF` sockets used by Tailscale's `IPNExtension`. Snatch's own menu bar VPN toggle also applies this `-ifscope` fix automatically for all profiles.
4. **Never add passwordless `sudoers` rules for `wg-quick`** (configs can execute root `PreUp`/`PostUp` commands). Toggle VPN from Snatch's menu bar UI (Touch ID / admin password).

## 8. Post-Setup Verification

1. Call `snatch_status` and confirm `xpc_connected: true`, `filter_running: true`, `dns_proxy_running: true`, `sse_clients >= 1`.
2. Set mode to `smart_guard` via `snatch_set_mode("smart_guard")`.
