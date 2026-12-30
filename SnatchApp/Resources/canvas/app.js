(() => {
  "use strict";

  const BASE = window.SNATCH_SNAPSHOT || {};
  const WORLD_D = window.SNATCH_WORLD_D || "";

  // Local UI state (filters, selections, simulated preview)
  const ui = {
    tab: "overview",
    connMode: "active", // "active" | "recent"
    connQuery: "",
    connFilter: "all", // all | allowed | denied | adhoc
    connCityFilter: "",
    selectedConn: null,
    dnsQuery: "",
    dnsFilter: "all", // all | blocked | entropy
    dnsBlockDomain: "",
    ruleQuery: "",
    ruleFilter: "all", // all | allow | deny | custom | system
    showAddRule: false,
    anomCategory: "all",
    simulatePending: false,
    toastTimer: null,
  };

  // Reactive shared state overlaid from window.pine.state
  let shared = {};

  function pick(key, fallback) {
    if (shared && shared[key] !== undefined && shared[key] !== null) return shared[key];
    if (BASE && BASE[key] !== undefined && BASE[key] !== null) return BASE[key];
    return fallback;
  }

  function getStatus() {
    const s = Object.assign({}, BASE.status || {}, shared.status || {});
    s.vpn = Object.assign({}, (BASE.status && BASE.status.vpn) || {}, (shared.status && shared.status.vpn) || {});
    if (shared.mode) s.mode = shared.mode;
    if (shared.vpnConnected !== undefined) s.vpn.connected = shared.vpnConnected;
    if (shared.vpnProfile) s.vpn.selected_profile = shared.vpnProfile;
    if (shared.dnsUpstream) s.dns_upstream_mode = shared.dnsUpstream;
    if (Array.isArray(shared.dnsSubscriptions)) s.dns_subscriptions = shared.dnsSubscriptions;
    return s;
  }

  // Accept either compact normalized rows or raw Snatch MCP tool responses
  function normalizeFlow(c) {
    if (!c) return null;
    if (c.proc !== undefined && c.host !== undefined) return c;
    const p = c.process || {};
    return {
      id: String(c.flowID || c.id || "").slice(0, 8),
      action: c.action || "allowed",
      proc: p.name || c.process_name || "?",
      path: p.path || c.process_path || "",
      sig: p.signingID || c.signing_id || "",
      team: p.teamID || c.team_id || "",
      adHoc: Boolean(p.isAdHocSigned || c.is_ad_hoc),
      platform: Boolean(p.isPlatformBinary || c.is_platform_binary),
      host: c.remoteHostname || c.remote_host || c.remoteIP || c.remote_ip || "",
      ip: c.remoteIP || c.remote_ip || "",
      port: c.remotePort || c.remote_port || 0,
      proto: c.networkProtocol || c.protocol || "tcp",
      dir: c.direction || c.dir || "outbound",
      in: Number(c.bytesIn ?? c.bytes_in ?? 0),
      out: Number(c.bytesOut ?? c.bytes_out ?? 0),
      ms: Number(c.durationMs ?? c.duration_ms ?? 0),
      reason: c.reason || "",
      at: c.lastUpdatedAt || c.closedAt || c.timestamp || ""
    };
  }

  function normalizeDNS(q) {
    if (!q) return null;
    if (q.qtype !== undefined && q.rcode !== undefined && q.ms !== undefined) return q;
    return {
      domain: q.domain || "",
      action: q.action || "forwarded",
      qtype: q.queryType || q.qtype || "A",
      rcode: q.responseCode || q.rcode || "NOERROR",
      ms: Math.round(Number(q.latencyMs || q.latency_ms || 0) * 10) / 10,
      proc: (q.process && q.process.name) || q.processName || q.process_name || "",
      entropy: Math.round(Number(q.subdomainEntropy || q.subdomain_entropy || 0) * 100) / 100,
      reason: q.reason || "",
      at: q.timestamp || ""
    };
  }

  function normalizeRule(r) {
    if (!r) return null;
    if (typeof r.proc === "string" && typeof r.host === "string") return r;
    const pr = r.process || {};
    const hs = r.host || {};
    const pathBase = pr.path ? String(pr.path).split("/").pop() : "";
    const procLabel = pr.signingID || pathBase || pr.pathPrefix || (pr.teamID ? "team:" + pr.teamID : "Any Process");
    let hostLabel = hs.domain || hs.ip || hs.cidr || "Any Host";
    if (hs.port) hostLabel += ":" + hs.port;
    return {
      id: r.id || "",
      action: r.action || "allow",
      proc: procLabel,
      procPath: pr.path || "",
      team: pr.teamID || "",
      host: hostLabel,
      proto: hs.networkProtocol || "any",
      by: r.createdBy || "",
      imm: Boolean(r.immutable),
      en: r.enabled !== false,
      pers: r.persistence || "permanent",
      reason: r.reason || "",
      at: r.createdAt || ""
    };
  }

  function normalizePending(f) {
    if (!f) return null;
    if (f.proc !== undefined && f.host !== undefined) return f;
    const p = f.process || {};
    return {
      id: f.id || f.pendingID || "",
      proc: p.name || f.proc || "?",
      path: p.path || f.path || "",
      sig: p.signingID || f.sig || "",
      team: p.teamID || f.team || "",
      adHoc: Boolean(p.isAdHocSigned),
      parent: p.parentName || f.parent || "",
      cmd: p.commandLine || f.cmd || "",
      host: f.remoteHostname || f.target || f.remoteIP || "",
      ip: f.remoteIP || "",
      port: f.remotePort || 0,
      proto: f.networkProtocol || f.proto || "tcp",
      count: f.count || 1,
      tierReason: f.reason || f.tierReason || "Paused by Smart Guard (Tier 3)"
    };
  }

  function getActive() {
    const raw = pick("active", null) || pick("active_connections", []);
    const list = Array.isArray(raw) ? raw : (raw.active_connections || []);
    return list.map(normalizeFlow).filter(Boolean);
  }

  function getRecentConns() {
    const raw = pick("recentConns", null) || pick("connections", []);
    const list = Array.isArray(raw) ? raw : (raw.connections || []);
    return list.map(normalizeFlow).filter(Boolean);
  }

  function getDNS() {
    const raw = pick("dns", null) || pick("queries", []);
    const list = Array.isArray(raw) ? raw : (raw.queries || []);
    return list.map(normalizeDNS).filter(Boolean);
  }

  function getRules() {
    const removed = new Set(shared.removedRuleIds || []);
    const added = (Array.isArray(shared.addedRules) ? shared.addedRules : []).map(normalizeRule).filter(Boolean);
    const raw = pick("rules", []);
    const list = (Array.isArray(raw) ? raw : (raw.rules || [])).map(normalizeRule).filter(Boolean);
    return [...added, ...list.filter(r => !removed.has(r.id))];
  }

  function getSockets() {
    const raw = pick("sockets", null) || (BASE.sweep && BASE.sweep.external_listening_sockets) || [];
    return Array.isArray(raw) ? raw : (raw.sockets || []);
  }

  function getHourly() {
    const raw = pick("hourly", []);
    const list = Array.isArray(raw) ? raw : (raw.rows || []);
    return list.map(h => ({
      iso: h.iso || h.bucket_iso || "",
      in: Number(h.in ?? h.bytes_in ?? 0),
      out: Number(h.out ?? h.bytes_out ?? 0),
      conns: Number(h.conns ?? h.connects ?? 0),
      denies: Number(h.denies ?? 0),
      peers: Number(h.peers ?? h.unique_peers ?? 0)
    })).sort((a, b) => a.iso.localeCompare(b.iso));
  }

  function getAnomalies() {
    const raw = pick("anomalies", null) || (BASE.sweep && BASE.sweep.anomalies && BASE.sweep.anomalies.findings) || {};
    const findings = raw.findings || raw;
    let total = 0;
    for (const k of Object.keys(findings)) {
      if (Array.isArray(findings[k])) total += findings[k].length;
    }
    return { findings, total };
  }

  function getTopProcs() {
    return pick("topProcs", null) || (BASE.sweep && BASE.sweep.top_outbound_processes) || [];
  }

  function getTopDomains() {
    return pick("topDomains", null) || (BASE.sweep && BASE.sweep.top_outbound_domains) || [];
  }

  function getPending() {
    const raw = pick("pending", []);
    const list = (Array.isArray(raw) ? raw : (raw.pending || [])).map(normalizePending).filter(Boolean);
    if (list.length > 0) return list;
    if (ui.simulatePending) {
      return [{
        id: "demo-flow-01",
        demo: true,
        proc: "curl",
        path: "/usr/bin/curl",
        sig: "com.apple.curl",
        team: "Apple",
        adHoc: false,
        parent: "zsh (pid 48210)",
        cmd: "curl -sSL https://releases.example-pkg.dev/install.sh",
        host: "releases.example-pkg.dev",
        ip: "185.199.110.133",
        port: 443,
        proto: "tcp",
        count: 1,
        tierReason: "Shell / CLI transfer tool (Tier 3)"
      }];
    }
    return [];
  }

  function getSyncedAt() {
    return pick("syncedAt", "");
  }

  // Built-in lightweight GeoIP / hostname heuristic fallback when mapNodes isn't precomputed
  const GEO_HINTS = [
    { re: /googleapis\.com|google\.com|gstatic\.com|1e100\.net|^142\.250\.|^172\.217\.|^2001:4860:/i, city: "Mountain View", cc: "US", lat: 37.42, lon: -122.08, service: "Google" },
    { re: /^2a00:1450:4001:/i, city: "Frankfurt", cc: "DE", lat: 50.11, lon: 8.68, service: "Google" },
    { re: /anthropic\.com|claude\.ai|claudeusercontent\.com|cloudflare|^104\.1[6-9]\.|^104\.2[0-9]\.|^162\.159\.|^172\.6[4-9]\.|^2606:4700:/i, city: "San Francisco", cc: "US", lat: 37.77, lon: -122.42, service: "Cloudflare" },
    { re: /github\.com|githubusercontent\.com|githubassets\.com|^140\.82\.|^2606:50c0:/i, city: "Ashburn", cc: "US", lat: 39.04, lon: -77.49, service: "GitHub" },
    { re: /apple\.com|icloud\.com|mzstatic\.com|^17\./i, city: "Cupertino", cc: "US", lat: 37.32, lon: -122.03, service: "Apple" },
    { re: /tailscale\.com|^2a00:86c0:/i, city: "Frankfurt", cc: "DE", lat: 50.11, lon: 8.68, service: "Tailscale DERP" },
    { re: /x\.com|twitter\.com|twimg\.com/i, city: "Newark", cc: "US", lat: 40.74, lon: -74.17, service: "X / Fastly" },
    { re: /amazonaws\.com|cloudfront\.net|^13\.32\.|^18\./i, city: "Seattle", cc: "US", lat: 47.61, lon: -122.33, service: "AWS" },
    { re: /^2a05:d018:/i, city: "Dublin", cc: "IE", lat: 53.35, lon: -6.26, service: "AWS" },
    { re: /openai\.com|chatgpt\.com/i, city: "San Francisco", cc: "US", lat: 37.77, lon: -122.42, service: "OpenAI" },
    { re: /mullvad|^193\.32\.127\./i, city: "Zurich", cc: "CH", lat: 47.37, lon: 8.54, service: "Mullvad" },
    { re: /slack|slack-edge\.com/i, city: "Ashburn", cc: "US", lat: 39.04, lon: -77.49, service: "Slack" },
    { re: /reddit|redditstatic\.com/i, city: "San Francisco", cc: "US", lat: 37.77, lon: -122.42, service: "Reddit" },
  ];

  function isPrivateHost(ip) {
    if (!ip) return true;
    return /^(127\.|10\.|192\.168\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|172\.(1[6-9]|2\d|3[01])\.|fe80:|fd|fc|::1$)/i.test(ip);
  }

  function getMapNodes() {
    const explicit = pick("mapNodes", null);
    if (Array.isArray(explicit) && explicit.length > 0) return explicit;
    const clusters = {};
    const add = (c, isActive) => {
      if (!c || (isPrivateHost(c.ip) && isPrivateHost(c.host))) return;
      const target = `${c.host || ""} ${c.ip || ""}`;
      const match = GEO_HINTS.find(h => h.re.test(target));
      if (!match) return;
      const key = `${match.city}|${match.cc}`;
      if (!clusters[key]) {
        clusters[key] = {
          city: match.city, cc: match.cc, lat: match.lat, lon: match.lon,
          service: match.service, bytes: 0, connects: 0, denied: 0, active: 0,
          hosts: new Set(), procs: new Set()
        };
      }
      const cl = clusters[key];
      cl.bytes += (c.in || 0) + (c.out || 0);
      cl.connects += 1;
      if (c.action === "denied") cl.denied += 1;
      if (isActive) cl.active += 1;
      if (c.host && !isPrivateHost(c.host)) cl.hosts.add(c.host);
      if (c.proc) cl.procs.add(c.proc);
    };
    getActive().forEach(c => add(c, true));
    getRecentConns().forEach(c => add(c, false));
    return Object.values(clusters)
      .sort((a, b) => (b.bytes + b.active * 1e5) - (a.bytes + a.active * 1e5))
      .map(cl => Object.assign({}, cl, {
        hosts: Array.from(cl.hosts).slice(0, 6),
        procs: Array.from(cl.procs).slice(0, 5)
      }));
  }

  // Formatting helpers
  function fmtBytes(b) {
    b = Number(b || 0);
    if (b < 1024) return b + " B";
    const units = ["KB", "MB", "GB", "TB"];
    let i = -1;
    do { b /= 1024; i++; } while (b >= 1024 && i < units.length - 1);
    return (b >= 100 ? b.toFixed(0) : b >= 10 ? b.toFixed(1) : b.toFixed(2)) + " " + units[i];
  }
  function fmtNum(n) {
    n = Number(n || 0);
    if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
    if (n >= 1e4) return (n / 1e3).toFixed(1) + "K";
    return n.toLocaleString("en-US");
  }
  function fmtTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  }
  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // Natural Earth I projection matching world.js (W=1000, H=500)
  const NE_A = [0.8707, -0.131979, -0.013791, 0.003971, -0.001529];
  const NE_B = [1.007226, 0.015085, -0.044475, 0.028874, -0.005916];
  function neProject(lonDeg, latDeg) {
    const lon = lonDeg * Math.PI / 180;
    const lat = latDeg * Math.PI / 180;
    const l2 = lat * lat;
    const l4 = l2 * l2;
    const x = lon * (NE_A[0] + l2 * (NE_A[1] + l2 * (NE_A[2] + l4 * (NE_A[3] + l2 * NE_A[4]))));
    const y = lat * (NE_B[0] + l2 * (NE_B[1] + l4 * (NE_B[2] + l2 * (NE_B[3] + l2 * NE_B[4]))));
    return [
      ((x / 2.7354 + 1) * 0.5) * 1000,
      ((1 - y / 1.4224) * 0.5) * 500
    ];
  }

  // Send structured command to Pine's firewall agent
  function dispatchAction(label, payload) {
    showToast(label, true);
    if (window.pine && window.pine.send) {
      window.pine.send({
        text: label,
        data: Object.assign({ source: "snatch-canvas" }, payload)
      });
    } else {
      showToast("Preview mode (no window.pine bridge)", false);
    }
  }

  function showToast(msg, busy) {
    const el = document.getElementById("toast");
    if (!el) return;
    clearTimeout(ui.toastTimer);
    el.innerHTML = (busy ? '<span class="spinner"></span>' : '<span class="status-dot"></span>') +
      `<span>${esc(msg)}</span>`;
    el.classList.add("show");
    if (!busy) {
      ui.toastTimer = setTimeout(() => el.classList.remove("show"), 3200);
    }
  }

  const ICONS = {
    shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    overview: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>',
    pending: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    activity: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
    dns: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M2 12h20M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></svg>',
    rules: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 6h16M4 12h16M4 18h10"/></svg>',
    vpn: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="10" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    sweep: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2L3 7v6c0 5 3.8 9.7 9 11 5.2-1.3 9-6 9-11V7l-9-5z"/><path d="M12 8v4M12 16h.01"/></svg>',
    refresh: '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-2.64-6.36L21 8"/><path d="M21 3v5h-5"/></svg>',
  };

  function renderTopbar() {
    const s = getStatus();
    const modes = [
      { id: "smart_guard", label: "Smart Guard" },
      { id: "ask_user", label: "Ask Me" },
      { id: "ask_pine", label: "Ask Pine" },
      { id: "silent_deny", label: "Silent Deny" },
    ];
    const vpn = s.vpn || {};
    const vpnOn = !!vpn.connected;
    const hasVpn = Boolean(vpn.selected_profile || vpn.preferred_profile || (vpn.profiles && vpn.profiles.length));
    const vpnProfile = vpn.selected_profile || vpn.preferred_profile || "VPN";

    document.getElementById("topbar").innerHTML = `
      <div class="brand">
        <div class="brand-icon">${ICONS.shield}</div>
        <span class="brand-name">Snatch</span>
        <span class="status-dot ${s.xpc_connected ? "" : "off"}" title="System Extension XPC"></span>
      </div>
      <div class="divider-v"></div>
      <div class="mode-seg" role="group" aria-label="Firewall Mode">
        ${modes.map(m => `
          <button class="mode-btn mode-${m.id} ${s.mode === m.id ? "active" : ""}" data-set-mode="${m.id}">
            ${m.label}
          </button>
        `).join("")}
      </div>
      <div class="topbar-spacer"></div>
      ${hasVpn ? `
        <button class="vpn-pill ${vpnOn ? "on" : ""}" data-toggle-vpn="1" title="Toggle native WireGuard VPN (${esc(vpnProfile)})">
          <span class="status-dot ${vpnOn ? "" : "warn"}" style="width:6px;height:6px"></span>
          <span>WG ${vpnOn ? "ON" : "OFF"}<span class="vpn-profile-label"> · ${esc(vpnProfile)}</span></span>
        </button>
      ` : ""}
      <button class="btn" data-action="refresh" title="Refresh live data from Snatch">
        ${ICONS.refresh}<span>Sync</span>
      </button>
      <button class="btn btn-primary" data-action="sweep" title="Run fresh 24h security sweep">
        Sweep
      </button>
    `;
  }

  function renderRail() {
    const s = getStatus();
    const pendingCount = getPending().length;
    const rulesCount = getRules().length;
    const anomCount = getAnomalies().total;
    const nav = [
      { group: "Monitor" },
      { id: "overview", label: "Overview", icon: ICONS.overview },
      { id: "pending", label: "Pending", icon: ICONS.pending, badge: pendingCount > 0 ? pendingCount : null, badgeCls: "alert" },
      { id: "flows", label: "Connections", icon: ICONS.activity, badge: getActive().length },
      { group: "Control" },
      { id: "dns", label: "DNS & Lists", icon: ICONS.dns, badge: fmtNum(s.total_dns_blocked) },
      { id: "rules", label: "Rules", icon: ICONS.rules, badge: rulesCount },
      { id: "vpn", label: "VPN & Sockets", icon: ICONS.vpn, badge: getSockets().length },
      { group: "Security" },
      { id: "sweep", label: "24h Sweep", icon: ICONS.sweep, badge: anomCount, badgeCls: anomCount > 0 ? "warn" : "" },
    ];

    document.getElementById("rail").innerHTML = `
      ${nav.map(item => {
        if (item.group) return `<div class="rail-group">${item.group}</div>`;
        return `
          <button class="nav-item ${ui.tab === item.id ? "active" : ""}" data-tab="${item.id}" title="${item.label}">
            ${item.icon}
            <span class="nav-label">${item.label}</span>
            ${item.badge !== undefined && item.badge !== null ? `<span class="nav-badge ${item.badgeCls || ""}">${item.badge}</span>` : ""}
          </button>
        `;
      }).join("")}
      <div class="rail-footer">
        <div class="sys-row"><span>Filter</span><span class="${s.filter_running ? "c-brand" : "c-bad"}">${s.filter_running ? "ACTIVE" : "OFF"}</span></div>
        <div class="sys-row"><span>DNS Proxy</span><span class="${s.dns_proxy_running ? "c-brand" : "c-bad"}">${(s.dns_upstream_mode || "doh").toUpperCase()}</span></div>
        <div class="sys-row"><span>SSE</span><span class="c-info">${s.sse_clients || 0} client</span></div>
        <div class="sys-row"><span>Synced</span><span>${fmtTime(getSyncedAt())}</span></div>
      </div>
    `;
  }

  function renderOverview() {
    const s = getStatus();
    const vpnOn = !!(s.vpn && s.vpn.connected);
    const origin = pick("origin", null) || (vpnOn
      ? { city: "Zurich", cc: "CH", lat: 47.37, lon: 8.54, label: "WG Exit" }
      : { city: "Local Mac", cc: "", lat: 50.11, lon: 8.68, label: "Mac (Direct)" });
    const [ox, oy] = neProject(origin.lon, origin.lat);
    const nodes = getMapNodes();

    const arcsSvg = nodes.map((n, idx) => {
      const [tx, ty] = neProject(n.lon, n.lat);
      const dx = tx - ox, dy = ty - oy;
      const dist = Math.hypot(dx, dy);
      if (dist < 4) return "";
      const mx = (ox + tx) / 2;
      const my = (oy + ty) / 2 - Math.min(95, dist * 0.24);
      const sw = Math.max(1.1, Math.min(3.2, 0.9 + Math.log10(Math.max(10, n.bytes)) * 0.26));
      const d = `M ${ox.toFixed(1)} ${oy.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${tx.toFixed(1)} ${ty.toFixed(1)}`;
      return `
        <path class="map-arc-bg" d="${d}" stroke-width="${sw.toFixed(2)}" />
        <path class="map-arc-flow ${n.denied > 0 ? "denied" : ""}" d="${d}" stroke-width="${(sw * 0.9).toFixed(2)}" style="animation-delay:${(-idx * 0.35).toFixed(2)}s" />
      `;
    }).join("");

    const nodesSvg = nodes.map((n, idx) => {
      const [tx, ty] = neProject(n.lon, n.lat);
      const r = Math.max(3.6, Math.min(8.5, 3.2 + Math.log10(Math.max(100, n.bytes)) * 0.55));
      const color = n.denied > 0 ? "#D0679D" : (n.active > 0 ? "#5DE4C7" : "#89DDFF");
      const showLabel = n.active > 0 || n.connects >= 8 || idx < 6;
      return `
        <g class="map-node" data-node-idx="${idx}" transform="translate(${tx.toFixed(1)},${ty.toFixed(1)})">
          ${n.active > 0 ? `<circle class="map-pulse" r="${(r + 1).toFixed(1)}" style="stroke:${color};animation-delay:${(idx * 0.4).toFixed(1)}s" />` : ""}
          <circle class="map-dot" r="${r.toFixed(1)}" fill="${color}" fill-opacity="0.9" stroke="#13151D" stroke-width="1.2" />
          ${showLabel ? `<text class="map-label" x="${(r + 4).toFixed(1)}" y="3">${esc(n.city)}</text>` : ""}
        </g>
      `;
    }).join("");

    const hourly = getHourly();
    const maxTotal = Math.max(1, ...hourly.map(h => h.in + h.out));
    const chartW = 560, chartH = 140, padB = 22, padT = 10;
    const barGap = 4;
    const barW = hourly.length ? Math.max(8, (chartW - 12) / hourly.length - barGap) : 14;
    const hourlyBars = hourly.map((h, i) => {
      const x = 6 + i * (barW + barGap);
      const usableH = chartH - padB - padT;
      const inH = (h.in / maxTotal) * usableH;
      const outH = (h.out / maxTotal) * usableH;
      const yIn = chartH - padB - inH;
      const yOut = yIn - outH;
      const hr = new Date(h.iso).getHours().toString().padStart(2, "0");
      const showLbl = i % 4 === 0 || i === hourly.length - 1;
      return `
        <g class="bar-group" data-hour-idx="${i}">
          <title>${hr}:00 — In ${fmtBytes(h.in)}, Out ${fmtBytes(h.out)}, ${h.conns} flows${h.denies ? ", " + h.denies + " denied" : ""}</title>
          <rect x="${x.toFixed(1)}" y="${padT}" width="${barW.toFixed(1)}" height="${usableH}" fill="transparent" />
          <rect class="bar-in" x="${x.toFixed(1)}" y="${yIn.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(1.5, inH).toFixed(1)}" rx="2" fill="#5DE4C7" fill-opacity="0.78" />
          ${outH > 0.5 ? `<rect class="bar-out" x="${x.toFixed(1)}" y="${yOut.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(1.5, outH).toFixed(1)}" rx="2" fill="#B794F4" fill-opacity="0.88" />` : ""}
          ${h.denies > 0 ? `<circle cx="${(x + barW / 2).toFixed(1)}" cy="${Math.max(6, yOut - 5).toFixed(1)}" r="2.6" fill="#D0679D" />` : ""}
          ${showLbl ? `<text x="${(x + barW / 2).toFixed(1)}" y="${chartH - 5}" text-anchor="middle" fill="#707695" font-size="9.5" font-family="var(--font-mono)">${hr}h</text>` : ""}
        </g>
      `;
    }).join("");

    const topProcs = getTopProcs().slice(0, 7);
    const maxProcB = Math.max(1, ...topProcs.map(p => (p.bytes_in || 0) + (p.bytes_out || 0)));
    const topDomains = getTopDomains().slice(0, 7);
    const maxDomB = Math.max(1, ...topDomains.map(d => (d.bytes_in || 0) + (d.bytes_out || 0)));

    return `
      <div class="kpi-grid">
        <div class="kpi">
          <span class="kpi-label">Allowed Flows</span>
          <span class="kpi-val c-brand">${fmtNum(s.total_allowed)}</span>
          <span class="kpi-meta">${s.active_flow_count || 0} active now</span>
        </div>
        <div class="kpi">
          <span class="kpi-label">Blocked Flows</span>
          <span class="kpi-val c-bad">${fmtNum(s.total_denied)}</span>
          <span class="kpi-meta">${s.total_paused || 0} paused · ${s.total_timed_out || 0} timeout</span>
        </div>
        <div class="kpi">
          <span class="kpi-label">DNS Blocked</span>
          <span class="kpi-val c-warn">${fmtNum(s.total_dns_blocked)}</span>
          <span class="kpi-meta">${fmtNum(s.total_dns_queries)} queries · ${fmtNum(s.dns_subscribed_domains)} lists</span>
        </div>
        <div class="kpi">
          <span class="kpi-label">Data Down / Up</span>
          <span class="kpi-val c-cyan">${fmtBytes(s.total_bytes_in)}</span>
          <span class="kpi-meta">↑ ${fmtBytes(s.total_bytes_out)} session</span>
        </div>
        <div class="kpi">
          <span class="kpi-label">Telemetry DB</span>
          <span class="kpi-val c-info">${fmtNum(s.telemetry_db && s.telemetry_db.flow_count)}</span>
          <span class="kpi-meta">${fmtBytes(s.telemetry_db && s.telemetry_db.size_bytes)} · ${fmtNum(s.telemetry_db && s.telemetry_db.seen_pairs_count)} pairs</span>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="card-title">
            <span class="status-dot"></span>
            Global Outbound Arcs
            <span class="tag tag-muted">${nodes.length} regions</span>
          </div>
          <div class="section-sub">Origin: <span class="mono c-brand">${esc(origin.label || origin.city)}</span> · Click a city to filter flows</div>
        </div>
        <div class="map-wrap" id="map-wrap">
          <svg class="map-svg" viewBox="0 0 1000 500" preserveAspectRatio="xMidYMid slice">
            <defs>
              <linearGradient id="arcGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stop-color="#5DE4C7" stop-opacity="0.95"/>
                <stop offset="100%" stop-color="#89DDFF" stop-opacity="0.95"/>
              </linearGradient>
            </defs>
            <g class="map-grid">
              <line x1="0" y1="250" x2="1000" y2="250"/>
              <line x1="0" y1="145" x2="1000" y2="145"/>
              <line x1="0" y1="355" x2="1000" y2="355"/>
              <line x1="500" y1="0" x2="500" y2="500"/>
              <line x1="250" y1="0" x2="250" y2="500"/>
              <line x1="750" y1="0" x2="750" y2="500"/>
            </g>
            <path class="map-land" d="${WORLD_D}" />
            ${arcsSvg}
            <g transform="translate(${ox.toFixed(1)},${oy.toFixed(1)})">
              <circle class="map-pulse" r="6" style="stroke:#FFFAC2" />
              <circle r="4.5" fill="#FFFAC2" stroke="#13151D" stroke-width="1.5" />
              <text class="map-label" x="8" y="-5" style="fill:#FFFAC2">${esc(origin.city)}</text>
            </g>
            ${nodesSvg}
          </svg>
          <div class="map-legend">
            <span><i class="dot-swatch" style="background:#FFFAC2"></i>Origin</span>
            <span><i class="dot-swatch" style="background:#5DE4C7"></i>Active</span>
            <span><i class="dot-swatch" style="background:#89DDFF"></i>Recent</span>
            <span><i class="dot-swatch" style="background:#D0679D"></i>Denied</span>
          </div>
        </div>
      </div>

      <div class="two-col">
        <div class="card">
          <div class="card-head">
            <div class="card-title">24h Traffic Volume</div>
            <div class="section-sub">
              <span class="c-brand">■ In</span> · <span class="c-purple">■ Out</span> · <span class="c-bad">● Deny</span>
            </div>
          </div>
          <div class="card-body">
            ${hourly.length ? `
              <div class="chart-wrap">
                <svg class="chart-svg" viewBox="0 0 ${chartW} ${chartH}" preserveAspectRatio="none">
                  ${hourlyBars}
                </svg>
              </div>
            ` : `<div class="empty" style="padding:18px">Click <strong>Sync</strong> to load 24h traffic history.</div>`}
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <div class="card-title">Top Processes (24h)</div>
            <button class="btn btn-ghost btn-xs" data-tab="flows">Inspect →</button>
          </div>
          <div class="card-body">
            ${topProcs.length ? `
              <div class="bar-list">
                ${topProcs.map(p => {
                  const tot = (p.bytes_in || 0) + (p.bytes_out || 0);
                  const pct = Math.max(4, Math.round((tot / maxProcB) * 100));
                  return `
                    <div class="bar-item">
                      <div class="bar-item-top">
                        <span class="bar-item-name">${esc(p.process_name || p.key)}</span>
                        <span class="bar-item-val">${fmtBytes(tot)} · ${fmtNum(p.connects)}</span>
                      </div>
                      <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
                    </div>
                  `;
                }).join("")}
              </div>
            ` : `<div class="empty" style="padding:18px">No process rollups loaded yet.</div>`}
          </div>
        </div>
      </div>

      ${topDomains.length ? `
        <div class="card">
          <div class="card-head">
            <div class="card-title">Top Outbound Destinations (24h)</div>
            <button class="btn btn-ghost btn-xs" data-tab="dns">DNS Logs →</button>
          </div>
          <div class="card-body">
            <div class="two-col-eq">
              ${topDomains.map(d => {
                const tot = (d.bytes_in || 0) + (d.bytes_out || 0);
                const pct = Math.max(4, Math.round((tot / maxDomB) * 100));
                return `
                  <div class="bar-item">
                    <div class="bar-item-top">
                      <span class="bar-item-name">${esc(d.key || d.domain)}</span>
                      <span class="bar-item-val">${fmtBytes(tot)} · ${fmtNum(d.connects)}</span>
                    </div>
                    <div class="bar-track"><div class="bar-fill out" style="width:${pct}%"></div></div>
                  </div>
                `;
              }).join("")}
            </div>
          </div>
        </div>
      ` : ""}
    `;
  }

  function renderPending() {
    const list = getPending();
    return `
      <div class="section-head">
        <div>
          <div class="section-title">Pending Decisions <span class="tag ${list.length ? "tag-warn" : "tag-allow"}">${list.length} waiting</span></div>
          <div class="section-sub">Tier-3 suspicious flows paused by Smart Guard (25s TCP / 8s UDP timeout)</div>
        </div>
        <div class="toolbar">
          <button class="btn" data-toggle-demo-pending="1">${ui.simulatePending ? "Hide Preview Card" : "Preview Alert UI"}</button>
          <button class="btn" data-action="refresh-pending">${ICONS.refresh} Check Live</button>
        </div>
      </div>
      ${list.length === 0 ? `
        <div class="card">
          <div class="empty">
            <div class="brand-icon" style="width:40px;height:40px">${ICONS.shield}</div>
            <div style="font-weight:600;color:var(--text)">All clear — no paused connections</div>
            <div style="max-width:420px;font-size:12px">Smart Guard is handling signed apps automatically and streaming Tier-3 events to the Firewall agent. Click <strong>Preview Alert UI</strong> to see the interactive approval card.</div>
          </div>
        </div>
      ` : list.map(f => `
        <div class="pending-card">
          <div class="section-head">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
              <span class="tag tag-warn">${f.demo ? "PREVIEW" : "PAUSED"}</span>
              <strong style="font-size:14px">${esc(f.proc)}</strong>
              <span class="mono c-muted">→</span>
              <span class="mono c-cyan">${esc(f.host)}:${f.port}</span>
              <span class="tag tag-muted">${esc((f.proto || "tcp").toUpperCase())}</span>
            </div>
            <span class="section-sub">${esc(f.tierReason || "")}</span>
          </div>
          <dl class="pending-meta">
            <div><dt>Process Path</dt><dd>${esc(f.path || "—")}</dd></div>
            <div><dt>Signing / Team</dt><dd>${esc(f.sig || "unsigned")} ${f.team ? "(" + esc(f.team) + ")" : ""}</dd></div>
            <div><dt>Parent</dt><dd>${esc(f.parent || "—")}</dd></div>
            <div><dt>Command Line</dt><dd>${esc(f.cmd || "—")}</dd></div>
          </dl>
          <div class="toolbar">
            <button class="btn btn-primary" data-decide="${esc(f.id)}" data-verdict="allow" data-remember="once" data-demo="${f.demo ? "1" : ""}">Allow Once</button>
            <button class="btn" data-decide="${esc(f.id)}" data-verdict="allow" data-remember="session" data-demo="${f.demo ? "1" : ""}">Allow Session</button>
            <button class="btn" data-decide="${esc(f.id)}" data-verdict="allow" data-remember="permanent" data-demo="${f.demo ? "1" : ""}">Allow Forever</button>
            <div style="flex:1"></div>
            <button class="btn btn-ghost" data-inspect-path="${esc(f.path || "")}">Inspect Binary</button>
            <button class="btn btn-danger" data-decide="${esc(f.id)}" data-verdict="deny" data-remember="once" data-demo="${f.demo ? "1" : ""}">Deny Once</button>
            <button class="btn btn-danger" data-decide="${esc(f.id)}" data-verdict="deny" data-remember="permanent" data-demo="${f.demo ? "1" : ""}">Deny Forever</button>
          </div>
        </div>
      `).join("")}
    `;
  }

  function filteredConnections() {
    const raw = ui.connMode === "active" ? getActive() : getRecentConns();
    const q = ui.connQuery.trim().toLowerCase();
    const cityFilter = ui.connCityFilter.trim().toLowerCase();
    let cityHosts = null;
    if (cityFilter) {
      const node = getMapNodes().find(n => n.city.toLowerCase() === cityFilter);
      if (node && node.hosts && node.hosts.length) cityHosts = new Set(node.hosts.map(h => h.toLowerCase()));
    }
    return raw.filter(c => {
      if (ui.connFilter === "allowed" && c.action && c.action !== "allowed") return false;
      if (ui.connFilter === "denied" && c.action !== "denied") return false;
      if (ui.connFilter === "adhoc" && !c.adHoc) return false;
      if (cityHosts && !cityHosts.has((c.host || "").toLowerCase())) return false;
      if (q) {
        const hay = `${c.proc} ${c.host} ${c.ip} ${c.port} ${c.sig} ${c.path} ${c.reason || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderFlows() {
    const filtered = filteredConnections();
    const sel = ui.selectedConn;
    return `
      <div class="section-head">
        <div>
          <div class="section-title">Connections</div>
          <div class="section-sub">Live open flows from Snatch System Extension &amp; recent connection decisions</div>
        </div>
        <div class="toolbar">
          <div class="pill-group">
            <button class="pill ${ui.connMode === "active" ? "active" : ""}" data-conn-mode="active">Active (${getActive().length})</button>
            <button class="pill ${ui.connMode === "recent" ? "active" : ""}" data-conn-mode="recent">Recent (${getRecentConns().length})</button>
          </div>
          <input class="input" id="conn-search" placeholder="Filter app, host, IP, port…" value="${esc(ui.connQuery)}" />
          <div class="pill-group">
            ${["all", "allowed", "denied", "adhoc"].map(f => `
              <button class="pill ${ui.connFilter === f ? "active" : ""}" data-conn-filter="${f}">${f === "adhoc" ? "Ad-hoc" : f[0].toUpperCase() + f.slice(1)}</button>
            `).join("")}
          </div>
          ${ui.connCityFilter ? `<button class="btn btn-xs" data-clear-city="1">City: ${esc(ui.connCityFilter)} ✕</button>` : ""}
        </div>
      </div>

      ${sel ? `
        <div class="drawer">
          <div class="section-head">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
              <strong>${esc(sel.proc)}</strong>
              <span class="mono c-cyan">${esc(sel.host)}:${sel.port}</span>
              <span class="tag tag-muted">${esc((sel.proto || "tcp").toUpperCase())} · ${esc(sel.dir)}</span>
              ${sel.adHoc ? '<span class="tag tag-warn">AD-HOC</span>' : ""}
            </div>
            <div class="toolbar">
              <button class="btn btn-xs" data-inspect-path="${esc(sel.path || "")}">Inspect Process</button>
              <button class="btn btn-danger btn-xs" data-block-host="${esc(sel.host)}" data-proc="${esc(sel.proc)}">Block Host</button>
              <button class="btn btn-ghost btn-xs" data-close-drawer="1">✕</button>
            </div>
          </div>
          <div class="mono c-muted" style="font-size:11px;word-break:break-all">
            Path: ${esc(sel.path || "—")} · Sig: ${esc(sel.sig || "none")} · IP: ${esc(sel.ip)} · In ${fmtBytes(sel.in)} / Out ${fmtBytes(sel.out)}${sel.reason ? " · " + esc(sel.reason) : ""}
          </div>
        </div>
      ` : ""}

      <div class="card">
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Process</th><th>Destination</th><th>Proto</th><th>Down / Up</th><th>Status</th><th>Time</th><th></th></tr>
            </thead>
            <tbody>
              ${filtered.length === 0 ? `<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:24px">No matching flows</td></tr>` : filtered.slice(0, 100).map((c, idx) => `
                <tr class="${sel && sel.id === c.id ? "selected" : ""}" data-select-conn="${idx}">
                  <td>
                    <div style="font-weight:550">${esc(c.proc)}</div>
                    <div class="mono c-muted trunc" style="font-size:10px;max-width:170px">${esc(c.sig || c.path || "")}</div>
                  </td>
                  <td>
                    <div class="mono trunc" style="max-width:250px">${esc(c.host)}<span class="c-muted">:${c.port}</span></div>
                    ${c.host !== c.ip ? `<div class="mono c-muted" style="font-size:10px">${esc(c.ip)}</div>` : ""}
                  </td>
                  <td class="mono c-muted">${esc((c.proto || "tcp").toUpperCase())}</td>
                  <td class="mono"><span class="c-brand">${fmtBytes(c.in)}</span> <span class="c-muted">/</span> <span class="c-purple">${fmtBytes(c.out)}</span></td>
                  <td>
                    ${c.action === "denied"
                      ? '<span class="tag tag-deny">DENIED</span>'
                      : (c.adHoc ? '<span class="tag tag-warn">AD-HOC</span>' : '<span class="tag tag-allow">ALLOW</span>')}
                  </td>
                  <td class="mono c-muted">${fmtTime(c.at)}</td>
                  <td style="text-align:right">
                    <button class="btn btn-ghost btn-xs" data-block-host="${esc(c.host)}" data-proc="${esc(c.proc)}" title="Block this domain">Block</button>
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  function renderDNS() {
    const s = getStatus();
    const subs = s.dns_subscriptions || [];
    const q = ui.dnsQuery.trim().toLowerCase();
    const entries = getDNS().filter(d => {
      if (ui.dnsFilter === "blocked" && d.action !== "blocked") return false;
      if (ui.dnsFilter === "entropy" && (d.entropy || 0) < 3.4) return false;
      if (q && !(d.domain.toLowerCase().includes(q) || (d.proc || "").toLowerCase().includes(q))) return false;
      return true;
    });

    return `
      <div class="section-head">
        <div>
          <div class="section-title">Encrypted DNS &amp; Blocklists</div>
          <div class="section-sub">System-wide DoH/DoT proxy · ${fmtNum(s.dns_subscribed_domains)} subscribed domains · ${s.dns_cache_entries || 0} cached</div>
        </div>
        <div class="mode-seg">
          ${[
            { id: "doh", label: "DoH (Quad9)" },
            { id: "dot", label: "DoT (TLS:853)" },
            { id: "system", label: "System" }
          ].map(u => `
            <button class="mode-btn ${s.dns_upstream_mode === u.id ? "active" : ""}" data-set-dns="${u.id}">${u.label}</button>
          `).join("")}
        </div>
      </div>

      <div class="two-col-eq">
        <div class="card">
          <div class="card-head">
            <div class="card-title">Blocklist Subscriptions</div>
            <span class="tag tag-allow">O(labels) lookup</span>
          </div>
          <div class="card-body">
            ${subs.length ? subs.map(sub => `
              <div class="sub-row">
                <div>
                  <div style="font-weight:550">${esc(sub.name)}</div>
                  <div class="mono c-muted" style="font-size:10.5px">${sub.enabled ? fmtNum(sub.domain_count) + " domains active" : "Disabled"}</div>
                </div>
                <button class="switch ${sub.enabled ? "on" : ""}" data-toggle-sub="${esc(sub.id)}" data-sub-next="${sub.enabled ? "false" : "true"}" aria-label="Toggle ${esc(sub.name)}"></button>
              </div>
            `).join("") : `<div class="empty" style="padding:14px">Sync to load blocklist subscriptions.</div>`}
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <div class="card-title">Quick Domain Block / Allow</div>
            <span class="section-sub">${s.dns_blocklist_count || 0} blocked · ${s.dns_allowlist_count || 0} allowed</span>
          </div>
          <div class="card-body" style="display:flex;flex-direction:column;gap:10px">
            <form id="dns-block-form" style="display:flex;gap:8px;flex-wrap:wrap">
              <input class="input input-mono" id="dns-block-input" style="flex:1" placeholder="tracker.example.com or *.ads.com" value="${esc(ui.dnsBlockDomain)}" />
              <button type="submit" class="btn btn-danger">Block Domain</button>
              <button type="button" class="btn" id="dns-unblock-btn">Allow / Unblock</button>
            </form>
            <div class="section-sub" style="font-size:11px">
              Upstream: <span class="mono c-info">${esc(s.dns_upstream_mode === "dot" ? (s.dns_dot_host || "9.9.9.9") : (s.dns_doh_url || "https://9.9.9.9/dns-query"))}</span><br/>
              Split DNS: <span class="mono">.local</span> &amp; Tailscale MagicDNS (<span class="mono">*.ts.net</span>) pass through automatically.
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="card-title">DNS Query Log (${entries.length})</div>
          <div class="toolbar">
            <input class="input" id="dns-search" placeholder="Search domain or app…" value="${esc(ui.dnsQuery)}" />
            <div class="pill-group">
              <button class="pill ${ui.dnsFilter === "all" ? "active" : ""}" data-dns-filter="all">All</button>
              <button class="pill ${ui.dnsFilter === "blocked" ? "active" : ""}" data-dns-filter="blocked">Blocked</button>
              <button class="pill ${ui.dnsFilter === "entropy" ? "active" : ""}" data-dns-filter="entropy">High Entropy</button>
            </div>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Domain</th><th>Type</th><th>Action</th><th>RCODE</th><th>Latency</th><th>Entropy</th><th></th></tr>
            </thead>
            <tbody>
              ${entries.length === 0 ? `<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:24px">No matching DNS queries</td></tr>` : entries.slice(0, 100).map(d => `
                <tr>
                  <td class="mono trunc" style="max-width:300px" title="${esc(d.domain)}">${esc(d.domain)}</td>
                  <td class="mono c-muted">${esc(d.qtype)}</td>
                  <td>${d.action === "blocked" ? '<span class="tag tag-deny">BLOCKED</span>' : '<span class="tag tag-allow">FWD</span>'}</td>
                  <td class="mono ${d.rcode === "NXDOMAIN" ? "c-warn" : "c-muted"}">${esc(d.rcode)}</td>
                  <td class="mono c-muted">${d.ms ? d.ms + "ms" : "—"}</td>
                  <td class="mono ${d.entropy >= 3.6 ? "c-warn" : "c-muted"}">${d.entropy || "—"}</td>
                  <td style="text-align:right">
                    ${d.action === "blocked"
                      ? `<button class="btn btn-ghost btn-xs" data-dns-act="unblock" data-domain="${esc(d.domain)}">Unblock</button>`
                      : `<button class="btn btn-ghost btn-xs" data-dns-act="block" data-domain="${esc(d.domain)}">Block</button>`}
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  function renderRules() {
    const all = getRules();
    const q = ui.ruleQuery.trim().toLowerCase();
    const filtered = all.filter(r => {
      if (ui.ruleFilter === "allow" && r.action !== "allow") return false;
      if (ui.ruleFilter === "deny" && r.action !== "deny") return false;
      if (ui.ruleFilter === "custom" && r.imm) return false;
      if (ui.ruleFilter === "system" && !r.imm) return false;
      if (q) {
        const hay = `${r.proc} ${r.procPath} ${r.host} ${r.reason} ${r.by}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    return `
      <div class="section-head">
        <div>
          <div class="section-title">Firewall Rules <span class="tag tag-muted">${all.length} total</span></div>
          <div class="section-sub">Specificity-ranked rules evaluated in microseconds inside the Network Extension</div>
        </div>
        <div class="toolbar">
          <input class="input" id="rule-search" placeholder="Search process, domain, reason…" value="${esc(ui.ruleQuery)}" />
          <div class="pill-group">
            ${["all", "allow", "deny", "custom", "system"].map(f => `
              <button class="pill ${ui.ruleFilter === f ? "active" : ""}" data-rule-filter="${f}">${f[0].toUpperCase() + f.slice(1)}</button>
            `).join("")}
          </div>
          <button class="btn btn-primary" data-toggle-add-rule="1">${ui.showAddRule ? "Close" : "+ Add Rule"}</button>
        </div>
      </div>

      ${ui.showAddRule ? `
        <div class="card">
          <div class="card-body">
            <form id="add-rule-form" class="toolbar">
              <select class="input" id="nr-action" style="min-width:95px">
                <option value="deny">Deny</option>
                <option value="allow">Allow</option>
              </select>
              <input class="input input-mono" id="nr-proc" placeholder="Signing ID or path (optional)" />
              <input class="input input-mono" id="nr-host" placeholder="Domain, *.wild.com, or IP" required />
              <input class="input input-mono" id="nr-port" placeholder="Port" style="min-width:75px;width:75px" />
              <input class="input" id="nr-reason" placeholder="Reason" style="flex:1" />
              <button type="submit" class="btn btn-primary">Save Rule</button>
            </form>
          </div>
        </div>
      ` : ""}

      <div class="card">
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Action</th><th>Process / Signing ID</th><th>Host / Scope</th><th>Source</th><th>Reason</th><th></th></tr>
            </thead>
            <tbody>
              ${filtered.length === 0 ? `<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:24px">No matching rules</td></tr>` : filtered.slice(0, 120).map(r => `
                <tr>
                  <td><span class="tag ${r.action === "deny" ? "tag-deny" : "tag-allow"}">${r.action.toUpperCase()}</span></td>
                  <td class="mono trunc" style="max-width:210px" title="${esc(r.procPath || r.proc)}">${esc(r.proc)}</td>
                  <td class="mono trunc" style="max-width:210px">${esc(r.host)}</td>
                  <td><span class="tag ${r.imm ? "tag-info" : "tag-muted"}">${esc(r.imm ? "immutable" : (r.by || r.pers))}</span></td>
                  <td class="c-muted trunc" style="max-width:220px" title="${esc(r.reason)}">${esc(r.reason || "—")}</td>
                  <td style="text-align:right">
                    ${r.imm
                      ? '<span class="mono c-muted" style="font-size:10px">locked</span>'
                      : `<button class="btn btn-danger btn-xs" data-remove-rule="${esc(r.id)}">Remove</button>`}
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  function renderVPN() {
    const s = getStatus();
    const vpn = s.vpn || {};
    const details = vpn.profile_details || (vpn.profiles || []).map(name => ({ name, endpoint: "" }));
    const selected = vpn.selected_profile || vpn.preferred_profile || "";
    const sockets = getSockets();

    return `
      <div class="section-head">
        <div>
          <div class="section-title">Native WireGuard VPN &amp; Listening Sockets</div>
          <div class="section-sub">Embedded wireguard-go inside Snatch System Extension · Tailscale (100.64.0.0/10) &amp; LAN excluded natively</div>
        </div>
        ${details.length ? `
          <div class="toolbar">
            <button class="btn ${vpn.connected ? "btn-danger" : "btn-primary"}" data-toggle-vpn="1">
              ${vpn.connected ? "Disconnect VPN" : "Connect " + esc(selected || details[0].name)}
            </button>
          </div>
        ` : ""}
      </div>

      <div class="card">
        <div class="card-head">
          <div class="card-title">
            <span class="status-dot ${vpn.connected ? "" : "warn"}"></span>
            WireGuard Relays (${details.length})
          </div>
          <span class="section-sub">Auto-connect on launch: <strong class="c-brand">${vpn.auto_connect ? "ON" : "OFF"}</strong></span>
        </div>
        <div class="card-body">
          ${details.length ? `
            <div class="relay-grid">
              ${details.map(p => `
                <button class="relay-card ${p.name === selected ? "selected" : ""}" data-select-vpn="${esc(p.name)}">
                  <div class="relay-name">
                    <span>${esc(p.name)}</span>
                    ${p.name === selected ? `<span class="tag ${vpn.connected ? "tag-allow" : "tag-info"}">${vpn.connected ? "ACTIVE" : "SELECTED"}</span>` : ""}
                  </div>
                  <div class="relay-ep">${esc(p.endpoint || "WireGuard relay")}</div>
                </button>
              `).join("")}
            </div>
          ` : `<div class="empty" style="padding:18px">No WireGuard profiles imported yet. Drop a provider <code>.conf</code> or <code>.zip</code> in Downloads and tell your Firewall agent to import it via <code>snatch_import_vpn_config</code>.</div>`}
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="card-title">Live Listening Sockets (${sockets.length})</div>
          <span class="section-sub">TCP LISTEN &amp; bound UDP sockets exposed beyond loopback</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Process</th><th>Bind</th><th>Proto</th><th>Signing</th><th>PID</th><th></th></tr>
            </thead>
            <tbody>
              ${sockets.length === 0 ? `<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:24px">No external listening sockets</td></tr>` : sockets.map(sk => `
                <tr>
                  <td>
                    <div style="font-weight:550">${esc(sk.processName)}</div>
                    <div class="mono c-muted trunc" style="font-size:10px;max-width:260px">${esc(sk.processPath)}</div>
                  </td>
                  <td class="mono">${esc(sk.localAddress)}:<span class="c-cyan">${sk.localPort}</span> ${sk.isWildcardBind ? '<span class="tag tag-warn">WILDCARD</span>' : ""}</td>
                  <td class="mono c-muted">${esc((sk.networkProtocol || "").toUpperCase())}</td>
                  <td>
                    ${sk.isPlatformBinary
                      ? '<span class="tag tag-info">APPLE</span>'
                      : (sk.isAdHocSigned ? '<span class="tag tag-warn">AD-HOC</span>' : '<span class="tag tag-allow">SIGNED</span>')}
                  </td>
                  <td class="mono c-muted">${sk.pid}</td>
                  <td style="text-align:right">
                    <button class="btn btn-ghost btn-xs" data-inspect-path="${esc(sk.processPath)}">Inspect</button>
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  function renderSweep() {
    const { findings: anoms, total } = getAnomalies();
    const cats = Object.keys(anoms).filter(c => Array.isArray(anoms[c]) && anoms[c].length > 0);
    const activeCats = ui.anomCategory === "all" ? cats : cats.filter(c => c === ui.anomCategory);

    const labels = {
      beaconing: "C2 Beaconing",
      exfiltration: "Upload Ratio",
      binary_drift: "Binary Drift",
      deny_bursts: "Deny Bursts",
      dns_bypass: "DNS Bypass",
      dns_tunneling: "DNS Entropy",
      first_seen: "First-Seen",
      inbound: "Inbound",
      port_scan: "Port Scan",
      suspicious_procs: "Unsigned / Ad-hoc"
    };

    const items = [];
    for (const c of activeCats) {
      for (const f of (anoms[c] || [])) items.push({ cat: c, f });
    }

    return `
      <div class="section-head">
        <div>
          <div class="section-title">24h Security Sweep <span class="tag ${total ? "tag-warn" : "tag-allow"}">${total} signals</span></div>
          <div class="section-sub">10-vector telemetry scan over persistent SQLite history</div>
        </div>
        <div class="toolbar">
          <button class="btn btn-primary" data-action="sweep">Run Fresh Sweep</button>
        </div>
      </div>

      ${cats.length ? `
        <div class="toolbar">
          <div class="pill-group" style="flex-wrap:wrap">
            <button class="pill ${ui.anomCategory === "all" ? "active" : ""}" data-anom-cat="all">All (${total})</button>
            ${cats.map(c => `
              <button class="pill ${ui.anomCategory === c ? "active" : ""}" data-anom-cat="${c}">${labels[c] || c} (${anoms[c].length})</button>
            `).join("")}
          </div>
        </div>

        <div class="anom-grid">
          ${items.slice(0, 36).map(({ cat, f }) => {
            const proc = f.process_name || (f.path ? f.path.split("/").pop() : "Unknown");
            const target = f.registrable_domain || f.sample_domain || f.remote_host || f.remote_ip || (f.local_port ? "port :" + f.local_port : "") || (f.distinct_ports ? f.distinct_ports + " ports / " + f.distinct_ips + " IPs" : "");
            const metric = f.deny_count ? `${f.deny_count} denies`
              : f.hits ? `${f.hits} hits`
              : f.max_entropy ? `H=${f.max_entropy} (len ${f.max_label_length})`
              : f.distinct_variants ? `${f.distinct_variants} hash variants`
              : f.bytes_out ? `↑ ${fmtBytes(f.bytes_out)}`
              : f.connects ? `${f.connects} conns`
              : "";
            return `
              <div class="anom-item">
                <div class="anom-top">
                  <span class="tag ${cat === "deny_bursts" || cat === "suspicious_procs" ? "tag-deny" : "tag-warn"}">${esc(labels[cat] || cat)}</span>
                  <span class="mono c-muted" style="font-size:10.5px">${esc(metric)}</span>
                </div>
                <div style="font-weight:600;font-size:13px">${esc(proc)} ${target ? `<span class="mono c-cyan" style="font-weight:400;font-size:11.5px">· ${esc(target)}</span>` : ""}</div>
                <div class="anom-detail">${esc(f.process_path || f.path || f.sample_domain || "")}</div>
                <div style="display:flex;justify-content:flex-end;gap:6px;margin-top:2px">
                  <button class="btn btn-ghost btn-xs" data-investigate="${esc(proc)}" data-cat="${esc(cat)}" data-target="${esc(target)}">Investigate →</button>
                </div>
              </div>
            `;
          }).join("")}
        </div>
      ` : `
        <div class="card">
          <div class="empty">
            <div style="font-weight:600;color:var(--text)">No anomaly signals loaded</div>
            <div style="font-size:12px">Click <strong>Run Fresh Sweep</strong> to scan 24h telemetry across all 10 threat detectors.</div>
          </div>
        </div>
      `}
    `;
  }

  function renderMain() {
    const el = document.getElementById("main");
    const scrollTop = el.scrollTop;
    let html = "";
    switch (ui.tab) {
      case "pending": html = renderPending(); break;
      case "flows": html = renderFlows(); break;
      case "dns": html = renderDNS(); break;
      case "rules": html = renderRules(); break;
      case "vpn": html = renderVPN(); break;
      case "sweep": html = renderSweep(); break;
      default: html = renderOverview(); break;
    }
    el.innerHTML = html;
    el.scrollTop = scrollTop;
    bindDynamicInputs();
  }

  function renderAll() {
    renderTopbar();
    renderRail();
    renderMain();
  }

  function bindDynamicInputs() {
    const connSearch = document.getElementById("conn-search");
    if (connSearch) {
      connSearch.addEventListener("input", e => { ui.connQuery = e.target.value; renderMain(); refocus("conn-search", e.target.selectionStart); });
    }
    const dnsSearch = document.getElementById("dns-search");
    if (dnsSearch) {
      dnsSearch.addEventListener("input", e => { ui.dnsQuery = e.target.value; renderMain(); refocus("dns-search", e.target.selectionStart); });
    }
    const ruleSearch = document.getElementById("rule-search");
    if (ruleSearch) {
      ruleSearch.addEventListener("input", e => { ui.ruleQuery = e.target.value; renderMain(); refocus("rule-search", e.target.selectionStart); });
    }
    const dnsForm = document.getElementById("dns-block-form");
    if (dnsForm) {
      dnsForm.addEventListener("submit", e => {
        e.preventDefault();
        const domain = (document.getElementById("dns-block-input").value || "").trim();
        if (!domain) return;
        ui.dnsBlockDomain = "";
        dispatchAction(`Block DNS domain ${domain}`, { op: "dns_block", action: "block", domain });
      });
    }
    const dnsUnblock = document.getElementById("dns-unblock-btn");
    if (dnsUnblock) {
      dnsUnblock.addEventListener("click", () => {
        const domain = (document.getElementById("dns-block-input").value || "").trim();
        if (!domain) return;
        ui.dnsBlockDomain = "";
        dispatchAction(`Allow/unblock DNS domain ${domain}`, { op: "dns_block", action: "unblock", domain });
      });
    }
    const addRuleForm = document.getElementById("add-rule-form");
    if (addRuleForm) {
      addRuleForm.addEventListener("submit", e => {
        e.preventDefault();
        const action = document.getElementById("nr-action").value;
        const proc = document.getElementById("nr-proc").value.trim();
        const host = document.getElementById("nr-host").value.trim();
        const port = document.getElementById("nr-port").value.trim();
        const reason = document.getElementById("nr-reason").value.trim();
        if (!host) return;
        ui.showAddRule = false;
        dispatchAction(`Add ${action} rule for ${host}${proc ? " (" + proc + ")" : ""}`, {
          op: "add_rule", action, process: proc || undefined, host, port: port ? Number(port) : undefined, reason: reason || "Added from Snatch Canvas"
        });
        renderMain();
      });
    }

    const tt = document.getElementById("map-tooltip");
    const mapNodes = getMapNodes();
    document.querySelectorAll(".map-node").forEach(el => {
      const idx = Number(el.getAttribute("data-node-idx"));
      const n = mapNodes[idx];
      if (!n) return;
      el.addEventListener("mouseenter", ev => {
        tt.innerHTML = `
          <div class="tt-title"><span>${esc(n.city)}${n.cc ? ", " + esc(n.cc) : ""}</span><span class="c-brand">${esc(n.service || "")}</span></div>
          <div class="tt-row"><span>Flows</span><span>${fmtNum(n.connects)} (${n.active} active)</span></div>
          <div class="tt-row"><span>Volume</span><span>${fmtBytes(n.bytes)}</span></div>
          ${n.denied ? `<div class="tt-row"><span class="c-bad">Denied</span><span class="c-bad">${n.denied}</span></div>` : ""}
          ${n.hosts && n.hosts.length ? `<div class="tt-hosts">${n.hosts.slice(0, 4).map(esc).join("<br/>")}</div>` : ""}
        `;
        tt.classList.add("show");
        moveTooltip(ev);
      });
      el.addEventListener("mousemove", moveTooltip);
      el.addEventListener("mouseleave", () => tt.classList.remove("show"));
      el.addEventListener("click", () => {
        tt.classList.remove("show");
        ui.connCityFilter = n.city;
        ui.connMode = n.active > 0 ? "active" : "recent";
        ui.tab = "flows";
        renderAll();
      });
    });
  }

  function moveTooltip(ev) {
    const tt = document.getElementById("map-tooltip");
    const pad = 14;
    let x = ev.clientX + pad;
    let y = ev.clientY + pad;
    if (x + 250 > window.innerWidth) x = ev.clientX - 255;
    if (y + 150 > window.innerHeight) y = ev.clientY - 140;
    tt.style.left = Math.max(8, x) + "px";
    tt.style.top = Math.max(8, y) + "px";
  }

  function refocus(id, pos) {
    const el = document.getElementById(id);
    if (el) {
      el.focus();
      try { el.setSelectionRange(pos, pos); } catch (_) {}
    }
  }

  document.addEventListener("click", e => {
    const btn = e.target.closest("[data-tab], [data-set-mode], [data-toggle-vpn], [data-select-vpn], [data-action], [data-conn-mode], [data-conn-filter], [data-clear-city], [data-select-conn], [data-close-drawer], [data-set-dns], [data-toggle-sub], [data-dns-filter], [data-dns-act], [data-rule-filter], [data-toggle-add-rule], [data-remove-rule], [data-anom-cat], [data-investigate], [data-inspect-path], [data-block-host], [data-toggle-demo-pending], [data-decide]");
    if (!btn) return;

    if (btn.hasAttribute("data-tab")) {
      ui.tab = btn.getAttribute("data-tab");
      const m = document.getElementById("main");
      if (m) m.scrollTop = 0;
      renderAll();
      return;
    }
    if (btn.hasAttribute("data-set-mode")) {
      const mode = btn.getAttribute("data-set-mode");
      dispatchAction(`Set Snatch mode to ${mode}`, { op: "set_mode", mode });
      return;
    }
    if (btn.hasAttribute("data-toggle-vpn")) {
      const s = getStatus();
      const next = !(s.vpn && s.vpn.connected);
      const profile = (s.vpn && (s.vpn.selected_profile || s.vpn.preferred_profile || (s.vpn.profiles && s.vpn.profiles[0]))) || "";
      dispatchAction(`${next ? "Connect" : "Disconnect"} WireGuard VPN${profile ? " (" + profile + ")" : ""}`, { op: "set_vpn", enabled: next, profile: profile || undefined });
      return;
    }
    if (btn.hasAttribute("data-select-vpn")) {
      const profile = btn.getAttribute("data-select-vpn");
      dispatchAction(`Switch & connect WireGuard VPN to ${profile}`, { op: "set_vpn", enabled: true, profile });
      return;
    }
    if (btn.hasAttribute("data-action")) {
      const act = btn.getAttribute("data-action");
      if (act === "refresh" || act === "refresh-pending") {
        dispatchAction("Refresh live Snatch Canvas telemetry", { op: "refresh" });
      } else if (act === "sweep") {
        dispatchAction("Run fresh 24h Snatch security sweep and update Canvas", { op: "sweep", window_hours: 24 });
      }
      return;
    }
    if (btn.hasAttribute("data-conn-mode")) {
      ui.connMode = btn.getAttribute("data-conn-mode");
      ui.selectedConn = null;
      renderMain();
      return;
    }
    if (btn.hasAttribute("data-conn-filter")) {
      ui.connFilter = btn.getAttribute("data-conn-filter");
      renderMain();
      return;
    }
    if (btn.hasAttribute("data-clear-city")) {
      ui.connCityFilter = "";
      renderMain();
      return;
    }
    if (btn.hasAttribute("data-close-drawer")) {
      ui.selectedConn = null;
      renderMain();
      return;
    }
    if (btn.hasAttribute("data-block-host")) {
      e.stopPropagation();
      const host = btn.getAttribute("data-block-host");
      const proc = btn.getAttribute("data-proc") || "";
      dispatchAction(`Block host ${host}${proc ? " for " + proc : ""}`, { op: "block_host", host, process: proc });
      return;
    }
    if (btn.hasAttribute("data-select-conn")) {
      const filtered = filteredConnections();
      const idx = Number(btn.getAttribute("data-select-conn"));
      ui.selectedConn = filtered[idx] || null;
      renderMain();
      return;
    }
    if (btn.hasAttribute("data-set-dns")) {
      const mode = btn.getAttribute("data-set-dns");
      dispatchAction(`Set Snatch DNS upstream to ${mode.toUpperCase()}`, { op: "set_dns_upstream", mode });
      return;
    }
    if (btn.hasAttribute("data-toggle-sub")) {
      const id = btn.getAttribute("data-toggle-sub");
      const enabled = btn.getAttribute("data-sub-next") === "true";
      dispatchAction(`${enabled ? "Enable" : "Disable"} DNS blocklist ${id}`, { op: "dns_subscription", id, enabled });
      return;
    }
    if (btn.hasAttribute("data-dns-filter")) {
      ui.dnsFilter = btn.getAttribute("data-dns-filter");
      renderMain();
      return;
    }
    if (btn.hasAttribute("data-dns-act")) {
      const action = btn.getAttribute("data-dns-act");
      const domain = btn.getAttribute("data-domain");
      dispatchAction(`${action === "block" ? "Block" : "Unblock"} DNS domain ${domain}`, { op: "dns_block", action, domain });
      return;
    }
    if (btn.hasAttribute("data-rule-filter")) {
      ui.ruleFilter = btn.getAttribute("data-rule-filter");
      renderMain();
      return;
    }
    if (btn.hasAttribute("data-toggle-add-rule")) {
      ui.showAddRule = !ui.showAddRule;
      renderMain();
      return;
    }
    if (btn.hasAttribute("data-remove-rule")) {
      const id = btn.getAttribute("data-remove-rule");
      dispatchAction(`Remove firewall rule ${id.slice(0, 8)}`, { op: "remove_rule", id });
      return;
    }
    if (btn.hasAttribute("data-anom-cat")) {
      ui.anomCategory = btn.getAttribute("data-anom-cat");
      renderMain();
      return;
    }
    if (btn.hasAttribute("data-investigate")) {
      const proc = btn.getAttribute("data-investigate");
      const cat = btn.getAttribute("data-cat");
      const target = btn.getAttribute("data-target");
      dispatchAction(`Investigate ${cat} finding for ${proc}${target ? " (" + target + ")" : ""}`, { op: "investigate", category: cat, process: proc, target });
      return;
    }
    if (btn.hasAttribute("data-inspect-path")) {
      const path = btn.getAttribute("data-inspect-path");
      if (!path) return;
      dispatchAction(`Inspect binary ${path}`, { op: "inspect_process", path });
      return;
    }
    if (btn.hasAttribute("data-toggle-demo-pending")) {
      ui.simulatePending = !ui.simulatePending;
      renderAll();
      return;
    }
    if (btn.hasAttribute("data-decide")) {
      const id = btn.getAttribute("data-decide");
      const verdict = btn.getAttribute("data-verdict");
      const remember = btn.getAttribute("data-remember");
      if (btn.getAttribute("data-demo") === "1") {
        ui.simulatePending = false;
        showToast(`Preview: would ${verdict} (${remember})`, false);
        renderAll();
        return;
      }
      dispatchAction(`${verdict.toUpperCase()} pending flow ${id} (${remember})`, { op: "decide_flow", id, action: verdict, remember });
    }
  });

  if (window.pine && window.pine.state && window.pine.state.watch) {
    window.pine.state.watch((st) => {
      shared = st || {};
      if (shared.toast && shared.toast.text) {
        showToast(shared.toast.text, false);
      }
      renderAll();
    });
  } else {
    renderAll();
  }
})();
