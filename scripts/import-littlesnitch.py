#!/usr/bin/env python3
"""Import Little Snitch 6 `export-model` JSON rules and DNS exceptions into Snatch.

Usage:
  sudo littlesnitch export-model > /tmp/ls-model.json
  python3 scripts/import-littlesnitch.py /tmp/ls-model.json
"""

import ipaddress
import json
import os
import sys
import tempfile
import urllib.request
import uuid
from datetime import datetime, timezone

SNATCH_DIR = os.path.expanduser("~/.config/snatch")
RULES_PATH = os.path.join(SNATCH_DIR, "rules.json")
CONFIG_PATH = os.path.join(SNATCH_DIR, "config.json")
TOKEN_PATH = os.path.join(SNATCH_DIR, "token")
MCP_URL = "http://127.0.0.1:47717/mcp"


def parse_ports(val):
    """Return (ports_list, has_unrepresentable_range).

    ports_list is [None] for any port, or a list of integer ports [80, 443, ...].
    """
    if val is None or val == "any":
        return [None], False
    if isinstance(val, int):
        return ([val] if 1 <= val <= 65535 else [None]), False

    named = {
        "http": 80, "https": 443, "dns": 53, "ssh": 22, "ntp": 123,
        "imap": 143, "imaps": 993, "smtp": 25, "smtps": 465, "dhcp": 68,
    }
    raw = str(val).strip()
    if not raw or raw.lower() == "any":
        return [None], False

    parts = [p.strip() for p in raw.split(",") if p.strip()]
    ports = []
    has_range = False
    for part in parts:
        if "-" in part:
            has_range = True
            continue
        if part.isdigit():
            p = int(part)
            if 1 <= p <= 65535:
                ports.append(p)
        elif part.lower() in named:
            ports.append(named[part.lower()])
        else:
            has_range = True

    if ports and not has_range:
        return ports, False
    if has_range:
        return [None], True
    return [None], False


def parse_protocol(val):
    if not val or str(val).lower() in ("any", "all"):
        return None
    s = str(val).lower()
    if s in ("tcp", "6"):
        return "tcp"
    if s in ("udp", "17"):
        return "udp"
    return None


def parse_process_token(proc):
    """Parse a single Little Snitch process/via token into (matcher_dict, recognized_bool)."""
    if proc is None or proc == "" or proc == "any":
        return {}, True

    matcher = {}
    if isinstance(proc, str):
        if proc.startswith("identifier."):
            rest = proc[len("identifier."):]
            if "/" in rest:
                team, sig = rest.split("/", 1)
                if team.upper() == "APPLE":
                    matcher["platformBinaryOnly"] = True
                elif team and team != "-":
                    matcher["teamID"] = team
                if sig:
                    matcher["signingID"] = sig
            else:
                matcher["signingID"] = rest
            return matcher, bool(matcher)

        if proc == "appGroup.macOS":
            return {"platformBinaryOnly": True}, True

        if proc.startswith("path."):
            rel = proc[len("path."):]
            full = rel if rel.startswith("/") else "/" + rel
            if "*" in full:
                prefix = full.split("*", 1)[0]
                if prefix and prefix != "/":
                    matcher["pathPrefix"] = prefix
                    return matcher, True
                return {}, False
            matcher["path"] = full
            return matcher, True

        if proc.startswith("/"):
            if "*" in proc:
                prefix = proc.split("*", 1)[0]
                if prefix and prefix != "/":
                    matcher["pathPrefix"] = prefix
                    return matcher, True
                return {}, False
            matcher["path"] = proc
            return matcher, True

        # e.g. iOSSimulator.App.app/App or unsupported group
        return {}, False

    if isinstance(proc, dict):
        ident = proc.get("identifier") or proc.get("bundleIdentifier") or proc.get("signingIdentifier")
        path = proc.get("path")
        team = proc.get("teamIdentifier")
        if ident and ident != "any":
            if "/" in ident and not ident.startswith("/"):
                t, s = ident.split("/", 1)
                if t.upper() == "APPLE":
                    matcher["platformBinaryOnly"] = True
                elif t and t != "-":
                    matcher["teamID"] = t
                if s:
                    matcher["signingID"] = s
            else:
                matcher["signingID"] = ident
        if team:
            if str(team).upper() == "APPLE":
                matcher["platformBinaryOnly"] = True
            else:
                matcher["teamID"] = team
        if path and not matcher.get("signingID"):
            matcher["path"] = path
        return matcher, bool(matcher)

    return {}, False


def parse_process(ls_rule):
    """Extract Snatch ProcessMatcher from Little Snitch 6 rule fields.

    When Little Snitch records both `process` (responsible app like Ghostty) and `via`
    (the actual connecting CLI binary like node/python/ffmpeg), NEFilterDataProvider
    sees the actual connecting binary (`via`), so prefer `via`.
    """
    if ls_rule.get("via"):
        return parse_process_token(ls_rule["via"])
    if "process" in ls_rule and ls_rule["process"] is not None:
        return parse_process_token(ls_rule["process"])

    matcher = {}
    for k in ("processIdentifier", "bundleIdentifier", "signingIdentifier"):
        if ls_rule.get(k):
            matcher["signingID"] = ls_rule[k]
            return matcher, True
    if ls_rule.get("processPath"):
        matcher["path"] = ls_rule["processPath"]
        return matcher, True
    return {}, True


def extract_host_targets(ls_rule):
    """Return (targets_list, has_unrepresentable_port_range)."""
    ports, has_port_range = parse_ports(ls_rule.get("ports") or ls_rule.get("port"))
    proto = parse_protocol(ls_rule.get("protocol"))

    base_targets = []
    for port in ports:
        b = {}
        if port is not None:
            b["port"] = port
        if proto is not None:
            b["networkProtocol"] = proto
        base_targets.append(b)

    targets = []

    def add_domain(d, wildcard=False):
        d = str(d).strip().rstrip(".").lower()
        if not d:
            return
        if wildcard and not d.startswith("*."):
            d = f"*.{d}"
        for base in base_targets:
            m = dict(base)
            m["domain"] = d
            targets.append(m)

    def add_addr(a):
        a = str(a).strip()
        if not a:
            return
        if "/" in a:
            try:
                net = ipaddress.ip_network(a, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    for base in base_targets:
                        m = dict(base)
                        m["cidr"] = str(net)
                        targets.append(m)
            except ValueError:
                pass
        else:
            try:
                ipaddress.ip_address(a)
                for base in base_targets:
                    m = dict(base)
                    m["ip"] = a
                    targets.append(m)
            except ValueError:
                add_domain(a, wildcard=False)

    for key, is_wild in (
        ("remote-domains", True),
        ("remoteDomains", True),
        ("remote-hosts", False),
        ("remoteHosts", False),
    ):
        vals = ls_rule.get(key)
        if isinstance(vals, str):
            add_domain(vals, wildcard=is_wild)
        elif isinstance(vals, list):
            for v in vals:
                add_domain(v, wildcard=is_wild)

    for key in ("remote-addresses", "remoteAddresses"):
        vals = ls_rule.get(key)
        if isinstance(vals, str):
            for item in vals.split(","):
                add_addr(item)
        elif isinstance(vals, list):
            for v in vals:
                add_addr(v)

    remote = ls_rule.get("remote")
    if isinstance(remote, str):
        r = remote.strip().lower()
        if r in ("any", "internet"):
            targets.extend(dict(b) for b in base_targets)
        elif r == "local-net":
            for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
                for base in base_targets:
                    m = dict(base)
                    m["cidr"] = cidr
                    targets.append(m)
        elif r not in ("", "bonjour", "multicast", "broadcast"):
            add_addr(r)
    elif isinstance(remote, dict):
        for k, is_wild in (("domains", True), ("hosts", False), ("domain", True), ("host", False)):
            v = remote.get(k)
            if isinstance(v, str):
                add_domain(v, wildcard=is_wild)
            elif isinstance(v, list):
                for item in v:
                    add_domain(item, wildcard=is_wild)
        for k in ("addresses", "address", "ip"):
            v = remote.get(k)
            if isinstance(v, str):
                add_addr(v)
            elif isinstance(v, list):
                for item in v:
                    add_addr(item)
        if not targets and remote.get("type") in ("any", "internet"):
            targets.extend(dict(b) for b in base_targets)

    if not targets:
        if ls_rule.get("remote") is None and not any(
            k in ls_rule
            for k in ("remote-domains", "remote-hosts", "remote-addresses", "remoteDomains", "remoteHosts", "remoteAddresses")
        ):
            targets.extend(dict(b) for b in base_targets)

    return targets, has_port_range


def collect_rules(obj):
    """Locate Little Snitch rules while skipping disabled groups."""
    found = []
    if isinstance(obj, dict):
        groups = obj.get("groups") if isinstance(obj.get("groups"), dict) else {}
        if "rules" in obj and isinstance(obj["rules"], list):
            for r in obj["rules"]:
                if not isinstance(r, dict):
                    continue
                gid = r.get("group")
                if gid and gid in groups and groups[gid].get("isActive") is False:
                    continue
                found.append(r)
            return found
        for v in obj.values():
            if isinstance(v, (dict, list)):
                found.extend(collect_rules(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(collect_rules(item))
    return found


def collect_dns_exceptions(obj):
    """Extract dnsEncryptionExceptions domain names (e.g. Tailscale MagicDNS)."""
    domains = []
    def walk(node):
        if isinstance(node, dict):
            excs = node.get("dnsEncryptionExceptions")
            if isinstance(excs, list):
                for item in excs:
                    if isinstance(item, dict) and item.get("domainName"):
                        d = str(item["domainName"]).strip().lstrip("*.").rstrip(".").lower()
                        if d and d not in domains:
                            domains.append(d)
                    elif isinstance(item, str):
                        d = item.strip().lstrip("*.").rstrip(".").lower()
                        if d and d not in domains:
                            domains.append(d)
            for v in node.values():
                if isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)
    walk(obj)
    return domains


def dedup_key(rule):
    return json.dumps(
        {"action": rule["action"], "process": rule["process"], "host": rule["host"]},
        sort_keys=True,
    )


def write_json_atomic(path, obj):
    """Write JSON via a same-directory temp file + os.replace, so a crash or
    full disk mid-write can never truncate rules.json/config.json."""
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def reload_snatch():
    if not os.path.exists(TOKEN_PATH):
        return None
    token = open(TOKEN_PATH, "r", encoding="utf-8").read().strip()
    payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "snatch_reload_rules", "arguments": {}},
    }).encode("utf-8")
    req = urllib.request.Request(
        MCP_URL,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.read().decode("utf-8")
    except Exception as exc:
        return f"reload skipped ({exc})"


def main():
    if len(sys.argv) < 2:
        print("Usage: import-littlesnitch.py <ls-export.json> [--dry-run]", file=sys.stderr)
        return 2

    src_path = sys.argv[1]
    dry_run = "--dry-run" in sys.argv[2:]

    with open(src_path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)

    ls_rules = collect_rules(raw)
    dns_exceptions = collect_dns_exceptions(raw)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Preserve non-imported rules (user / pine rules) and replace prior littlesnitch-import rules cleanly.
    # Fail closed: a malformed existing rules.json aborts the import untouched
    # rather than silently resetting the rule set to [] and overwriting it.
    preserved = []
    if os.path.exists(RULES_PATH):
        try:
            with open(RULES_PATH, "r", encoding="utf-8") as fh:
                all_existing = json.load(fh)
            if not isinstance(all_existing, list) or not all(
                isinstance(r, dict) and all(k in r for k in ("action", "process", "host"))
                for r in all_existing
            ):
                raise ValueError("expected a list of rule objects with action/process/host")
            preserved = [r for r in all_existing if r.get("createdBy") != "littlesnitch-import"]
        except Exception as exc:
            raise SystemExit(
                f"Refusing to import: existing {RULES_PATH} is unreadable ({exc}). "
                "Fix or remove it manually; leaving it untouched."
            )

    seen = {dedup_key(r) for r in preserved}
    imported = []
    skipped = 0
    warnings = []

    for lr in ls_rules:
        if lr.get("disabled") is True or lr.get("enabled") is False:
            skipped += 1
            continue
        direction = str(lr.get("direction") or "outgoing").lower()
        if direction not in ("outgoing", "outbound", "both", "any", ""):
            skipped += 1
            continue

        action_raw = str(lr.get("action", "")).lower()
        if action_raw in ("allow", "accept"):
            action = "allow"
        elif action_raw in ("deny", "block", "reject"):
            action = "deny"
        else:
            skipped += 1
            continue

        proc_matcher, recognized = parse_process(lr)
        if not recognized:
            skipped += 1
            continue

        host_targets, has_port_range = extract_host_targets(lr)
        if has_port_range:
            # Ranges are unrepresentable in Snatch's HostMatcher. Skipping is the
            # only safe option: widening a deny over-blocks every port, widening
            # an allow permits every port.
            warnings.append(
                f"Skipped port-range {action} rule ({lr.get('process')} ports={lr.get('ports')}) to avoid widening it to all ports"
            )
            skipped += 1
            continue

        notes = lr.get("notes") or lr.get("description") or "Imported from Little Snitch"
        if lr.get("via"):
            notes = f"Imported from Little Snitch (via {lr['via']})"

        for host_matcher in host_targets:
            # Guardrail: never import a global wildcard allow-all rule
            if action == "allow" and not proc_matcher and not host_matcher:
                skipped += 1
                continue

            snatch_rule = {
                "id": str(uuid.uuid4()).upper(),
                "action": action,
                "process": proc_matcher,
                "host": host_matcher,
                "persistence": "permanent",
                "immutable": False,
                "enabled": True,
                "createdAt": now_iso,
                "createdBy": "littlesnitch-import",
                "reason": str(notes)[:200],
            }
            k = dedup_key(snatch_rule)
            if k in seen:
                continue
            seen.add(k)
            imported.append(snatch_rule)

    print(
        f"Found {len(ls_rules)} Little Snitch rules -> {len(imported)} imported Snatch rules "
        f"({skipped} skipped, {len(preserved)} non-LS rules preserved)."
    )
    if dns_exceptions:
        print(f"Found {len(dns_exceptions)} DNS encryption exception(s): {', '.join(dns_exceptions)}")
    for w in warnings:
        print(f"  Note: {w}")

    if dry_run:
        return 0

    os.makedirs(SNATCH_DIR, exist_ok=True)
    merged = preserved + imported
    write_json_atomic(RULES_PATH, merged)
    print(f"Wrote {len(merged)} total rules to {RULES_PATH}")

    # Merge DNS encryption exceptions into config.json's dns.bypassLocalDomains
    if dns_exceptions and os.path.exists(CONFIG_PATH):
        try:
            cfg = json.load(open(CONFIG_PATH, "r", encoding="utf-8"))
            dns = cfg.setdefault("dns", {})
            bypass = list(dns.get("bypassLocalDomains") or [])
            added_dns = []
            for d in dns_exceptions:
                if d not in bypass:
                    bypass.append(d)
                    added_dns.append(d)
            if added_dns:
                dns["bypassLocalDomains"] = bypass
                write_json_atomic(CONFIG_PATH, cfg)
                print(f"Added DNS bypass domain(s) to {CONFIG_PATH}: {', '.join(added_dns)}")
        except Exception as exc:
            print(f"Warning: could not update {CONFIG_PATH}: {exc}", file=sys.stderr)

    reload_res = reload_snatch()
    if reload_res:
        print("Live Snatch reload:", reload_res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
