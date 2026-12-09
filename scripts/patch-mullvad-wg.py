#!/usr/bin/env python3
"""Prepare a WireGuard (e.g. Mullvad) .conf for macOS wg-quick alongside Tailscale + Snatch.

- Keeps AllowedIPs = 0.0.0.0/0, ::/0 so wg-quick automatically maintains the
  direct gateway route to the VPN endpoint across Wi-Fi switches while
  more-specific Tailscale (100.64.0.0/10) and LAN routes stay direct.
- Strips DNS lines so Tailscale MagicDNS stays intact and Snatch's Encrypted
  DNS (DoH/DoT) tunnels public DNS through the WireGuard tunnel.
- Never prints private keys. Writes mode 0600 into /opt/homebrew/etc/wireguard/.
"""

import os
import sys
import zipfile
from pathlib import Path


def read_input_conf(path: Path) -> str:
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path, "r") as zf:
            confs = [n for n in zf.namelist() if n.endswith(".conf")]
            if not confs:
                raise SystemExit(f"No .conf file found inside {path}")
            # Prefer Zurich Mullvad-owned relays (ch-zrh-wg-00*)
            confs.sort(key=lambda n: (0 if "ch-zrh-wg-00" in n else (1 if "zrh" in n else 2), n))
            chosen = confs[0]
            print(f"Selected {chosen} from {path.name}")
            return zf.read(chosen).decode("utf-8")
    return path.read_text(encoding="utf-8")


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Usage: patch-mullvad-wg.py <mullvad.conf|mullvad.zip> [output.conf]")

    src = Path(sys.argv[1]).expanduser()
    if len(sys.argv) > 2:
        dst = Path(sys.argv[2]).expanduser()
    else:
        wg_dir = Path("/opt/homebrew/etc/wireguard") if Path("/opt/homebrew").exists() else Path("/usr/local/etc/wireguard")
        default_name = "mullvad.conf" if src.suffix.lower() == ".zip" else f"{src.stem}.conf"
        dst = wg_dir / default_name

    if not src.exists():
        raise SystemExit(f"File not found: {src}")

    raw = read_input_conf(src)

    out_lines = []
    endpoint_shown = None
    has_keepalive = False

    for line in raw.splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if lower.startswith("dns") and "=" in stripped:
            out_lines.append("# DNS omitted so Tailscale MagicDNS + Snatch DoH stay active")
            continue
        if lower.startswith("persistentkeepalive"):
            has_keepalive = True
        if lower.startswith("endpoint") and "=" in stripped:
            endpoint_shown = stripped.split("=", 1)[1].strip()
        out_lines.append(line)

    if not has_keepalive:
        out_lines.append("PersistentKeepalive = 25")

    dst.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(dst), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(out_lines) + "\n")
    os.chmod(dst, 0o600)

    print(f"Wrote Tailscale-safe WireGuard config to {dst} (mode 0600)")
    if endpoint_shown:
        print(f"Endpoint: {endpoint_shown}")


if __name__ == "__main__":
    main()
