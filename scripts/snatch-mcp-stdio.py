#!/usr/bin/env python3
"""Stdio-to-HTTP MCP bridge for Snatch (127.0.0.1:47717/mcp).

Reads newline-delimited JSON-RPC 2.0 messages from stdin, forwards them to
Snatch's localhost Streamable HTTP MCP server with `Authorization: Bearer`,
and writes responses to stdout.

Token resolution order:
  1. SNATCH_TOKEN environment variable (recommended via Pine secrets)
  2. ~/.config/snatch/token
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request

MCP_URL = os.environ.get("SNATCH_MCP_URL", "http://127.0.0.1:47717/mcp")
# Ride out Snatch.app restarts / System Extension reloads without failing MCP
# initialize or tools/call (which would make clients like Pine drop the tool
# until the next daemon restart).
RETRY_WINDOW_SEC = float(os.environ.get("SNATCH_RETRY_WINDOW_SEC", "12.0"))
RETRY_DELAYS = (0.2, 0.3, 0.5, 0.5, 1.0, 1.0, 1.5)


def load_token() -> str:
    env_tok = os.environ.get("SNATCH_TOKEN", "").strip()
    if env_tok:
        return env_tok
    token_path = os.path.expanduser("~/.config/snatch/token")
    try:
        with open(token_path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def post_once(line: str, token: str):
    """One forwarding attempt. Returns (status, body); status 0 = transport error."""
    req = urllib.request.Request(
        MCP_URL,
        data=line.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8").strip()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace").strip()
    except Exception as exc:  # transport error: main() logs it once (no double-write here)
        return 0, str(exc)


def post_with_retry(line: str, token: str):
    """Forward a JSON-RPC request, retrying transient transport/503 errors
    while Snatch.app is restarting. Returns (status, body, token)."""
    deadline = time.monotonic() + max(0.0, RETRY_WINDOW_SEC)
    attempt = 0
    while True:
        status, body = post_once(line, token)
        if status == 401:
            # The server may have regenerated its token (e.g. a rejected weak
            # token file replaced at launch). Reload once and retry if changed;
            # env-supplied tokens reload to themselves, so this is a no-op for
            # Pine-secrets setups and the 401 then surfaces as before.
            refreshed = load_token()
            if refreshed and refreshed != token:
                token = refreshed
                status, body = post_once(line, token)
        if status not in (0, 502, 503, 504):
            return status, body, token
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return status, body, token
        delay = RETRY_DELAYS[min(attempt, len(RETRY_DELAYS) - 1)]
        time.sleep(min(delay, remaining))
        attempt += 1


def main() -> int:
    token = load_token()
    if not token:
        sys.stderr.write("snatch-mcp-stdio: missing SNATCH_TOKEN and ~/.config/snatch/token\n")
        return 1

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        status, body, token = post_with_retry(line, token)
        if status == 200:
            if body:
                sys.stdout.write(body + "\n")
                sys.stdout.flush()
        elif status == 202:
            pass  # notification accepted, no response body (unchanged)
        else:
            # Terminal failure (HTTP error after the 401 retry, or transport
            # error after retry window): surface it on stderr AND as a JSON-RPC
            # error frame when the request carried an id, so the client fails
            # fast instead of hanging until its own timeout. Notifications
            # (no id) stay silent on stdout, per JSON-RPC.
            if status == 0:
                sys.stderr.write(f"snatch-mcp-stdio error: {body}\n")
            else:
                sys.stderr.write(f"snatch-mcp-stdio HTTP {status}: {body}\n")
            sys.stderr.flush()
            frame = error_frame(line, status, body)
            if frame is not None:
                sys.stdout.write(frame + "\n")
                sys.stdout.flush()
    return 0


def error_frame(line: str, status: int, body: str):
    """JSON-RPC -32603 error response echoing the request id, or None for
    notifications/unparseable input."""
    try:
        req = json.loads(line)
    except Exception:
        return None
    if not isinstance(req, dict) or req.get("id") is None:
        return None
    message = f"snatch HTTP {status}: {body}" if status else f"snatch bridge transport error: {body}"
    return json.dumps({
        "jsonrpc": "2.0",
        "id": req["id"],
        "error": {"code": -32603, "message": message[:200]},
    })


if __name__ == "__main__":
    raise SystemExit(main())
