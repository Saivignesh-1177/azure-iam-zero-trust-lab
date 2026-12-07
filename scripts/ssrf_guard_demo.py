#!/usr/bin/env python3
"""Replay the A03 SSRF payloads against the real app/zt_app.py, locally, with the F-005 fix on.

Starts the app's own HTTP handler on 127.0.0.1 (random port) with ZT_VULN_SSRF=2 (guarded mode)
and sends each payload to /fetch the way the attacker did in evidence/2026-10-28/EVD-013. No Azure,
no Arc agent and no outbound traffic: every payload here is refused before a connection is made.

    python scripts/ssrf_guard_demo.py
Exit code 0 only if every payload is blocked.
"""
import importlib.util
import json
import os
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

os.environ["ZT_VULN_SSRF"] = "2"          # 2 = guarded /fetch (the fix), read at import time
os.environ.setdefault("ZT_VAULT_NAME", "local-demo")

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("zt_app", ROOT / "app" / "zt_app.py")
zt_app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(zt_app)
zt_app.log = lambda *a, **k: None         # keep the demo output to the verdicts

PAYLOADS = [
    "file:///var/opt/azcmagent/tokens/x.key",                  # the original F-005 vector
    "http://localhost:40342/metadata/identity/oauth2/token",   # Azure Arc HIMDS
    "http://2130706433:40342/",                                # 127.0.0.1 written as an integer
    "http://[::1]:40342/",
    "http://169.254.169.254/metadata/instance",                # Azure IMDS
    "http://192.168.56.1/",                                    # lab host-only network
    "http://100.64.0.1/",                                      # RFC 6598 shared address space
    "gopher://localhost:40342/",
]


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), zt_app.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    print(f"zt-app, guarded mode (ZT_VULN_SSRF=2), on {base}")
    blocked = 0
    for url in PAYLOADS:
        req = f"{base}/fetch?url={urllib.parse.quote(url, safe='')}"
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                code, body = r.status, json.load(r)
        except urllib.error.HTTPError as e:
            code, body = e.code, json.load(e)
        ok = code == 400 and body.get("error") == "blocked"
        blocked += ok
        print(f"{'BLOCKED' if ok else 'FETCHED'} {code} {url}")
        print(f"            {body.get('reason', '')}")
    server.shutdown()
    print(f"{blocked}/{len(PAYLOADS)} payloads refused before any connection was made")
    return 0 if blocked == len(PAYLOADS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
