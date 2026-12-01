"""Detector de open redirect (redirecionamento aberto)."""
from __future__ import annotations
from urllib.parse import urlencode
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "redirects"
DESC = "Testa open redirect em parâmetros comuns (next, url, redirect…)"
TAG = "recon"

PARAMS = ["next", "url", "redirect", "redir", "return", "returnUrl", "dest",
          "destination", "continue", "r", "u"]
CANARY = "https://cyberhuntlab-canary.example"


def add_args(p):
    p.add_argument("target", help="URL base autorizada (ex: https://alvo.com/login)")


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    base = args.target if "://" in args.target else f"https://{host}"
    findings = []
    for param in PARAMS:
        sep = "&" if "?" in base else "?"
        test = f"{base}{sep}{urlencode({param: CANARY})}"
        try:
            status, h, _ = http(test, timeout=8)
        except Exception as e:  # noqa: BLE001
            err(f"{param}: {e}")
            continue
        loc = {k.lower(): v for k, v in h.items()}.get("location", "")
        if status in (301, 302, 303, 307, 308) and CANARY in loc:
            findings.append(finding(
                "high", f"Open redirect via '{param}'",
                f"{test} -> {status} Location: {loc[:80]} (confirme manualmente)"))
        else:
            ok(f"{param}: sem redirect externo ({status})")
    if getattr(args, "out", None):
        save_json(args.out, {"base": base, "findings": findings})
    return 0
