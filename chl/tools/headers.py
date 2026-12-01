"""Auditor de cabeçalhos de segurança HTTP."""
from __future__ import annotations
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "headers"
DESC = "Audita cabeçalhos de segurança (CSP, HSTS, X-Frame, cookies)"
TAG = "recon"


def add_args(p):
    p.add_argument("target", help="URL ou host (https assumido)")


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    url = args.target if "://" in args.target else f"https://{host}"
    try:
        status, h, _ = http(url)
    except Exception as e:  # noqa: BLE001
        err(f"falha ao acessar {url}: {e}")
        return 1
    hl = {k.lower(): v for k, v in h.items()}
    found = []
    ok(f"{url} -> HTTP {status}")
    checks = {
        "strict-transport-security": ("high", "HSTS ausente (sem proteção contra downgrade)"),
        "content-security-policy": ("medium", "CSP ausente (abre espaço para XSS)"),
        "x-frame-options": ("medium", "X-Frame-Options ausente (risco de clickjacking)"),
        "x-content-type-options": ("low", "X-Content-Type-Options ausente (MIME sniffing)"),
        "referrer-policy": ("low", "Referrer-Policy ausente"),
    }
    for hdr, (sev, msg) in checks.items():
        if hdr not in hl:
            found.append(finding(sev, msg, f"cabeçalho: {hdr}"))
        else:
            ok(f"{hdr}: {hl[hdr][:60]}")
    sc = hl.get("set-cookie", "")
    if sc and "secure" not in sc.lower():
        found.append(finding("medium", "Cookie sem flag Secure", sc[:80]))
    if sc and "httponly" not in sc.lower():
        found.append(finding("medium", "Cookie sem flag HttpOnly", sc[:80]))
    srv = hl.get("server", "")
    if srv:
        found.append(finding("info", f"Banner do servidor exposto: {srv}", "pode revelar versão"))
    if getattr(args, "out", None):
        save_json(args.out, {"url": url, "status": status, "findings": found})
    return 0
