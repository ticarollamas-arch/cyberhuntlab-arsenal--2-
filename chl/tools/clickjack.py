"""Teste de clickjacking (proteção contra enquadramento)."""
from __future__ import annotations
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "clickjack"
DESC = "Verifica proteção contra clickjacking (X-Frame-Options, CSP frame-ancestors)"
TAG = "recon"


def add_args(p):
    p.add_argument("target", help="URL ou host")


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    url = args.target if "://" in args.target else f"https://{host}"
    try:
        _, h, _ = http(url, timeout=8)
    except Exception as e:  # noqa: BLE001
        err(f"falha: {e}")
        return 1
    hl = {k.lower(): v for k, v in h.items()}
    xfo = hl.get("x-frame-options", "")
    csp = hl.get("content-security-policy", "")
    protegido = bool(xfo) or "frame-ancestors" in csp.lower()
    findings = []
    if protegido:
        ok(f"protegido (XFO={xfo or '-'}, frame-ancestors={'sim' if 'frame-ancestors' in csp.lower() else 'não'})")
    else:
        findings.append(finding(
            "medium", "Sem proteção contra clickjacking",
            "sem X-Frame-Options e sem CSP frame-ancestors — página pode ser enquadrada"))
    if getattr(args, "out", None):
        save_json(args.out, {"url": url, "findings": findings})
    return 0
