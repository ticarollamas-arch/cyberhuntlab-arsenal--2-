"""Auditor de métodos HTTP permitidos."""
from __future__ import annotations
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "methods"
DESC = "Verifica métodos HTTP perigosos habilitados (PUT, DELETE, TRACE)"
TAG = "recon"


def add_args(p):
    p.add_argument("target", help="URL ou host")


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    url = args.target if "://" in args.target else f"https://{host}"
    findings = []
    try:
        _, h, _ = http(url, method="OPTIONS", timeout=8)
    except Exception as e:  # noqa: BLE001
        err(f"OPTIONS falhou: {e}")
        return 1
    allow = {k.lower(): v for k, v in h.items()}.get("allow", "")
    if allow:
        ok(f"Allow: {allow}")
        for m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH"):
            if m in allow.upper():
                sev = "high" if m in ("PUT", "DELETE") else "medium"
                findings.append(finding(sev, f"Método {m} habilitado",
                                         "pode permitir escrita/abuso — verifique"))
    else:
        ok("servidor não revelou o cabeçalho Allow via OPTIONS")
    if getattr(args, "out", None):
        save_json(args.out, {"url": url, "allow": allow, "findings": findings})
    return 0
