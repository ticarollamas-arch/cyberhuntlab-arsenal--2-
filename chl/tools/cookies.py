"""Analisador de segurança de cookies."""
from __future__ import annotations
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "cookies"
DESC = "Analisa flags de cookie (Secure, HttpOnly, SameSite, prefixos)"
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
    # coleta todos os Set-Cookie (urllib junta em um; separa por heurística)
    raw = h.get("Set-Cookie") or h.get("set-cookie") or ""
    findings = []
    if not raw:
        ok("nenhum cookie definido nesta resposta")
        return 0
    cookies = [c for c in raw.split("\n") if c.strip()] or [raw]
    for ck in cookies:
        nome = ck.split("=", 1)[0].strip()
        low = ck.lower()
        probs = []
        if "secure" not in low:
            probs.append("sem Secure")
        if "httponly" not in low:
            probs.append("sem HttpOnly")
        if "samesite" not in low:
            probs.append("sem SameSite")
        if nome.startswith("__Secure-") and "secure" not in low:
            probs.append("prefixo __Secure- sem flag Secure")
        if nome.startswith("__Host-") and ("secure" not in low or "path=/" not in low):
            probs.append("prefixo __Host- mal aplicado")
        if probs:
            sev = "medium" if ("sem Secure" in probs or "sem HttpOnly" in probs) else "low"
            findings.append(finding(sev, f"Cookie '{nome}': " + ", ".join(probs), ck[:90]))
        else:
            ok(f"cookie '{nome}': flags ok")
    if getattr(args, "out", None):
        save_json(args.out, {"url": url, "findings": findings})
    return 0
