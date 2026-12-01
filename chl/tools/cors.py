"""Detector de CORS mal configurado."""
from __future__ import annotations
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "cors"
DESC = "Detecta CORS permissivo (origem refletida, null, credenciais)"
TAG = "recon"


def add_args(p):
    p.add_argument("target", help="URL ou host")


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    url = args.target if "://" in args.target else f"https://{host}"
    found = []
    probes = ["https://evil-attacker.example", "null"]
    for origin in probes:
        try:
            _, h, _ = http(url, headers={"Origin": origin})
        except Exception as e:  # noqa: BLE001
            err(f"falha em {url} ({origin}): {e}")
            continue
        hl = {k.lower(): v for k, v in h.items()}
        acao = hl.get("access-control-allow-origin", "")
        acc = hl.get("access-control-allow-credentials", "").lower()
        if acao == origin or (origin == "null" and acao == "null"):
            sev = "high" if acc == "true" else "medium"
            found.append(finding(
                sev, f"CORS reflete origem não confiável: {origin}",
                f"ACAO={acao} ACAC={acc or 'ausente'}"
                + (" — vaza dados autenticados!" if acc == "true" else "")))
        elif acao == "*":
            found.append(finding("low", "ACAO = * (curinga)", "sem credenciais, impacto menor"))
        else:
            ok(f"origem {origin}: sem reflexão (ACAO={acao or 'ausente'})")
    if getattr(args, "out", None):
        save_json(args.out, {"url": url, "findings": found})
    return 0
