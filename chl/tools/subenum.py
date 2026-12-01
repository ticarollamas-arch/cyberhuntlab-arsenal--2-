"""Enumeração passiva de subdomínios via Certificate Transparency (crt.sh)."""
from __future__ import annotations
import json
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "subenum"
DESC = "Lista subdomínios por transparência de certificados (crt.sh, passivo)"
TAG = "recon"


def add_args(p):
    p.add_argument("target", help="domínio raiz (ex: example.com)")


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    url = f"https://crt.sh/?q=%25.{host}&output=json"
    try:
        status, _, body = http(url, timeout=25)
    except Exception as e:  # noqa: BLE001
        err(f"falha ao consultar crt.sh: {e}")
        return 1
    if status != 200 or not body.strip():
        err(f"crt.sh respondeu {status}")
        return 1
    try:
        rows = json.loads(body)
    except json.JSONDecodeError:
        err("resposta do crt.sh não é JSON (tente de novo)")
        return 1
    subs = set()
    for r in rows:
        for name in str(r.get("name_value", "")).split("\n"):
            name = name.strip().lstrip("*.").lower()
            if name.endswith(host):
                subs.add(name)
    subs = sorted(subs)
    ok(f"{len(subs)} subdomínio(s) únicos encontrados")
    print()
    for s in subs:
        print(f"        {s}")
    findings = [finding("info", f"{len(subs)} subdomínios na superfície de ataque",
                        "rode 'takeover' e 'headers' em cada um")] if subs else []
    if getattr(args, "out", None):
        save_json(args.out, {"domain": host, "subdomains": subs, "findings": findings})
    return 0
