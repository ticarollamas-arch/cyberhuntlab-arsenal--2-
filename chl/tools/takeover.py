"""Detector de subdomínio órfão (takeover) por impressão digital."""
from __future__ import annotations
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "takeover"
DESC = "Verifica CNAME órfão com assinatura de serviço não reclamado"
TAG = "recon"

# Assinaturas públicas de 'serviço não configurado' (não exploram nada,
# apenas detectam a condição clássica de takeover para reportar).
FINGERPRINTS = [
    ("GitHub Pages", "There isn't a GitHub Pages site here"),
    ("Heroku", "No such app"),
    ("AWS S3", "NoSuchBucket"),
    ("Vercel", "The deployment could not be found"),
    ("Cloudflare Pages", "Nothing is here yet"),
    ("Shopify", "Sorry, this shop is currently unavailable"),
    ("Fastly", "Fastly error: unknown domain"),
    ("Surge.sh", "project not found"),
    ("Bitbucket", "Repository not found"),
]


def add_args(p):
    p.add_argument("target", help="host (subdomínio) a verificar")


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    url = args.target if "://" in args.target else f"https://{host}"
    try:
        status, _, body = http(url, timeout=10)
    except Exception as e:  # noqa: BLE001
        err(f"falha ao acessar {url}: {e}")
        return 1
    findings = []
    hit = False
    for prov, sig in FINGERPRINTS:
        if sig.lower() in body.lower():
            findings.append(finding(
                "high", f"Possível takeover: {prov}",
                f"assinatura '{sig}' presente — recurso parece não reclamado. "
                "Confirme manualmente antes de reportar."))
            hit = True
    if not hit:
        ok(f"{url} -> HTTP {status}, sem assinatura de takeover conhecida")
    if getattr(args, "out", None):
        save_json(args.out, {"url": url, "status": status, "findings": findings})
    return 0
