"""Identificação passiva de WAF / CDN pelos cabeçalhos."""
from __future__ import annotations
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "waf"
DESC = "Identifica WAF/CDN pela resposta (Cloudflare, Akamai, AWS…)"
TAG = "recon"

SIGS = {
    "cloudflare": ("cf-ray", "server: cloudflare", "__cfduid"),
    "akamai": ("akamai", "x-akamai"),
    "aws / cloudfront": ("x-amz-cf-id", "x-amz", "awselb"),
    "sucuri": ("x-sucuri-id", "sucuri"),
    "incapsula / imperva": ("incap_ses", "x-iinfo", "visid_incap"),
    "fastly": ("fastly", "x-served-by"),
    "fortinet": ("fortiwafsid",),
}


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
    blob = " ".join(f"{k}: {v}" for k, v in h.items()).lower()
    achados = [nome for nome, sigs in SIGS.items() if any(s in blob for s in sigs)]
    findings = []
    if achados:
        for nome in achados:
            findings.append(finding("info", f"WAF/CDN detectado: {nome}",
                                     "ajuste o ritmo dos testes para não ser bloqueada"))
    else:
        ok("nenhum WAF/CDN conhecido detectado pelos cabeçalhos")
    if getattr(args, "out", None):
        save_json(args.out, {"url": url, "waf": achados, "findings": findings})
    return 0
