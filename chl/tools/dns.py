"""Enumerador de DNS (resolução de registros via resolver do sistema)."""
from __future__ import annotations
import socket
from ..common import banner, finding, ok, err, save_json
from ..scope import check

NAME = "dns"
DESC = "Resolve registros e aponta CNAME suspeito (base p/ takeover)"
TAG = "recon"

TAKEOVER_HINTS = {
    "s3.amazonaws.com": "AWS S3",
    "github.io": "GitHub Pages",
    "herokudns.com": "Heroku",
    "herokuapp.com": "Heroku",
    "vercel-dns.com": "Vercel",
    "cloudfront.net": "CloudFront",
    "azurewebsites.net": "Azure",
    "pages.dev": "Cloudflare Pages",
}


def add_args(p):
    p.add_argument("target", help="host")


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    findings = []
    try:
        name, aliases, addrs = socket.gethostbyname_ex(host)
    except socket.gaierror as e:
        err(f"não resolveu {host}: {e}")
        return 1
    ok(f"canônico: {name}")
    for a in aliases:
        print(f"        alias/CNAME: {a}")
        for suf, prov in TAKEOVER_HINTS.items():
            if a.endswith(suf):
                findings.append(finding(
                    "info", f"CNAME aponta para {prov} ({a})",
                    "verifique com a ferramenta 'takeover' se o recurso ainda existe"))
    for ip in addrs:
        ok(f"A: {ip}")
    if getattr(args, "out", None):
        save_json(args.out, {"host": host, "canonical": name,
                             "aliases": aliases, "addrs": addrs, "findings": findings})
    return 0
