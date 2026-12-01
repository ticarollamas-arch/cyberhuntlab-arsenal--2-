"""Coleta de URLs históricas pelo Wayback Machine (archive.org)."""
from __future__ import annotations
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "wayback"
DESC = "Puxa URLs históricas (archive.org) — acha endpoints esquecidos"
TAG = "recon"

INTERESTING = ("admin", "api", "token", "key", "backup", ".sql", ".bak", ".zip",
               ".env", "config", "debug", "internal", "upload")


def add_args(p):
    p.add_argument("target", help="domínio (ex: example.com)")
    p.add_argument("--limit", type=int, default=500)


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    url = (f"https://web.archive.org/cdx/search/cdx?url={host}/*"
           f"&output=text&fl=original&collapse=urlkey&limit={args.limit}")
    try:
        status, _, body = http(url, timeout=25)
    except Exception as e:  # noqa: BLE001
        err(f"falha no archive.org: {e}")
        return 1
    urls = sorted(set(l.strip() for l in body.splitlines() if l.strip()))
    ok(f"{len(urls)} URL(s) históricas")
    findings = []
    print()
    for u in urls:
        if any(k in u.lower() for k in INTERESTING):
            findings.append(finding("info", f"URL histórica interessante: {u[:90]}"))
    if getattr(args, "out", None):
        save_json(args.out, {"domain": host, "urls": urls, "findings": findings})
    return 0
