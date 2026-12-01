"""Garimpeiro de JS: extrai rotas, endpoints e parâmetros de arquivos JavaScript."""
from __future__ import annotations
import os
import re
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "jsendpoints"
DESC = "Extrai endpoints de API e caminhos escondidos em arquivos JS"
TAG = "recon"

PATH_RX = re.compile(r"""['"`](/(?:[a-zA-Z0-9_\-./]{2,})(?:\?[a-zA-Z0-9_=&\-]*)?)['"`]""")
URL_RX = re.compile(r"""['"`](https?://[a-zA-Z0-9_\-./:%?=&]{6,})['"`]""")
INTERESTING = ("api", "admin", "internal", "token", "key", "secret", "graphql",
               "debug", "v1", "v2", "upload", "user", "account")


def add_args(p):
    p.add_argument("target", help="URL de um .js, OU um caminho de arquivo local")


def run(args, scope):
    banner(NAME, DESC)
    tgt = args.target
    if "://" in tgt:
        host = check(scope, tgt)  # exige escopo para buscar na rede
        try:
            _, _, text = http(tgt)
        except Exception as e:  # noqa: BLE001
            err(f"falha ao baixar {tgt}: {e}")
            return 1
    elif os.path.isfile(tgt):
        with open(tgt, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(4_000_000)
    else:
        err(f"não é URL nem arquivo: {tgt}")
        return 1

    paths = sorted(set(m.group(1) for m in PATH_RX.finditer(text)))
    urls = sorted(set(m.group(1) for m in URL_RX.finditer(text)))
    findings = []
    ok(f"{len(paths)} caminho(s) e {len(urls)} URL(s) encontrados")
    print()
    for pth in paths:
        if any(k in pth.lower() for k in INTERESTING):
            findings.append(finding("info", f"Endpoint interessante: {pth}"))
    for u in urls:
        if any(k in u.lower() for k in INTERESTING):
            findings.append(finding("info", f"URL externa interessante: {u}"))
    for pth in paths:
        if not any(k in pth.lower() for k in INTERESTING):
            print(f"        {pth}")
    if getattr(args, "out", None):
        save_json(args.out, {"source": tgt, "paths": paths, "urls": urls, "findings": findings})
    return 0
