#!/usr/bin/env python3
"""
chl — CyberHuntLab Arsenal
CLI única para as ferramentas de recon e auditoria para bug bounty autorizado.

Uso:
    chl                      lista as ferramentas
    chl <ferramenta> --help  ajuda da ferramenta
    chl <ferramenta> ALVO --scope scope.txt

Regra de ouro: toda ferramenta que toca um alvo externo exige --scope com o
alvo autorizado. Use somente em sistemas para os quais você tem autorização.
"""

from __future__ import annotations

import argparse
import importlib
import pkgutil
import sys

from . import __version__, tools
from .common import banner, c, err
from .scope import ScopeError, load as load_scope


def discover() -> dict:
    found = {}
    for mod in pkgutil.iter_modules(tools.__path__):
        m = importlib.import_module(f"chl.tools.{mod.name}")
        if hasattr(m, "NAME") and hasattr(m, "run"):
            found[m.NAME] = m
    return dict(sorted(found.items()))


def list_tools(reg: dict) -> None:
    banner("Arsenal", f"v{__version__} · {len(reg)} ferramentas · bug bounty autorizado")
    print()
    for name, m in reg.items():
        tag = getattr(m, "TAG", "recon")
        print(f"  {c(name.ljust(16), 'ciano')} {getattr(m, 'DESC', '')}  {c('('+tag+')', 'cinza')}")
    print()
    print(c("  chl <ferramenta> --help  para detalhes", "cinza"))
    print(c("  Aviso: use apenas em alvos autorizados por escrito.", "cinza"))


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    reg = discover()

    if not argv or argv[0] in ("-h", "--help"):
        list_tools(reg)
        return 0
    if argv[0] in ("-V", "--version"):
        print(__version__)
        return 0

    name = argv[0]
    if name not in reg:
        err(f"ferramenta desconhecida: {name}")
        list_tools(reg)
        return 2

    mod = reg[name]
    p = argparse.ArgumentParser(prog=f"chl {name}", description=getattr(mod, "DESC", ""))
    p.add_argument("--scope", help="arquivo de escopo autorizado (scope.txt)")
    p.add_argument("--out", help="salvar achados em JSON neste caminho")
    if hasattr(mod, "add_args"):
        mod.add_args(p)
    else:
        p.add_argument("target", help="alvo (domínio, host ou URL)")
    args = p.parse_args(argv[1:])

    scope = None
    if getattr(args, "scope", None):
        try:
            scope = load_scope(args.scope)
        except ScopeError as e:
            err(str(e))
            return 2

    try:
        return mod.run(args, scope) or 0
    except ScopeError as e:
        err(str(e))
        return 3
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
