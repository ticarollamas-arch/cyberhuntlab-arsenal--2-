#!/usr/bin/env python3
"""
publish.py — publica o CyberHuntLab Arsenal no GitHub a partir da SUA máquina.

Por que este script existe: a sessão do Claude não tem permissão para criar
repositórios nem torná-los públicos. Você tem. Este script usa o SEU token
para criar o repositório (público ou privado) e enviar todo o código de uma vez.

NUNCA coloque o token no código. Ele é lido da variável de ambiente GITHUB_TOKEN.

Pré-requisitos: Python 3.9+, git instalado, e um token clássico do GitHub com
escopo 'repo' (https://github.com/settings/tokens).

Uso:
    export GITHUB_TOKEN=ghp_xxxxxxxx           # Linux/Mac/Termux
    #  set  GITHUB_TOKEN=ghp_xxxxxxxx          # Windows (cmd)
    python3 publish.py --repo cyberhuntlab-arsenal --public

    # privado (padrão, mais seguro):
    python3 publish.py --repo cyberhuntlab-arsenal

    # só ver o que faria, sem enviar nada:
    python3 publish.py --repo cyberhuntlab-arsenal --public --dry-run
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

API = "https://api.github.com"


def _log(msg): print(f"  >> {msg}")
def _die(msg): print(f"  [x] {msg}", file=sys.stderr); sys.exit(1)


def api(path, token, method="GET", body=None):
    url = path if path.startswith("http") else API + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, method=method, data=data, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "cyberhuntlab-publish",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def sh(args, dry=False):
    printable = " ".join(a if "@" not in a else "<url-com-token-oculto>" for a in args)
    _log(printable)
    if dry:
        return
    r = subprocess.run(args, cwd=os.path.dirname(os.path.abspath(__file__)) or ".")
    if r.returncode != 0:
        _die(f"comando falhou: {printable}")


def main():
    p = argparse.ArgumentParser(description="Publica o arsenal no GitHub")
    p.add_argument("--repo", required=True, help="nome do repositório")
    p.add_argument("--public", action="store_true", help="cria/deixa PÚBLICO (padrão: privado)")
    p.add_argument("--owner", help="org/usuário dono (padrão: você mesmo)")
    p.add_argument("--branch", default="main")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()

    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        _die("defina GITHUB_TOKEN com um token de escopo 'repo'. Nunca no código.")

    st, me = api("/user", token)
    if st != 200:
        _die(f"token inválido ({st}): {me.get('message')}")
    owner = args.owner or me["login"]
    _log(f"autenticado como {me['login']}; dono alvo: {owner}")

    # repositório existe?
    st, repo = api(f"/repos/{owner}/{args.repo}", token)
    if st == 404:
        _log(f"criando repositório {'público' if args.public else 'privado'}: {owner}/{args.repo}")
        payload = {"name": args.repo, "private": not args.public,
                   "description": "Ferramentas de recon e auditoria para bug bounty autorizado — CyberHuntLab",
                   "has_issues": True}
        endpoint = f"/orgs/{owner}/repos" if args.owner and args.owner != me["login"] else "/user/repos"
        if not args.dry_run:
            st, repo = api(endpoint, token, "POST", payload)
            if st not in (200, 201):
                _die(f"falha ao criar repo ({st}): {repo.get('message')}")
        else:
            repo = {"clone_url": f"https://github.com/{owner}/{args.repo}.git",
                    "private": not args.public}
    elif st == 200:
        _log(f"repositório já existe (private={repo.get('private')}). Vou apenas enviar o código.")
        if args.public and repo.get("private"):
            _log("tornando público…")
            if not args.dry_run:
                api(f"/repos/{owner}/{args.repo}", token, "PATCH", {"private": False})
    else:
        _die(f"erro ao consultar repo ({st}): {repo.get('message')}")

    clone = repo["clone_url"].replace("https://", f"https://{token}@")

    # git local
    if not os.path.isdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".git")):
        sh(["git", "init"], args.dry_run)
        sh(["git", "checkout", "-B", args.branch], args.dry_run)
    sh(["git", "add", "-A"], args.dry_run)
    sh(["git", "-c", "user.name=CyberHuntLab", "-c", "user.email=noreply@cyberhuntlab.dev",
        "commit", "-m", "Publica CyberHuntLab Arsenal"], args.dry_run)
    sh(["git", "remote", "remove", "origin"], dry=True)  # ignora erro se não existir
    subprocess.run(["git", "remote", "remove", "origin"],
                   cwd=os.path.dirname(os.path.abspath(__file__)) or ".",
                   capture_output=True)
    sh(["git", "remote", "add", "origin", clone], args.dry_run)
    sh(["git", "push", "-u", "origin", args.branch, "--force"], args.dry_run)

    vis = "público" if args.public else "privado"
    print(f"\n  [ok] Pronto. Repositório {vis}: https://github.com/{owner}/{args.repo}")
    if not args.public:
        print("       Para deixar público depois, rode de novo com --public.")


if __name__ == "__main__":
    main()
