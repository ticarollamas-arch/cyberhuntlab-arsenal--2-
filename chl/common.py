"""Utilidades compartilhadas: tema CyberHuntLab, HTTP sem dependências, saída."""

from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request

# ------------------------------------------------------------------ tema
# Paleta CyberHuntLab: fundo #0B1220, ciano #22D3EE -> roxo #8B5CF6.
_USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

C = {
    "ciano": "\033[38;2;34;211;238m",
    "roxo": "\033[38;2;139;92;246m",
    "cinza": "\033[38;2;148;163;184m",
    "branco": "\033[38;2;230;237;247m",
    "verde": "\033[38;2;74;222;128m",
    "amarelo": "\033[38;2;250;204;21m",
    "vermelho": "\033[38;2;248;113;113m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def c(text: str, color: str) -> str:
    if not _USE_COLOR:
        return text
    return f"{C.get(color, '')}{text}{C['reset']}"


def banner(tool: str, desc: str) -> None:
    linha = "─" * 58
    print(c("┌" + linha + "┐", "roxo"))
    titulo = f"  CyberHuntLab · {tool}"
    print(c("│", "roxo") + c(f"{titulo:<58}", "ciano") + c("│", "roxo"))
    print(c("│", "roxo") + c(f"  {desc:<56}", "cinza") + c("│", "roxo"))
    print(c("└" + linha + "┘", "roxo"))


SEV = {
    "info": ("cinza", "INFO"),
    "low": ("ciano", "BAIXA"),
    "medium": ("amarelo", "MÉDIA"),
    "high": ("vermelho", "ALTA"),
    "critical": ("vermelho", "CRÍTICA"),
}


def finding(sev: str, title: str, detail: str = "") -> dict:
    color, label = SEV.get(sev, ("cinza", sev.upper()))
    tag = c(f"[{label}]", color)
    print(f"  {tag} {c(title, 'branco')}")
    if detail:
        print(f"        {c(detail, 'cinza')}")
    return {"severity": sev, "title": title, "detail": detail, "ts": int(time.time())}


def ok(msg: str) -> None:
    print(f"  {c('[OK]', 'verde')} {c(msg, 'cinza')}")


def warn(msg: str) -> None:
    print(f"  {c('[!]', 'amarelo')} {c(msg, 'cinza')}", file=sys.stderr)


def err(msg: str) -> None:
    print(f"  {c('[x]', 'vermelho')} {c(msg, 'cinza')}", file=sys.stderr)


# ------------------------------------------------------------------ HTTP
_UA = "CyberHuntLab-Arsenal/0.1 (+bug-bounty autorizado)"


def http(url: str, method: str = "GET", headers: dict | None = None,
         timeout: float = 10.0, data: bytes | None = None):
    """Requisição simples com urllib. Retorna (status, headers_dict, corpo_str)."""
    h = {"User-Agent": _UA}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, method=method, headers=h, data=data)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(2_000_000)
            return resp.status, dict(resp.headers), body.decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        body = e.read(2_000_000) if hasattr(e, "read") else b""
        return e.code, dict(e.headers or {}), body.decode("utf-8", "replace")


def resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({i[4][0] for i in infos})
    except socket.gaierror:
        return []


def save_json(path: str, obj) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=2)
