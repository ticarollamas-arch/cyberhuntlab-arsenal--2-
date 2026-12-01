"""
Controle de escopo autorizado do CyberHuntLab Arsenal.

Nenhuma ferramenta que toca um alvo externo roda sem que o alvo esteja
dentro de um escopo autorizado carregado explicitamente pela operadora.
Esse é o freio de mão do arsenal: evita sair do escopo e tomar ban do
programa de bug bounty.

Formato do arquivo de escopo (scope.txt), um item por linha:
    example.com            -> o domínio e todos os subdomínios
    api.example.com        -> apenas esse host
    *.example.com          -> qualquer subdomínio (não o apex)
    192.0.2.0/24           -> faixa de IP (CIDR)
    203.0.113.10           -> um IP
    !admin.example.com     -> EXCLUSÃO explícita (tem prioridade sobre tudo)
Linhas em branco e começando com # são ignoradas.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field


class ScopeError(Exception):
    """Alvo fora do escopo ou escopo ausente."""


@dataclass
class Scope:
    allow_domains: set[str] = field(default_factory=set)   # "example.com" casa apex + subs
    allow_hosts: set[str] = field(default_factory=set)     # host exato
    allow_wild: set[str] = field(default_factory=set)      # "example.com" via *.example.com
    allow_nets: list = field(default_factory=list)         # ip_network
    allow_ips: set[str] = field(default_factory=set)       # ip exato (str)
    deny: set[str] = field(default_factory=set)            # hosts/ips excluídos
    source: str = ""

    def is_empty(self) -> bool:
        return not (self.allow_domains or self.allow_hosts or self.allow_wild
                    or self.allow_nets or self.allow_ips)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def load(path: str) -> Scope:
    if not os.path.isfile(path):
        raise ScopeError(f"arquivo de escopo não encontrado: {path}")
    sc = Scope(source=os.path.abspath(path))
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("!"):
                sc.deny.add(line[1:].strip().lower())
                continue
            if line.startswith("*."):
                sc.allow_wild.add(line[2:].strip().lower())
                continue
            if "/" in line and not _is_ip(line):
                try:
                    sc.allow_nets.append(ipaddress.ip_network(line, strict=False))
                    continue
                except ValueError:
                    pass
            if _is_ip(line):
                sc.allow_ips.add(line)
                continue
            # Heurística: domínio "curto" (apex) cobre subdomínios; host com
            # mais rótulos entra como host exato E como domínio-pai implícito.
            host = line.lower().rstrip(".")
            sc.allow_hosts.add(host)
            sc.allow_domains.add(host)
    if sc.is_empty():
        raise ScopeError(f"escopo vazio em {path}: adicione pelo menos um alvo")
    return sc


def _host_in_domain(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def check(scope: Scope | None, target: str) -> str:
    """Valida o alvo. Retorna o alvo normalizado ou levanta ScopeError."""
    if scope is None or scope.is_empty():
        raise ScopeError(
            "sem escopo autorizado carregado — use --scope scope.txt. "
            "Rode apenas em alvos para os quais você tem autorização por escrito."
        )
    t = target.strip().lower().rstrip(".")
    # remove esquema e porta/caminho, se vier uma URL
    t = re.sub(r"^[a-z]+://", "", t)
    t = t.split("/")[0].split("?")[0]
    host_only = t.split(":")[0]

    if host_only in scope.deny or t in scope.deny:
        raise ScopeError(f"{target}: EXCLUÍDO do escopo (regra ! ) — não vou tocar")

    if _is_ip(host_only):
        ip = ipaddress.ip_address(host_only)
        if host_only in scope.allow_ips:
            return host_only
        for net in scope.allow_nets:
            if ip in net:
                return host_only
        raise ScopeError(f"{target}: IP fora do escopo autorizado")

    if host_only in scope.allow_hosts:
        return host_only
    for dom in scope.allow_domains:
        if _host_in_domain(host_only, dom):
            return host_only
    for dom in scope.allow_wild:
        if host_only.endswith("." + dom):
            return host_only
    raise ScopeError(f"{target}: host fora do escopo autorizado ({scope.source})")
