"""Auditor de TLS / certificado."""
from __future__ import annotations
import datetime
import socket
import ssl
from ..common import banner, finding, ok, err, save_json
from ..scope import check

NAME = "tls"
DESC = "Audita certificado e protocolos TLS (validade, versões fracas)"
TAG = "recon"


def add_args(p):
    p.add_argument("target", help="host")
    p.add_argument("--port", type=int, default=443)


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    found = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, args.port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                proto = ss.version()
    except Exception as e:  # noqa: BLE001
        err(f"falha TLS em {host}:{args.port}: {e}")
        return 1
    ok(f"conectado — protocolo negociado: {proto}")
    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
        found.append(finding("high", f"Protocolo TLS fraco aceito: {proto}"))
    not_after = cert.get("notAfter")
    if not_after:
        exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        dias = (exp - datetime.datetime.utcnow()).days
        if dias < 0:
            found.append(finding("high", "Certificado EXPIRADO", not_after))
        elif dias < 15:
            found.append(finding("medium", f"Certificado expira em {dias} dias", not_after))
        else:
            ok(f"certificado válido por mais {dias} dias")
    sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
    if sans:
        ok(f"SANs: {', '.join(sans[:8])}" + (" …" if len(sans) > 8 else ""))
        for s in sans:
            if s.startswith("*."):
                finding("info", f"Certificado curinga: {s}", "amplia a superfície")
    if getattr(args, "out", None):
        save_json(args.out, {"host": host, "proto": proto, "sans": sans, "findings": found})
    return 0
