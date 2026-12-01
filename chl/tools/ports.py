"""Scanner de portas TCP comuns (connect scan, educado)."""
from __future__ import annotations
import socket
from ..common import banner, finding, ok, save_json
from ..scope import check

NAME = "ports"
DESC = "Scan TCP das portas mais comuns (connect, com limite de tempo)"
TAG = "recon"

COMMON = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 1433: "mssql",
    3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc", 6379: "redis",
    8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 9200: "elastic",
    27017: "mongodb",
}


def add_args(p):
    p.add_argument("target", help="host ou IP")
    p.add_argument("--timeout", type=float, default=1.5)


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    findings = []
    abertas = []
    for port, svc in COMMON.items():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(args.timeout)
        try:
            if s.connect_ex((host, port)) == 0:
                abertas.append((port, svc))
                sev = "medium" if svc in ("redis", "mongodb", "elastic", "mysql",
                                          "postgres", "mssql", "vnc", "rdp") else "info"
                findings.append(finding(sev, f"Porta {port}/{svc} aberta",
                                        "serviço de dados exposto?" if sev == "medium" else ""))
        except OSError:
            pass
        finally:
            s.close()
    if not abertas:
        ok(f"nenhuma das {len(COMMON)} portas comuns respondeu em {host}")
    if getattr(args, "out", None):
        save_json(args.out, {"host": host, "open": abertas, "findings": findings})
    return 0
