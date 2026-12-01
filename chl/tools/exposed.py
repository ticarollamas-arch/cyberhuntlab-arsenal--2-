"""Checador de arquivos e diretórios sensíveis expostos."""
from __future__ import annotations
from ..common import banner, http, finding, ok, err, save_json
from ..scope import check

NAME = "exposed"
DESC = "Procura .git, .env, backups e painéis expostos (lista enxuta)"
TAG = "recon"

PATHS = {
    "/.git/HEAD": ("high", "Repositório .git exposto (código-fonte vazável)"),
    "/.env": ("critical", "Arquivo .env exposto (credenciais)"),
    "/.env.local": ("critical", "Arquivo .env.local exposto"),
    "/config.json": ("medium", "config.json acessível"),
    "/backup.zip": ("high", "Backup .zip acessível"),
    "/.DS_Store": ("low", "Arquivo .DS_Store exposto (lista arquivos)"),
    "/server-status": ("medium", "Apache server-status exposto"),
    "/phpinfo.php": ("medium", "phpinfo() exposto"),
    "/.svn/entries": ("high", "Metadados SVN expostos"),
    "/robots.txt": ("info", "robots.txt (pode revelar caminhos)"),
}


def add_args(p):
    p.add_argument("target", help="URL base ou host")


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    base = args.target.rstrip("/") if "://" in args.target else f"https://{host}"
    findings = []
    for path, (sev, msg) in PATHS.items():
        try:
            status, _, body = http(base + path, timeout=8)
        except Exception as e:  # noqa: BLE001
            err(f"{path}: {e}")
            continue
        if status == 200 and body.strip():
            # evita falso positivo de página 200 genérica
            marker_ok = path not in ("/robots.txt",) or "User-agent" in body or "Disallow" in body
            if marker_ok:
                findings.append(finding(sev, msg, f"{base}{path} -> 200"))
        else:
            ok(f"{path} -> {status}")
    if getattr(args, "out", None):
        save_json(args.out, {"base": base, "findings": findings})
    return 0
