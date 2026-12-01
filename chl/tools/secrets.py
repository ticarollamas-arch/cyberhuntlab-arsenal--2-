"""Caça-segredos: varre uma pasta ou .zip atrás de chaves e tokens vazados."""
from __future__ import annotations
import math
import os
import re
import zipfile
from ..common import banner, finding, ok, warn, save_json

NAME = "secrets"
DESC = "Varre pasta/.zip por chaves, tokens e segredos vazados (local)"
TAG = "code"

# Padrões conhecidos. Chave = nome, valor = (regex, severidade).
PATTERNS = {
    "AWS Access Key": (r"AKIA[0-9A-Z]{16}", "high"),
    "AWS Secret Key": (r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})", "high"),
    "Google API Key": (r"AIza[0-9A-Za-z\-_]{35}", "high"),
    "GitHub Token": (r"gh[pousr]_[0-9A-Za-z]{36,}", "high"),
    "Slack Token": (r"xox[baprs]-[0-9A-Za-z-]{10,}", "high"),
    "Stripe Key": (r"[sr]k_live_[0-9A-Za-z]{24,}", "critical"),
    "Private Key": (r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "critical"),
    "JWT": (r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "medium"),
    "Senha em URL": (r"[a-z]+://[^/\s:@]+:([^@\s/]{3,})@", "medium"),
    "Genérico (api/secret/token=)": (r"(?i)(?:api[_-]?key|secret|token|passwd|password)\s*[=:]\s*['\"]([^'\"\s]{8,})['\"]", "low"),
}
COMPILED = {k: (re.compile(v[0]), v[1]) for k, v in PATTERNS.items()}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz",
            ".mp4", ".mp3", ".woff", ".woff2", ".ttf", ".min.map"}


def add_args(p):
    p.add_argument("path", help="pasta ou arquivo .zip para varrer")
    p.add_argument("--entropy", type=float, default=4.3,
                   help="limiar de entropia para strings suspeitas (0 desliga)")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) for ch in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


def _scan_text(name: str, text: str, entropy_thr: float):
    out = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for label, (rx, sev) in COMPILED.items():
            if rx.search(line):
                snippet = line.strip()[:100]
                out.append(finding(sev, f"{label} em {name}:{line_no}", snippet))
        if entropy_thr > 0:
            for tok in re.findall(r"[A-Za-z0-9/+_\-]{20,}", line):
                if _entropy(tok) >= entropy_thr and not any(
                        rx.search(tok) for rx, _ in COMPILED.values()):
                    out.append(finding("low", f"String de alta entropia em {name}:{line_no}",
                                       tok[:60] + " …"))
                    break
    return out


def run(args, scope):
    banner(NAME, DESC)
    path = args.path
    findings = []
    files = 0
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if info.is_dir() or os.path.splitext(info.filename)[1].lower() in SKIP_EXT:
                    continue
                files += 1
                try:
                    text = z.read(info).decode("utf-8", "replace")
                except Exception:  # noqa: BLE001
                    continue
                findings += _scan_text(info.filename, text, args.entropy)
    elif os.path.isdir(path):
        for root, dirs, fnames in os.walk(path):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "venv", ".venv")]
            for fn in fnames:
                if os.path.splitext(fn)[1].lower() in SKIP_EXT:
                    continue
                fp = os.path.join(root, fn)
                files += 1
                try:
                    with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                        text = fh.read(2_000_000)
                except Exception:  # noqa: BLE001
                    continue
                findings += _scan_text(os.path.relpath(fp, path), text, args.entropy)
    elif os.path.isfile(path):
        files = 1
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            findings = _scan_text(os.path.basename(path), fh.read(2_000_000), args.entropy)
    else:
        warn(f"caminho não encontrado: {path}")
        return 1
    print()
    ok(f"{files} arquivo(s) varridos — {len(findings)} achado(s)")
    if getattr(args, "out", None):
        save_json(args.out, {"path": path, "files": files, "findings": findings})
    return 0
