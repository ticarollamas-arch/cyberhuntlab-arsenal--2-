"""Gerador de relatório no formato que as plataformas de bug bounty gostam."""
from __future__ import annotations
import datetime
import json
import os
from ..common import banner, ok, err

NAME = "report"
DESC = "Gera relatório .md (impacto, passos, CVSS, correção) a partir de JSON"
TAG = "report"

CVSS_HINT = {
    "critical": "9.0–10.0 (Crítica)",
    "high": "7.0–8.9 (Alta)",
    "medium": "4.0–6.9 (Média)",
    "low": "0.1–3.9 (Baixa)",
    "info": "0.0 (Informativa)",
}
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def add_args(p):
    p.add_argument("json_files", nargs="+", help="um ou mais JSON de saída (--out) das ferramentas")
    p.add_argument("--title", default="Relatório de Segurança — CyberHuntLab")
    p.add_argument("--target", default="(alvo)")


def run(args, scope):
    banner(NAME, DESC)
    findings = []
    for jf in args.json_files:
        if not os.path.isfile(jf):
            err(f"não encontrado: {jf}")
            continue
        with open(jf, encoding="utf-8") as fh:
            data = json.load(fh)
        for f in data.get("findings", []):
            f.setdefault("source", os.path.basename(jf))
            findings.append(f)
    findings.sort(key=lambda f: ORDER.get(f.get("severity", "info"), 5))

    out_path = getattr(args, "out", None) or "relatorio.md"
    hoje = datetime.date.today().isoformat()
    lines = [
        f"# {args.title}", "",
        f"- **Alvo:** {args.target}",
        f"- **Data:** {hoje}",
        f"- **Total de achados:** {len(findings)}",
        "",
        "> Testes realizados apenas em escopo autorizado. "
        "Este relatório segue o formato usual de HackerOne/Bugcrowd.",
        "",
        "## Resumo por severidade", "",
    ]
    counts = {}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    for sev in ("critical", "high", "medium", "low", "info"):
        if sev in counts:
            lines.append(f"- **{sev.upper()}**: {counts[sev]}")
    lines.append("")
    lines.append("## Achados detalhados")
    lines.append("")
    for i, f in enumerate(findings, 1):
        sev = f.get("severity", "info")
        lines += [
            f"### {i}. {f.get('title','(sem título)')}",
            "",
            f"- **Severidade:** {sev.upper()} — CVSS sugerido {CVSS_HINT.get(sev,'')}",
            f"- **Fonte:** {f.get('source','')}",
            "",
            "**Descrição / Evidência**",
            "",
            "```",
            f.get("detail", "") or "(sem detalhe)",
            "```",
            "",
            "**Passos para reproduzir**",
            "",
            "1. (descreva a requisição/navegação exata)",
            "2. (resposta observada)",
            "",
            "**Impacto**",
            "",
            "(o que um atacante consegue — seja concreto para subir a severidade)",
            "",
            "**Correção sugerida**",
            "",
            "(recomendação objetiva)",
            "",
            "---",
            "",
        ]
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    ok(f"relatório gerado: {out_path} ({len(findings)} achados)")
    return 0
