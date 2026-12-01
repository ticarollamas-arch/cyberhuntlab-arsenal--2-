#!/usr/bin/env python3
"""Gera os banners SVG no padrão CyberHuntLab (um principal + um por ferramenta)."""
import importlib
import os
import pkgutil
from chl import tools

BG = "#0B1220"; PANEL = "#111C33"; BORDER = "#1E293B"
TXT = "#E6EDF7"; SUB = "#94A3B8"; CIANO = "#22D3EE"; ROXO = "#8B5CF6"


def banner_svg(nome, desc, w=1200, h=400, big=False):
    titulo = f"CyberHuntLab" if big else "CyberHuntLab"
    sub = nome
    tam = 120 if big else 84
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="{CIANO}"/><stop offset="1" stop-color="{ROXO}"/>
    </linearGradient>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="{BG}"/><stop offset="1" stop-color="{PANEL}"/>
    </linearGradient>
  </defs>
  <rect width="{w}" height="{h}" fill="url(#bg)"/>
  <rect x="8" y="8" width="{w-16}" height="{h-16}" rx="20" fill="none" stroke="{BORDER}" stroke-width="2"/>
  <rect x="8" y="8" width="10" height="{h-16}" rx="5" fill="url(#g)"/>
  <text x="70" y="{h//2-20}" font-family="monospace" font-size="34" fill="{SUB}" letter-spacing="6">{titulo.upper()}</text>
  <text x="66" y="{h//2+tam//2}" font-family="monospace" font-weight="bold" font-size="{tam}" fill="url(#g)">{sub}</text>
  <text x="70" y="{h-50}" font-family="monospace" font-size="26" fill="{TXT}">{desc}</text>
  <circle cx="{w-70}" cy="70" r="26" fill="none" stroke="url(#g)" stroke-width="4"/>
  <circle cx="{w-70}" cy="70" r="8" fill="{ROXO}"/>
</svg>'''


os.makedirs("assets/tools", exist_ok=True)
with open("assets/banner.svg", "w") as f:
    f.write(banner_svg("Arsenal", "Ferramentas de recon para bug bounty autorizado · sem IA · sem API paga", big=True))

count = 0
for mod in pkgutil.iter_modules(tools.__path__):
    m = importlib.import_module(f"chl.tools.{mod.name}")
    if hasattr(m, "NAME"):
        with open(f"assets/tools/{m.NAME}.svg", "w") as f:
            f.write(banner_svg(m.NAME, getattr(m, "DESC", "")))
        count += 1
print(f"gerados: assets/banner.svg + {count} banners de ferramenta")
