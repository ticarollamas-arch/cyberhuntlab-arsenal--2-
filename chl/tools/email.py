"""Auditor de proteção de e-mail (SPF, DMARC) via DNS TXT."""
from __future__ import annotations
import socket
import struct
from ..common import banner, finding, ok, warn, err, save_json
from ..scope import check

NAME = "email"
DESC = "Checa SPF e DMARC do domínio (spoofing de e-mail)"
TAG = "recon"


def _txt_query(name: str, server: str = "8.8.8.8", timeout: float = 4.0) -> list[str]:
    """Consulta TXT mínima via UDP, só com stdlib."""
    tid = 0x1234
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q = b""
    for part in name.rstrip(".").split("."):
        q += bytes([len(part)]) + part.encode()
    q += b"\x00" + struct.pack(">HH", 16, 1)  # TYPE=TXT, CLASS=IN
    pkt = header + q
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(4096)
    finally:
        s.close()
    # pula cabeçalho + pergunta
    ancount = struct.unpack(">H", data[6:8])[0]
    idx = 12
    while data[idx] != 0:
        idx += data[idx] + 1
    idx += 5
    txts = []
    for _ in range(ancount):
        idx += 2  # name pointer
        rtype = struct.unpack(">H", data[idx:idx + 2])[0]
        idx += 8
        rdlen = struct.unpack(">H", data[idx:idx + 2])[0]
        idx += 2
        rdata = data[idx:idx + rdlen]
        idx += rdlen
        if rtype == 16 and rdata:
            txts.append(rdata[1:1 + rdata[0]].decode("utf-8", "replace"))
    return txts


def add_args(p):
    p.add_argument("target", help="domínio (ex: example.com)")


def run(args, scope):
    banner(NAME, DESC)
    host = check(scope, args.target)
    findings = []
    try:
        spf = [t for t in _txt_query(host) if t.lower().startswith("v=spf1")]
        dmarc = [t for t in _txt_query("_dmarc." + host) if t.lower().startswith("v=dmarc1")]
    except Exception as e:  # noqa: BLE001
        err(f"consulta DNS falhou: {e}")
        return 1
    if not spf:
        findings.append(finding("medium", "SPF ausente", "domínio pode ser usado para spoofing"))
    else:
        ok(f"SPF: {spf[0][:70]}")
        if "+all" in spf[0] or "?all" in spf[0]:
            findings.append(finding("high", "SPF permissivo (+all/?all)", spf[0]))
    if not dmarc:
        findings.append(finding("medium", "DMARC ausente", "sem política contra spoofing"))
    else:
        ok(f"DMARC: {dmarc[0][:70]}")
        if "p=none" in dmarc[0].lower():
            findings.append(finding("low", "DMARC p=none (só monitora, não bloqueia)", dmarc[0]))
    if getattr(args, "out", None):
        save_json(args.out, {"domain": host, "spf": spf, "dmarc": dmarc, "findings": findings})
    return 0
