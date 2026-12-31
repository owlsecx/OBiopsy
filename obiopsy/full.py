"""Everything about one file, for JSON and HTML."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from .constants import SUSPICIOUS_PATTERNS
from .engine import ForensicEngine, MAX_SCAN, read_evidence
from .identity import DEV, TOOL, VERSION
from .report import Report

def full_report(path: str) -> dict:
    fe = ForensicEngine()
    meta = fe.metadata(path)                # before anything is read
    size = Path(path).stat().st_size
    data = read_evidence(path)
    ent  = fe.file_entropy(path)
    texts = fe.extract_strings(data, min_len=8)
    return {
        "tool":      TOOL,
        "version":   VERSION,
        "developer": DEV,
        "generated": datetime.now().isoformat(),
        "target":    str(Path(path).resolve()),
        "identity":  fe.identify(data),
        "metadata":  meta,
        "hashes":    fe.hashes(path, extra=True),
        "entropy":   {"value": round(ent, 6), "label": fe.entropy_label(ent)[0], "sample_bytes": size},
        "hex_header": " ".join(f"{b:02X}" for b in data[:64]),
        "searched_bytes": min(size, MAX_SCAN),
        "strings_total": len(texts),
        "strings":   [{"offset": o, "encoding": e, "value": s} for o, e, s in texts[:200]],
        "pe_info":   fe.parse_pe(data),
        "elf_info":  fe.parse_elf(data),
        "patterns":  fe.scan_patterns(data, SUSPICIOUS_PATTERNS),
    }

def full_html(res: dict) -> str:
    rep = Report("File report — " + Path(res["target"]).name)
    rep.section("IDENTITY")
    rep.row("Type", res["identity"])
    rep.row("Entropy", f"{res['entropy']['value']}  {res['entropy']['label']}")
    rep.row("First bytes", res["hex_header"])
    for title, key in (("METADATA", "metadata"), ("HASHES", "hashes"), ("PE HEADER", "pe_info"), ("ELF HEADER", "elf_info")):
        if res[key]:
            rep.section(title)
            for k, v in res[key].items():
                rep.row(k, v)
    rep.section("PATTERN MATCHES")
    for h in res["patterns"]:
        rep.row(f"[{h['severity']}] {h['label']} ×{h['count']}", ", ".join(h["matches"]))
    rep.section(f"STRINGS (first {len(res['strings'])} of {res['strings_total']})")
    for s in res["strings"]:
        rep.row(f"0x{s['offset']:08X} {s['encoding']}", s["value"])
    if res["entropy"]["sample_bytes"] > res["searched_bytes"]:
        rep.section("NOTE")
        rep.line(f"Strings and patterns cover the first {res['searched_bytes']:,} bytes; entropy and hashes the whole file.")
    return rep.html()

def read_hash_list(path: str) -> tuple[set[str], int]:
    """(hashes, lines without one); a line may hold a name or a comment beside the hash."""
    found, useless = set(), 0
    for line in Path(path).read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.search(r"(?<![0-9a-zA-Z])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-zA-Z])", line)
        if m:
            found.add(m.group().lower())
        else:
            useless += 1
    return found, useless
