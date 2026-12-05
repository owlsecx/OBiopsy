"""Interactive forensic modules (menu actions)."""

from __future__ import annotations

import os
import re
import json
import shutil
import hashlib
import tarfile
import zipfile
import platform
import subprocess
from pathlib import Path
from datetime import datetime, timezone

from . import DEV, TOOL, VERSION
from .constants import REPORT_DIR, SEV_COLOR, SUSPICIOUS_PATTERNS
from .engine import ForensicEngine
from .report import Report, _offer_save
from .ui import C, SEP, _ask, _ask_int, _ask_path, _err, _hit, _info, _ok, _progress, _sec, _warn, banner, clear, color, pause


def action_file_forensics():
    banner()
    _sec("DEEP FILE FORENSICS")
    print(color("  Magic bytes · Entropy · Metadata · Hashes · Strings · YARA patterns\n", C.DIM))

    path = _ask_path("File path")
    if not path or not os.path.exists(path):
        _err("File not found.")
        pause(); return
    if os.path.isdir(path):
        _err("Path is a directory — use Batch Scanner for directories.")
        pause(); return

    file_size = os.path.getsize(path)
    SAMPLE    = min(file_size, 20 * 1024 * 1024)   # 20 MB for entropy/strings
    HEX_BYTES = 256                                  # bytes for hex dump

    _info(f"Analyzing  {color(str(Path(path).resolve()), C.WHITE)} …")
    print()

    rep = Report(f"Deep File Forensics — {Path(path).name}")
    fe  = ForensicEngine()

    with open(path, "rb") as f:
        header_bytes = f.read(HEX_BYTES)
        f.seek(0)
        sample_bytes = f.read(SAMPLE)

    # ── Identity ───────────────────────────────────────────────────────────
    _sec("IDENTITY")
    identity = fe.identify(header_bytes)
    _hit("File type",     identity,                   C.CYAN)
    _hit("Name",          Path(path).name,             C.WHITE)
    _hit("Extension",     Path(path).suffix or "(none)", C.WHITE)
    _hit("Size",          f"{file_size:,} bytes",      C.WHITE)
    rep.section("IDENTITY")
    rep.row("File type",  identity)
    rep.row("Name",       Path(path).name)
    rep.row("Extension",  Path(path).suffix or "(none)")
    rep.row("Size",       f"{file_size:,} bytes")

    # ── Hex dump ───────────────────────────────────────────────────────────
    _sec("HEX DUMP  (first 256 bytes)")
    for ln in fe.hexdump(header_bytes[:128]):
        print(color(ln, C.DIM))
    rep.section("HEX DUMP (first 128 bytes)")
    for ln in fe.hexdump(header_bytes[:128]):
        rep.line(ln)

    # ── PE / ELF Inspection ────────────────────────────────────────────────
    if header_bytes[:2] == b"MZ":
        _sec("PE BINARY INSPECTION")
        pe_info = fe.parse_pe(sample_bytes)
        for k, v in pe_info.items():
            _hit(k, v, C.MAGENTA)
        rep.section("PE BINARY INSPECTION")
        for k, v in pe_info.items():
            rep.row(k, v)

    elif header_bytes[:4] == b"\x7fELF":
        _sec("ELF BINARY INSPECTION")
        elf_info = fe.parse_elf(sample_bytes)
        for k, v in elf_info.items():
            _hit(k, v, C.MAGENTA)
        rep.section("ELF BINARY INSPECTION")
        for k, v in elf_info.items():
            rep.row(k, v)

    # ── Entropy ────────────────────────────────────────────────────────────
    _sec("ENTROPY ANALYSIS")
    ent               = fe.entropy(sample_bytes)
    label, ecol       = fe.entropy_label(ent)
    note              = f"  (sample: {SAMPLE:,} / {file_size:,} bytes)" \
                        if SAMPLE < file_size else ""
    _hit("Shannon entropy",   f"{ent:.6f} bits/byte{note}", ecol)
    _hit("Interpretation",    label,                         ecol)
    bar_filled = int(ent / 8 * 40)
    bar = color("█" * bar_filled, ecol) + color("░" * (40 - bar_filled), C.DIM)
    print(f"  {color('Entropy bar', C.DIM):<30} [{bar}]  {color(f'{ent/8*100:.1f}%', ecol)}")
    rep.section("ENTROPY")
    rep.row("Shannon entropy",  f"{ent:.6f}")
    rep.row("Interpretation",   label)
    rep.row("Sample size",      f"{SAMPLE:,} bytes")

    # Sliding-window entropy map (first ~1 MB)
    win, step = 4096, 4096
    map_data = sample_bytes[:min(len(sample_bytes), 1_048_576)]
    if len(map_data) >= win:
        _sec("ENTROPY MAP  (4 KB windows, first 1 MB)")
        rep.section("ENTROPY MAP")
        zones = []
        for i in range(0, len(map_data) - win + 1, step):
            e = fe.entropy(map_data[i:i + win])
            if e >= 7.0:
                zones.append((i, e))
            filled = int(e / 8 * 20)
            _, zc = fe.entropy_label(e)
            if i % (step * 8) == 0 or e >= 7.0:
                bar = color("█" * filled, zc) + color("░" * (20 - filled), C.DIM)
                print(f"  {color(f'0x{i:08X}', C.GREY)}  [{bar}]  {color(f'{e:.3f}', zc)}")
        if zones:
            _warn(f"{len(zones)} high-entropy window(s) ≥ 7.0")
            for off, e in zones[:20]:
                rep.line(f"  0x{off:08X}  H={e:.4f}")
        else:
            _ok("No high-entropy windows in map sample.")
            rep.line("  No high-entropy windows.")

    # ── Metadata ───────────────────────────────────────────────────────────
    _sec("FILE METADATA")
    meta = fe.metadata(path)
    for k, v in meta.items():
        _hit(k, v)
    rep.section("FILE METADATA")
    for k, v in meta.items():
        rep.row(k, v)

    # ── Hashes ─────────────────────────────────────────────────────────────
    _sec("CRYPTOGRAPHIC HASHES")
    _info("Computing hashes…")
    h = fe.hashes(path, extra=True)
    for alg, val in h.items():
        _hit(alg, val, C.GREEN)
    rep.section("HASHES")
    for alg, val in h.items():
        rep.row(alg, val)

    # Rolling fingerprint
    fp = fe.rolling_hash_fingerprint(sample_bytes)
    _hit("Block fingerprint", fp[:64], C.DIM)
    rep.row("Block fingerprint", fp)

    # ── Strings ────────────────────────────────────────────────────────────
    _sec("STRING EXTRACTION")
    min_str = _ask_int("Minimum string length", 8, 4, 64)
    max_str = _ask_int("Max strings to show",   50, 1, 500)
    strings = fe.extract_strings(sample_bytes[:500_000], min_len=min_str,
                                   max_count=max_str)
    shown = 0
    rep.section(f"STRINGS (min={min_str}, max={max_str})")
    for offset, enc, s in strings:
        if shown >= max_str:
            break
        if len(set(s)) < 3:
            continue
        enc_c = color(f"[{enc}]", C.DIM)
        off_c = color(f"0x{offset:08X}", C.GREY)
        _hit(f"[{shown+1:03}] {off_c}", f"{enc_c} {color(s[:100], C.MAGENTA)}")
        rep.line(f"  [{shown+1:03}] 0x{offset:08X} [{enc}] {s[:100]}")
        shown += 1
    if shown == 0:
        _info("No strings of sufficient length found in sample.")

    # ── YARA-style Pattern Match ────────────────────────────────────────────
    _sec("PATTERN MATCHING  (YARA-style)")
    text_sample = sample_bytes[:2_000_000].decode("latin-1", errors="replace")
    hits: list[tuple[str, str, str]] = []
    for pattern, label, sev in SUSPICIOUS_PATTERNS:
        try:
            matches = re.findall(pattern, text_sample)
            if matches:
                unique = list(dict.fromkeys(m[:60] for m in matches))[:3]
                hits.append((label, sev, ", ".join(unique)))
        except re.error:
            pass

    rep.section("PATTERN MATCHES")
    if hits:
        hits.sort(key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].index(x[1]))
        for label, sev, examples in hits:
            sev_c = color(f"[{sev:<8}]", SEV_COLOR.get(sev, C.WHITE))
            print(f"  {sev_c}  {color(label, C.WHITE)}")
            print(f"           {color('→ ' + examples, C.DIM)}")
            rep.line(f"  [{sev}] {label}: {examples}")
    else:
        _ok("No suspicious patterns detected.")
        rep.line("  No suspicious patterns detected.")

    _offer_save(rep, f"obiopsy_file_{Path(path).stem}")
    pause()


def action_metadata():
    banner()
    _sec("METADATA & HASHES")
    print()
    path = _ask_path("File path")
    if not path or not os.path.exists(path):
        _err("File not found.")
        pause(); return

    rep = Report(f"Metadata & Hashes — {Path(path).name}")
    fe  = ForensicEngine()

    _sec("METADATA")
    meta = fe.metadata(path)
    for k, v in meta.items():
        _hit(k, v)
    rep.section("METADATA")
    for k, v in meta.items():
        rep.row(k, v)

    _sec("FILE TYPE")
    with open(path, "rb") as f:
        header = f.read(256)
    identity = fe.identify(header)
    _hit("Type",        identity, C.CYAN)
    _hit("Header (hex)", " ".join(f"{b:02X}" for b in header[:16]), C.DIM)
    rep.section("FILE TYPE")
    rep.row("Type", identity)
    rep.row("Header hex", " ".join(f"{b:02X}" for b in header[:16]))

    _sec("HASHES")
    _info("Computing hashes…")
    h = fe.hashes(path, extra=True)
    for alg, val in h.items():
        _hit(alg, val, C.GREEN)
    rep.section("HASHES")
    for alg, val in h.items():
        rep.row(alg, val)

    _offer_save(rep, f"obiopsy_meta_{Path(path).stem}")
    pause()


def action_ioc_compare():
    banner()
    _sec("IOC HASH COMPARE")
    _info("Compare a file's hash against known IOC hashes (MD5 / SHA1 / SHA256).")
    print()

    path = _ask_path("File path")
    if not path or not os.path.exists(path):
        _err("File not found.")
        pause(); return

    known = _ask("Known IOC hash (MD5 / SHA1 / SHA256)").lower()
    if not known:
        _err("No hash provided."); pause(); return

    expected_lens = {32: "MD5", 40: "SHA1", 64: "SHA256"}
    if len(known) not in expected_lens:
        _warn(f"Hash length {len(known)} unexpected — will compare against all algorithms.")

    _info("Computing hashes…")
    h    = ForensicEngine.hashes(path, extra=False)
    algo = expected_lens.get(len(known))

    print()
    if algo:
        _hit("Algorithm",  algo,            C.YELLOW)
        _hit("File hash",  h.get(algo, "N/A"), C.CYAN)
    else:
        for alg, val in h.items():
            _hit(alg, val, C.CYAN)
    _hit("IOC hash",   known,           C.YELLOW)
    print()

    matched = any(val.lower() == known for val in h.values())
    if matched:
        print(color(
            "  ███████  MATCH ─ File hash MATCHES the IOC!  ███████",
            C.RED + C.BOLD))
        for alg, val in h.items():
            if val.lower() == known:
                print(color(f"  ✔ Matched as {alg}", C.RED + C.BOLD))
    else:
        _ok("No match — file hash does NOT match the IOC.")

    pause()


def action_strings():
    banner()
    _sec("STRING EXTRACTOR")
    print()

    path    = _ask_path("File path")
    if not path or not os.path.exists(path):
        _err("File not found."); pause(); return

    min_len  = _ask_int("Minimum string length",  6, 3, 100)
    max_cnt  = _ask_int("Maximum strings to show", 200, 1, 9999)
    grep     = _ask("Filter keyword (blank = all)").lower()

    file_size = os.path.getsize(path)
    SAMPLE    = min(file_size, 50 * 1024 * 1024)

    with open(path, "rb") as f:
        data = f.read(SAMPLE)

    strings = ForensicEngine.extract_strings(data, min_len=min_len,
                                              max_count=99999)
    if grep:
        strings = [(o, e, s) for o, e, s in strings if grep in s.lower()]

    rep = Report(f"Strings — {Path(path).name}")
    rep.section(f"STRINGS (min={min_len}, filter='{grep or '*'}')")

    print()
    _info(f"Found {len(strings):,} strings (showing first {max_cnt})")
    print()

    shown = 0
    for offset, enc, s in strings:
        if shown >= max_cnt:
            break
        if len(set(s)) < 3:
            continue
        print(f"  {color(f'0x{offset:08X}', C.GREY)}  "
              f"{color(f'[{enc}]', C.DIM)}  "
              f"{color(s[:120], C.MAGENTA)}")
        rep.line(f"  0x{offset:08X} [{enc}] {s[:120]}")
        shown += 1

    _offer_save(rep, f"obiopsy_strings_{Path(path).stem}")
    pause()


def action_hex_viewer():
    banner()
    _sec("INTERACTIVE HEX VIEWER")
    print()

    path = _ask_path("File path")
    if not path or not os.path.exists(path):
        _err("File not found."); pause(); return

    file_size = os.path.getsize(path)
    page_size = 512  # bytes per page

    offset    = 0
    while True:
        clear()
        banner()
        print(color(
            f"  File: {path}  │  Size: {file_size:,} bytes  │  "
            f"Offset: 0x{offset:08X}  │  Page: {page_size} bytes",
            C.DIM))
        print(SEP)

        with open(path, "rb") as f:
            f.seek(offset)
            chunk = f.read(page_size)

        if not chunk:
            _warn("End of file."); break

        fe = ForensicEngine()
        for ln in fe.hexdump(chunk):
            # Adjust offset label
            actual_off = offset + int(ln.split()[0], 16)
            adj_ln = f"  {actual_off:08X}" + ln[10:]
            print(color(adj_ln, C.DIM))

        print()
        print(color(
            "  [N]ext page  [P]rev page  [G]oto offset  [Q]uit",
            C.YELLOW))
        cmd = input(color("  [»] ", C.CYAN)).strip().upper()

        if cmd == "N":
            offset = min(offset + page_size, max(0, file_size - page_size))
        elif cmd == "P":
            offset = max(0, offset - page_size)
        elif cmd == "G":
            raw = _ask("Goto offset (hex or decimal)")
            try:
                offset = int(raw, 0)
                offset = max(0, min(offset, file_size - 1))
            except ValueError:
                _err("Invalid offset.")
        elif cmd in ("Q", "X"):
            break

    pause()


def action_batch_scan():
    banner()
    _sec("BATCH FILE SCANNER")
    print(color("  Scan all files in a directory: identify, hash, entropy, pattern-match.\n",
                C.DIM))

    dirpath = _ask_path("Directory path")
    if not dirpath or not os.path.isdir(dirpath):
        _err("Directory not found."); pause(); return

    pattern = _ask("File glob filter", "*")
    recurse = _ask("Recurse into subdirectories? (y/n)", "y").lower() == "y"

    if recurse:
        all_files = [
            p for p in Path(dirpath).rglob(pattern)
            if p.is_file()
        ]
    else:
        all_files = [
            p for p in Path(dirpath).glob(pattern)
            if p.is_file()
        ]

    MAX_BATCH = 500
    total = len(all_files)
    if total == 0:
        _warn("No files matched."); pause(); return
    if total > MAX_BATCH:
        _warn(f"Capping batch to {MAX_BATCH} files (matched {total:,}).")
        all_files = all_files[:MAX_BATCH]
        total = len(all_files)

    _info(f"{total:,} file(s) matched. Scanning…")
    print()

    rep = Report(f"Batch Scan — {dirpath}")
    rep.section("BATCH SCAN RESULTS")
    fe  = ForensicEngine()
    results = []

    for i, fp in enumerate(all_files):
        _progress("Scanning", i + 1, total)
        try:
            with open(fp, "rb") as f:
                header  = f.read(256)
                f.seek(0)
                sample  = f.read(2 * 1024 * 1024)  # 2 MB entropy sample

            ftype   = fe.identify(header)
            ent     = fe.entropy(sample)
            label, ecol = fe.entropy_label(ent)
            h       = hashlib.sha256()
            sz      = os.path.getsize(fp)

            with open(fp, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            sha256 = h.hexdigest()

            results.append({
                "path":   str(fp),
                "type":   ftype,
                "size":   sz,
                "entropy": ent,
                "sha256": sha256,
                "label":  label,
                "ecol":   ecol,
            })
        except Exception as e:
            results.append({
                "path": str(fp), "type": "ERROR", "size": 0,
                "entropy": 0.0, "sha256": "", "label": str(e), "ecol": C.RED,
            })

    print()
    print()
    _sec("RESULTS SUMMARY")

    # Sort by entropy descending (most suspicious first)
    results.sort(key=lambda r: r["entropy"], reverse=True)

    for r in results:
        ent_c = color(f"{r['entropy']:.3f}", r["ecol"])
        sz_c  = color(f"{r['size']:>10,} B", C.DIM)
        type_c = color(r["type"][:30], C.CYAN)
        path_c = color(r["path"], C.WHITE)
        print(f"  {ent_c}  {sz_c}  {type_c:<32}  {path_c}")
        rep.line(f"  {r['entropy']:.3f}  {r['size']:,}  {r['type']}  {r['path']}")
        rep.line(f"         SHA256: {r['sha256']}")

    # Stats
    print()
    entr_vals = [r["entropy"] for r in results]
    _info(f"Files scanned  : {len(results):,}")
    _info(f"Avg entropy    : {sum(entr_vals)/len(entr_vals):.4f}" if entr_vals else "")
    _info(f"Max entropy    : {max(entr_vals):.4f}  ← {results[0]['path']}" if entr_vals else "")
    high_risk = [r for r in results if r["entropy"] >= 7.2]
    if high_risk:
        print()
        _warn(f"{len(high_risk)} file(s) with entropy ≥ 7.2  (likely encrypted/packed):")
        for r in high_risk:
            print(f"    {color(r['path'], C.RED)}")

    _offer_save(rep, "obiopsy_batch")
    if _ask("Also export CSV summary? (y/n)", "y").lower() == "y":
        REPORT_DIR.mkdir(exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        csvp = REPORT_DIR / f"obiopsy_batch_{ts}.csv"
        with open(csvp, "w", encoding="utf-8") as cf:
            cf.write("path,type,size,entropy,sha256\n")
            for r in results:
                p = r["path"].replace('"', "'")
                cf.write(f'"{p}","{r["type"]}",{r["size"]},{r["entropy"]:.6f},{r["sha256"]}\n')
        _ok(f"CSV → {csvp}")
    pause()


def action_pattern_match():
    banner()
    _sec("YARA-STYLE PATTERN MATCH")
    print(color("  Scan a file for built-in or custom regex patterns.\n", C.DIM))

    path = _ask_path("File path")
    if not path or not os.path.exists(path):
        _err("File not found."); pause(); return

    file_size = os.path.getsize(path)
    SAMPLE    = min(file_size, 10 * 1024 * 1024)

    with open(path, "rb") as f:
        data = f.read(SAMPLE)
    text = data.decode("latin-1", errors="replace")

    custom_raw = _ask("Add custom regex pattern (blank to skip)")

    patterns = list(SUSPICIOUS_PATTERNS)
    if custom_raw:
        patterns.append((custom_raw, "Custom Pattern", "HIGH"))

    rep = Report(f"Pattern Match — {Path(path).name}")
    rep.section("PATTERN MATCH RESULTS")

    hits: list[tuple[str, str, list[str]]] = []
    for pattern, label, sev in patterns:
        try:
            matches = re.findall(pattern, text)
            if matches:
                unique = list(dict.fromkeys(m[:80] for m in matches))[:5]
                hits.append((label, sev, unique))
        except re.error as e:
            _warn(f"Regex error in '{label}': {e}")

    print()
    if not hits:
        _ok("No patterns matched.")
        rep.line("  No patterns matched.")
    else:
        hits.sort(key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].index(x[1]))
        for label, sev, examples in hits:
            sev_c = color(f"[{sev:<8}]", SEV_COLOR.get(sev, C.WHITE))
            print(f"  {sev_c}  {color(label, C.WHITE)}")
            for ex in examples:
                print(f"           {color('→ ' + ex, C.DIM)}")
            rep.line(f"  [{sev}] {label}")
            for ex in examples:
                rep.line(f"       → {ex}")

    _offer_save(rep, f"obiopsy_patterns_{Path(path).stem}")
    pause()


def action_network_probe():
    banner()
    _sec("NETWORK ARTIFACT PROBE")
    print(color("  Extract IP addresses, domains, URLs, and email addresses from a file.\n",
                C.DIM))

    path = _ask_path("File path")
    if not path or not os.path.exists(path):
        _err("File not found."); pause(); return

    file_size = os.path.getsize(path)
    SAMPLE    = min(file_size, 20 * 1024 * 1024)

    with open(path, "rb") as f:
        data = f.read(SAMPLE)
    text = data.decode("latin-1", errors="replace")

    PATTERNS = {
        "IPv4 addresses":
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        "IPv6 addresses":
            r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b",
        "HTTP/HTTPS URLs":
            r"https?://[^\s'\"<>]{5,200}",
        "FTP URLs":
            r"ftp://[^\s'\"<>]{5,200}",
        "Email addresses":
            r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
        "Hostnames / Domains":
            r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}\b",
        "Windows UNC paths":
            r"\\\\[a-zA-Z0-9._-]+\\[^\s'\"]{1,200}",
        "Unix paths":
            r"/(?:[a-zA-Z0-9._\-]+/){1,}[a-zA-Z0-9._\-]*",
        "Registry keys":
            r"HKEY_[A-Z_]+(?:\\[A-Za-z0-9_ ]+){1,}",
        "MAC addresses":
            r"\b(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}\b",
        "Bitcoin addresses":
            r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b",
    }

    rep = Report(f"Network Artifacts — {Path(path).name}")
    total_found = 0

    for label, pattern in PATTERNS.items():
        try:
            matches = list(dict.fromkeys(re.findall(pattern, text)))
            if not matches:
                continue
            _sec(label.upper())
            rep.section(label.upper())
            for m in matches[:40]:
                print(f"  {color('→', C.DIM)}  {color(m[:120], C.TEAL)}")
                rep.line(f"  {m[:120]}")
            if len(matches) > 40:
                _info(f"  … and {len(matches)-40} more")
            total_found += len(matches)
        except re.error:
            pass

    print()
    if total_found == 0:
        _ok("No network artifacts found.")
    else:
        _info(f"Total artifacts extracted: {total_found:,}")

    _offer_save(rep, f"obiopsy_network_{Path(path).stem}")
    pause()


def action_binary_inspector():
    banner()
    _sec("PE / ELF BINARY INSPECTOR")
    print(color("  Deep inspection of Windows PE and Linux ELF executables.\n", C.DIM))

    path = _ask_path("Binary file path")
    if not path or not os.path.exists(path):
        _err("File not found."); pause(); return

    file_size = os.path.getsize(path)
    LOAD_MAX  = min(file_size, 30 * 1024 * 1024)

    with open(path, "rb") as f:
        data = f.read(LOAD_MAX)

    fe  = ForensicEngine()
    rep = Report(f"Binary Inspection — {Path(path).name}")

    ftype = fe.identify(data[:16])
    _info(f"Detected: {color(ftype, C.CYAN)}")
    print()

    if data[:2] == b"MZ":
        _sec("PE HEADER")
        pe_info = fe.parse_pe(data)
        for k, v in pe_info.items():
            _hit(k, v, C.MAGENTA)
        rep.section("PE HEADER")
        for k, v in pe_info.items():
            rep.row(k, v)

        # Imports (simple string scan)
        _sec("IMPORTED DLL NAMES  (string scan)")
        rep.section("IMPORTED DLL NAMES")
        dll_re = rb"(?i)[A-Za-z0-9_\-]{1,40}\.dll\x00"
        dlls   = list(dict.fromkeys(
            m.rstrip(b"\x00").decode("ascii", errors="replace").lower()
            for m in re.findall(dll_re, data)
        ))
        for d in dlls[:30]:
            _hit("DLL", d, C.ORANGE)
            rep.row("DLL", d)

        # API calls
        _sec("API NAMES  (string scan, first 50)")
        rep.section("API NAMES")
        api_re = rb"[A-Z][a-zA-Z0-9]{4,40}\x00"
        apis   = list(dict.fromkeys(
            m.rstrip(b"\x00").decode("ascii", errors="replace")
            for m in re.findall(api_re, data)
            if not m[:-1].isupper()
        ))[:50]
        for a in apis:
            _hit("API", a, C.PURPLE)
            rep.row("API", a)

    elif data[:4] == b"\x7fELF":
        _sec("ELF HEADER")
        elf_info = fe.parse_elf(data)
        for k, v in elf_info.items():
            _hit(k, v, C.MAGENTA)
        rep.section("ELF HEADER")
        for k, v in elf_info.items():
            rep.row(k, v)

        # Shared library dependencies
        _sec("SHARED LIBRARIES  (string scan)")
        rep.section("SHARED LIBRARIES")
        so_re = rb"lib[a-zA-Z0-9_.\-]{1,40}\.so(?:\.\d+)*\x00"
        libs  = list(dict.fromkeys(
            m.rstrip(b"\x00").decode("ascii", errors="replace")
            for m in re.findall(so_re, data)
        ))
        for lib in libs[:30]:
            _hit(".so", lib, C.ORANGE)
            rep.row(".so", lib)

        # Exported/imported symbols
        _sec("SYMBOLS  (first 50)")
        rep.section("SYMBOLS")
        sym_re = rb"[A-Za-z_][A-Za-z0-9_]{4,40}\x00"
        syms   = list(dict.fromkeys(
            m.rstrip(b"\x00").decode("ascii", errors="replace")
            for m in re.findall(sym_re, data)
        ))[:50]
        for s in syms:
            _hit("sym", s, C.PURPLE)
            rep.row("sym", s)
    else:
        _warn(f"Not a PE or ELF binary. Detected type: {ftype}")

    _offer_save(rep, f"obiopsy_binary_{Path(path).stem}")
    pause()


def action_timeline():
    banner()
    _sec("FILE TIMELINE ANALYSIS")
    print(color("  Chronological view of file activity in a directory.\n", C.DIM))

    dirpath = _ask_path("Directory path")
    if not dirpath or not os.path.isdir(dirpath):
        _err("Directory not found."); pause(); return

    recurse = _ask("Recurse? (y/n)", "y").lower() == "y"
    sort_by = _ask("Sort by: [m]odified / [c]reated / [a]ccessed", "m").lower()

    if recurse:
        all_files = list(Path(dirpath).rglob("*"))
    else:
        all_files = list(Path(dirpath).glob("*"))
    all_files = [f for f in all_files if f.is_file()]

    events: list[tuple[float, str, str]] = []
    for fp in all_files:
        try:
            st = fp.stat()
            if   sort_by == "c": ts = st.st_ctime
            elif sort_by == "a": ts = st.st_atime
            else:                 ts = st.st_mtime
            events.append((ts, str(fp), f"{st.st_size:,} B"))
        except Exception:
            pass

    events.sort(key=lambda x: x[0], reverse=True)

    rep = Report(f"Timeline — {dirpath}")
    rep.section("FILE TIMELINE (newest first)")
    ts_label = {"m": "Modified", "c": "Created", "a": "Accessed"}.get(sort_by, "Modified")

    print()
    print(f"  {color(ts_label + ' (UTC)'.ljust(26), C.DIM)}"
          f"  {color('Size'.ljust(14), C.DIM)}"
          f"  {color('Path', C.DIM)}")
    print(SEP)

    for ts, fp, sz in events[:200]:
        ts_str = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        print(f"  {color(ts_str, C.DIM)}  {color(sz.rjust(12), C.GREY)}  {color(fp, C.WHITE)}")
        rep.line(f"  {ts_str}  {sz}  {fp}")

    if len(events) > 200:
        _warn(f"Showing 200 of {len(events):,} files.")

    _offer_save(rep, "obiopsy_timeline")
    pause()


def action_keyword_search():
    banner()
    _sec("KEYWORD SEARCH IN FILES")
    print(color("  Search for keywords across files in a directory (grep-like).\n", C.DIM))

    dirpath = _ask_path("Directory path  (or single file path)")
    if not dirpath or not os.path.exists(dirpath):
        _err("Path not found."); pause(); return

    keyword    = _ask("Search keyword or regex")
    if not keyword:
        _err("No keyword provided."); pause(); return

    case_sens  = _ask("Case sensitive? (y/n)", "n").lower() == "y"
    recurse    = _ask("Recurse directories? (y/n)", "y").lower() == "y"
    max_lines  = _ask_int("Max matching lines to display", 200, 1, 9999)

    flags = 0 if case_sens else re.IGNORECASE
    try:
        pat = re.compile(keyword, flags)
    except re.error as e:
        _err(f"Invalid regex: {e}"); pause(); return

    if os.path.isfile(dirpath):
        all_files = [Path(dirpath)]
    elif recurse:
        all_files = [f for f in Path(dirpath).rglob("*") if f.is_file()]
    else:
        all_files = [f for f in Path(dirpath).glob("*") if f.is_file()]

    rep   = Report(f"Keyword Search — '{keyword}'")
    rep.section(f"RESULTS for '{keyword}'")
    total = shown = 0

    for fp in all_files:
        try:
            with open(fp, "rb") as f:
                raw = f.read(5 * 1024 * 1024)
            text = raw.decode("utf-8", errors="replace")
            file_hits = []
            for lineno, line in enumerate(text.splitlines(), 1):
                if pat.search(line):
                    file_hits.append((lineno, line.rstrip()[:160]))
            if file_hits:
                total += len(file_hits)
                print()
                print(f"  {color(str(fp), C.YELLOW + C.BOLD)}")
                rep.line(f"\n  FILE: {fp}")
                for lineno, line in file_hits:
                    if shown >= max_lines:
                        break
                    highlighted = pat.sub(
                        lambda m: color(m.group(0), C.RED + C.BOLD), line)
                    print(f"  {color(str(lineno).rjust(5), C.DIM)} │ {highlighted}")
                    rep.line(f"  {lineno:5} │ {line}")
                    shown += 1
        except Exception:
            pass

    print()
    _info(f"Total matches: {color(str(total), C.GREEN)}  across {len(all_files):,} file(s)")
    _offer_save(rep, "obiopsy_keyword")
    pause()


def action_archive_inspect():
    banner()
    _sec("ARCHIVE INSPECTOR")
    print(color("  List ZIP/TAR contents. Optional extract into a sandbox under reports/.\n",
                C.DIM))

    path = _ask_path("Archive path (.zip / .tar / .tar.gz / .tgz)")
    if not path or not os.path.exists(path):
        _err("File not found."); pause(); return

    rep = Report(f"Archive Inspect — {Path(path).name}")
    rep.section("ARCHIVE CONTENTS")
    members: list[tuple[str, int, str]] = []

    try:
        if zipfile.is_zipfile(path):
            _ok("Detected ZIP archive")
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    # Zip-slip indicator
                    name = info.filename
                    bad = name.startswith("/") or ".." in Path(name).parts
                    flag = " !PATH" if bad else ""
                    members.append((name, info.file_size, flag))
                    print(f"  {color(f'{info.file_size:>12,} B', C.DIM)}  "
                          f"{color(name[:80], C.RED if bad else C.WHITE)}"
                          f"{color(flag, C.RED)}")
                    rep.line(f"  {info.file_size:>12}  {name}{flag}")
        elif tarfile.is_tarfile(path):
            _ok("Detected TAR archive")
            with tarfile.open(path, "r:*") as tf:
                for info in tf.getmembers():
                    name = info.name
                    bad = name.startswith("/") or ".." in Path(name).parts
                    flag = " !PATH" if bad else ""
                    members.append((name, info.size, flag))
                    print(f"  {color(f'{info.size:>12,} B', C.DIM)}  "
                          f"{color(name[:80], C.RED if bad else C.WHITE)}"
                          f"{color(flag, C.RED)}")
                    rep.line(f"  {info.size:>12}  {name}{flag}")
        else:
            _err("Not a recognized ZIP or TAR archive.")
            pause(); return
    except Exception as e:
        _err(f"Archive error: {e}"); pause(); return

    print()
    _info(f"Members: {len(members)}")
    bad_n = sum(1 for _, _, f in members if f)
    if bad_n:
        _warn(f"{bad_n} member(s) have suspicious paths (zip-slip / absolute).")

    if _ask("Extract safe members into report sandbox? (y/n)", "n").lower() == "y":
        out = REPORT_DIR / f"extract_{Path(path).stem}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        out.mkdir(parents=True, exist_ok=True)
        out_res = out.resolve()
        extracted = 0
        try:
            if zipfile.is_zipfile(path):
                with zipfile.ZipFile(path, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        name = info.filename
                        if name.startswith("/") or ".." in Path(name).parts:
                            _warn(f"Skipped unsafe: {name}")
                            continue
                        dest = (out / name).resolve()
                        if not str(dest).startswith(str(out_res) + os.sep):
                            _warn(f"Skipped escape: {name}")
                            continue
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(info) as srcf, open(dest, "wb") as dstf:
                            shutil.copyfileobj(srcf, dstf, 1024 * 1024)
                        extracted += 1
            else:
                with tarfile.open(path, "r:*") as tf:
                    for info in tf.getmembers():
                        if not info.isfile():
                            continue
                        name = info.name
                        if name.startswith("/") or ".." in Path(name).parts:
                            _warn(f"Skipped unsafe: {name}")
                            continue
                        dest = (out / name).resolve()
                        if not str(dest).startswith(str(out_res) + os.sep):
                            _warn(f"Skipped escape: {name}")
                            continue
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        srcf = tf.extractfile(info)
                        if srcf is None:
                            continue
                        with srcf, open(dest, "wb") as dstf:
                            shutil.copyfileobj(srcf, dstf, 1024 * 1024)
                        extracted += 1
            _ok(f"Extracted {extracted} file(s) → {out}")
            rep.line(f"Extracted {extracted} → {out}")
        except Exception as e:
            _err(f"Extract failed: {e}")

    _offer_save(rep, f"obiopsy_archive_{Path(path).stem}")
    pause()


def action_ioc_list():
    banner()
    _sec("IOC HASH LIST COMPARE")
    print(color("  Compare one file (or a folder of files) against a list of known hashes.\n",
                C.DIM))

    target = _ask_path("File or directory to check")
    if not target or not os.path.exists(target):
        _err("Path not found."); pause(); return
    list_path = _ask_path("IOC hash list file (one hash per line, # comments ok)")
    if not list_path or not os.path.isfile(list_path):
        _err("Hash list not found."); pause(); return

    iocs: set[str] = set()
    with open(list_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # take first token
            tok = line.split()[0].lower()
            if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", tok):
                iocs.add(tok)
    if not iocs:
        _err("No valid MD5/SHA1/SHA256 hashes in list."); pause(); return
    _info(f"Loaded {len(iocs):,} IOC hash(es)")

    if os.path.isfile(target):
        files = [Path(target)]
    else:
        files = [p for p in Path(target).rglob("*") if p.is_file()][:500]

    rep = Report(f"IOC List Compare — {Path(list_path).name}")
    rep.section("MATCHES")
    hits = 0
    for i, fp in enumerate(files, 1):
        _progress("Hashing", i, len(files))
        try:
            h = ForensicEngine.hashes(str(fp), extra=False)
        except Exception as e:
            _warn(f"{fp}: {e}"); continue
        for alg, val in h.items():
            if val.lower() in iocs:
                hits += 1
                print(f"\n  {color('MATCH', C.RED + C.BOLD)}  {alg}  {color(str(fp), C.WHITE)}")
                print(f"         {color(val, C.ORANGE)}")
                rep.line(f"MATCH {alg} {val} {fp}")
                break
    print()
    if hits:
        _warn(f"{hits} file(s) matched IOC list.")
    else:
        _ok("No IOC matches.")
    _offer_save(rep, "obiopsy_ioclist")
    pause()


def action_export_json():
    banner()
    _sec("EXPORT FULL JSON REPORT")
    print(color("  Comprehensive JSON forensic report for a single file.\n", C.DIM))

    path = _ask_path("File path")
    if not path or not os.path.exists(path):
        _err("File not found."); pause(); return

    file_size = os.path.getsize(path)
    SAMPLE    = min(file_size, 10 * 1024 * 1024)

    with open(path, "rb") as f:
        header = f.read(256)
        f.seek(0)
        sample = f.read(SAMPLE)

    fe = ForensicEngine()
    _info("Gathering data…")

    out: dict = {
        "tool":      TOOL,
        "version":   VERSION,
        "developer": DEV,
        "generated": datetime.now().isoformat(),
        "target":    str(Path(path).resolve()),
        "identity":  fe.identify(header),
        "metadata":  fe.metadata(path),
        "hashes":    fe.hashes(path, extra=True),
        "entropy": {
            "value":       round(fe.entropy(sample), 6),
            "label":       fe.entropy_label(fe.entropy(sample))[0],
            "sample_bytes": SAMPLE,
        },
        "hex_header": " ".join(f"{b:02X}" for b in header[:64]),
        "strings":   [
            {"offset": o, "encoding": e, "value": s}
            for o, e, s in fe.extract_strings(sample[:200_000], min_len=8)[:200]
        ],
        "pe_info":   fe.parse_pe(sample) if header[:2] == b"MZ"   else {},
        "elf_info":  fe.parse_elf(sample) if header[:4] == b"\x7fELF" else {},
        "patterns": [],
    }

    # Pattern scan
    text = sample.decode("latin-1", errors="replace")
    for pattern, label, sev in SUSPICIOUS_PATTERNS:
        try:
            matches = list(dict.fromkeys(re.findall(pattern, text)))[:5]
            if matches:
                out["patterns"].append({
                    "label":    label,
                    "severity": sev,
                    "matches":  matches,
                })
        except re.error:
            pass

    REPORT_DIR.mkdir(exist_ok=True)
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    fout = REPORT_DIR / f"obiopsy_full_{Path(path).stem}_{ts}.json"
    fout.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")

    _ok(f"JSON report saved  →  {fout}")
    pause()


def action_system_scan():
    banner()
    _sec("SYSTEM ARTIFACT SCAN")
    print(color("  Snapshot of local system forensic artifacts (Linux/macOS).\n", C.DIM))

    if platform.system() == "Windows":
        _warn("System scan has limited support on Windows."); pause(); return

    rep = Report("System Artifact Scan")

    def _run(cmd: list[str]) -> str:
        try:
            return subprocess.check_output(
                cmd, stderr=subprocess.DEVNULL, timeout=10
            ).decode("utf-8", errors="replace").strip()
        except Exception:
            return "(unavailable)"

    def _show_section(title: str, data: str, max_lines: int = 20):
        _sec(title)
        rep.section(title)
        lines = data.splitlines()[:max_lines]
        for ln in lines:
            print(f"  {color(ln, C.WHITE)}")
            rep.line(f"  {ln}")
        if len(data.splitlines()) > max_lines:
            _info(f"  … {len(data.splitlines())-max_lines} more lines truncated.")

    _show_section("HOSTNAME & OS",
        f"Hostname : {platform.node()}\n"
        f"System   : {platform.system()} {platform.release()}\n"
        f"Version  : {platform.version()}\n"
        f"Machine  : {platform.machine()}\n"
        f"Python   : {platform.python_version()}")

    _show_section("LOGGED IN USERS",        _run(["who"]))
    _show_section("LAST LOGINS",            _run(["last", "-n", "20"]))
    _show_section("RUNNING PROCESSES",      _run(["ps", "aux"]), 30)
    _show_section("OPEN NETWORK CONNECTIONS", _run(["ss", "-tunap"]) or _run(["netstat", "-tunap"]), 30)
    _show_section("LISTENING PORTS",        _run(["ss", "-tlnp"])   or _run(["netstat", "-tlnp"]))
    _show_section("CRON JOBS (system)",     _run(["cat", "/etc/crontab"]))
    _show_section("CRON JOBS (user)",       _run(["crontab", "-l"]))
    _show_section("SUID/SGID BINARIES",     _run(["find", "/usr", "-perm", "/6000", "-type", "f"]), 20)
    _show_section("RECENTLY MODIFIED FILES (/tmp)",
                  _run(["find", "/tmp", "-newer", "/etc/passwd", "-type", "f"]))
    _show_section("BASH HISTORY",
                  _run(["cat", str(Path.home() / ".bash_history")]), 30)

    # ARP cache
    arp = _run(["arp", "-n"])
    _show_section("ARP CACHE", arp)

    # Hosts file
    _show_section("/etc/hosts", _run(["cat", "/etc/hosts"]))

    # Sudoers
    _show_section("/etc/sudoers (first 30 lines)",
                  _run(["head", "-n", "30", "/etc/sudoers"]))

    _offer_save(rep, "obiopsy_sysartifact")
    pause()
