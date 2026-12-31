"""Interactive forensic modules (menu actions)."""

from __future__ import annotations

import csv
import io
import json
import lzma
import os
import re
import tarfile
import zipfile
import zlib
import platform
import subprocess
from pathlib import Path
from datetime import datetime, timezone

from .browser import user_home
from .constants import COMPRESSED, NETWORK_PATTERNS, SEV_COLOR, SUSPICIOUS_PATTERNS
from .engine import ForensicEngine, MAX_SCAN, is_plain_file, open_evidence, read_evidence
from .full import full_html, full_report, read_hash_list
from .report import Report, _offer_save, free_name, write_report
from .ui import C, SEP, _ask, _ask_int, _ask_path, _err, _hit, _info, _ok, _progress, _sec, _warn, banner, clear, color, pause, plain


def action_file_forensics():
    banner()
    _sec("DEEP FILE FORENSICS")
    print(color("  Magic bytes · Entropy · Metadata · Hashes · Strings · YARA patterns\n", C.DIM))

    path = _ask_path("File path")
    if not is_plain_file(path):
        _err("No such file."); pause(); return
    file_size = os.path.getsize(path)

    _info(f"Analyzing  {color(plain(Path(path).resolve()), C.WHITE)} …")
    print()

    rep = Report(f"Deep File Forensics — {Path(path).name}")
    fe  = ForensicEngine()

    meta = fe.metadata(path)                # before anything is read
    sample_bytes = read_evidence(path)
    header_bytes = sample_bytes[:256]
    if file_size > len(sample_bytes):
        _warn(f"Strings and patterns cover the first {len(sample_bytes):,} bytes; entropy and hashes the whole file.")

    # ── Identity ───────────────────────────────────────────────────────────
    _sec("IDENTITY")
    identity = fe.identify(sample_bytes)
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
    _sec("HEX DUMP  (first 128 bytes)")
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
    ent               = fe.file_entropy(path)
    label, ecol       = fe.entropy_label(ent)
    _hit("Shannon entropy",   f"{ent:.6f} bits/byte", ecol)
    _hit("Interpretation",    label,                         ecol)
    bar_filled = int(ent / 8 * 40)
    bar = color("█" * bar_filled, ecol) + color("░" * (40 - bar_filled), C.DIM)
    print(f"  {color('Entropy bar', C.DIM):<30} [{bar}]  {color(f'{ent/8*100:.1f}%', ecol)}")
    rep.section("ENTROPY")
    rep.row("Shannon entropy",  f"{ent:.6f}")
    rep.row("Interpretation",   label)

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
            for off, e in zones:
                rep.line(f"  0x{off:08X}  H={e:.4f}")
        else:
            _ok("No high-entropy windows in map sample.")
            rep.line("  No high-entropy windows.")

    # ── Metadata ───────────────────────────────────────────────────────────
    _sec("FILE METADATA")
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
    strings = [x for x in fe.extract_strings(sample_bytes, min_len=min_str) if len(set(x[2])) >= 3]
    rep.section(f"STRINGS (min={min_str}, first {min(max_str, len(strings))} of {len(strings)})")
    for n, (offset, enc, s) in enumerate(strings[:max_str], 1):
        enc_c = color(f"[{enc}]", C.DIM)
        off_c = color(f"0x{offset:08X}", C.GREY)
        _hit(f"[{n:03}] {off_c}", f"{enc_c} {color(s, C.MAGENTA)}")
        rep.line(f"  [{n:03}] 0x{offset:08X} [{enc}] {s}")
    if not strings:
        _info("No strings of sufficient length found.")
    elif len(strings) > max_str:
        _info(f"… and {len(strings) - max_str:,} more (menu 5 shows all)")

    # ── YARA-style Pattern Match ────────────────────────────────────────────
    _sec("PATTERN MATCHING  (YARA-style)")
    _show_patterns(rep, fe.scan_patterns(sample_bytes, SUSPICIOUS_PATTERNS))

    _offer_save(rep, f"obiopsy_file_{Path(path).stem}")
    pause()


def _show_patterns(rep: Report, hits: list) -> None:
    rep.section("PATTERN MATCHES")
    for h in hits:
        print(f"  {color('[' + h['severity'].ljust(8) + ']', SEV_COLOR[h['severity']])}  {color(h['label'], C.WHITE)}  ×{h['count']}")
        rep.line(f"[{h['severity']}] {h['label']} ×{h['count']}")
        for ex in h["matches"]:
            print(f"           {color('→ ' + plain(ex), C.DIM)}")
            rep.line(f"    → {ex}")
    if not hits:
        _ok("No pattern matched.")
        rep.line("No pattern matched.")

def action_metadata():
    banner()
    _sec("METADATA & HASHES")
    print()
    path = _ask_path("File path")
    if not is_plain_file(path):
        _err("No such file."); pause(); return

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
    header = read_evidence(path, 33 * 1024)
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
    if not is_plain_file(path):
        _err("No such file."); pause(); return

    known = _ask("Known IOC hash (MD5 / SHA1 / SHA256)").lower()
    if not known:
        _err("No hash provided."); pause(); return

    expected_lens = {32: "MD5", 40: "SHA1", 64: "SHA256"}
    if len(known) not in expected_lens or not re.fullmatch(r"[0-9a-f]+", known):
        _err("That is no MD5, SHA1 or SHA256 hash (32, 40 or 64 hex digits)."); pause(); return

    _info("Computing hashes…")
    h    = ForensicEngine.hashes(path, extra=False)
    algo = expected_lens[len(known)]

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

    path = _ask_path("File path")
    if not is_plain_file(path):
        _err("No such file."); pause(); return

    min_len  = _ask_int("Minimum string length",  6, 3, 100)
    max_cnt  = _ask_int("Maximum strings to show", 200, 1, 9999)
    grep     = _ask("Filter keyword (blank = all)").lower()

    data = read_evidence(path)
    if os.path.getsize(path) > len(data):
        _warn(f"Only the first {len(data):,} bytes are searched.")
    strings = [x for x in ForensicEngine.extract_strings(data, min_len=min_len) if len(set(x[2])) >= 3]
    if grep:
        strings = [(o, e, s) for o, e, s in strings if grep in s.lower()]

    rep = Report(f"Strings — {Path(path).name}")
    rep.section(f"STRINGS (min={min_len}, filter='{grep or '*'}')")

    print()
    _info(f"Found {len(strings):,} strings" + (f" (showing the first {max_cnt}, a report holds all)" if len(strings) > max_cnt else ""))
    print()

    for n, (offset, enc, s) in enumerate(strings):
        if n < max_cnt:
            print(f"  {color(f'0x{offset:08X}', C.GREY)}  "
                  f"{color(f'[{enc}]', C.DIM)}  "
                  f"{color(s, C.MAGENTA)}")
        rep.line(f"  0x{offset:08X} [{enc}] {s}")

    _offer_save(rep, f"obiopsy_strings_{Path(path).stem}")
    pause()


def action_hex_viewer():
    banner()
    _sec("INTERACTIVE HEX VIEWER")
    print()

    path = _ask_path("File path")
    if not is_plain_file(path):
        _err("No such file."); pause(); return

    file_size = os.path.getsize(path)
    page_size = 512  # bytes per page

    offset    = 0
    while True:
        clear()
        banner()
        print(color(
            f"  File: {plain(path)}  │  Size: {file_size:,} bytes  │  "
            f"Offset: 0x{offset:08X}  │  Page: {page_size} bytes",
            C.DIM))
        print(SEP)

        with open_evidence(path) as f:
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
                _err("Invalid offset."); pause()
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
            if is_plain_file(str(p))
        ]
    else:
        all_files = [
            p for p in Path(dirpath).glob(pattern)
            if is_plain_file(str(p))
        ]

    total = len(all_files)
    if total == 0:
        _warn("No files matched."); pause(); return
    _info(f"{total:,} file(s) matched. Scanning…")
    print()

    rep = Report(f"Batch Scan — {dirpath}")
    rep.section("BATCH SCAN RESULTS")
    fe  = ForensicEngine()
    results = []

    for i, fp in enumerate(all_files):
        _progress("Scanning", i + 1, total)
        try:
            ftype   = fe.type_of(str(fp))
            ent     = fe.file_entropy(str(fp))
            label, ecol = fe.entropy_label(ent)
            sha256  = fe.hashes(str(fp))["SHA256"]
            sz      = os.path.getsize(fp)

            results.append({
                "path":   str(fp),
                "type":   ftype,
                "size":   sz,
                "entropy": ent,
                "sha256": sha256,
                "label":  label,
                "ecol":   ecol,
            })
        except OSError as e:
            results.append({
                "path": str(fp), "type": f"NOT READ: {e.strerror}", "size": 0,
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
        type_c = color(r["type"][:30].ljust(30), C.CYAN)
        path_c = color(plain(r["path"]), C.WHITE)
        print(f"  {ent_c}  {sz_c}  {type_c}  {path_c}")
        rep.line(f"  {r['entropy']:.3f}  {r['size']:,}  {r['type']}  {r['path']}")
        rep.line(f"         SHA256: {r['sha256']}")

    # Stats
    print()
    entr_vals = [r["entropy"] for r in results]
    unread = [r for r in results if r["type"].startswith("NOT READ")]
    _info(f"Files scanned  : {len(results) - len(unread):,}")
    if unread:
        _warn(f"Not readable   : {len(unread):,}")
    _info(f"Avg entropy    : {sum(entr_vals)/len(entr_vals):.4f}" if entr_vals else "")
    _info(f"Max entropy    : {max(entr_vals):.4f}  ← {plain(results[0]['path'])}" if entr_vals else "")
    high_risk = [r for r in results if r["entropy"] >= 7.5 and not any(k in r["type"] for k in COMPRESSED)]
    if high_risk:
        print()
        _warn(f"{len(high_risk)} file(s) with entropy ≥ 7.5 that are in no known compressed format (encrypted or packed?):")
        for r in high_risk:
            print(f"    {color(plain(r['path']), C.RED)}")

    _offer_save(rep, "obiopsy_batch")
    if _ask("Also export CSV summary? (y/n)", "y").lower() == "y":
        buf = io.StringIO()
        out = csv.writer(buf)
        out.writerow(["path", "type", "size", "entropy", "sha256"])
        out.writerows([r["path"], r["type"], r["size"], f"{r['entropy']:.6f}", r["sha256"]] for r in results)
        try:
            csvp = free_name("obiopsy_batch", ".csv")
            write_report(csvp, buf.getvalue())
            _ok(f"CSV → {csvp.resolve()}")
        except OSError as e:
            _err(f"Not saved: {e}")
    pause()

def action_pattern_match():
    banner()
    _sec("YARA-STYLE PATTERN MATCH")
    print(color("  Scan a file for built-in or custom regex patterns.\n", C.DIM))

    path = _ask_path("File path")
    if not is_plain_file(path):
        _err("No such file."); pause(); return

    data = read_evidence(path)
    if os.path.getsize(path) > len(data):
        _warn(f"Only the first {len(data):,} bytes are searched.")
    custom_raw = _ask("Add custom regex pattern (blank to skip)")

    patterns = list(SUSPICIOUS_PATTERNS)
    if custom_raw:
        try:
            re.compile(custom_raw.encode())
        except re.error as e:
            _err(f"Not a valid pattern: {e}"); pause(); return
        patterns.append((custom_raw, "Custom Pattern", "HIGH"))

    rep = Report(f"Pattern Match — {Path(path).name}")
    print()
    _show_patterns(rep, ForensicEngine.scan_patterns(data, patterns))

    _offer_save(rep, f"obiopsy_patterns_{Path(path).stem}")
    pause()


def action_network_probe():
    banner()
    _sec("NETWORK ARTIFACT PROBE")
    print(color("  Extract IP addresses, domains, URLs, and email addresses from a file.\n",
                C.DIM))

    path = _ask_path("File path")
    if not is_plain_file(path):
        _err("No such file."); pause(); return

    data = read_evidence(path)
    if os.path.getsize(path) > len(data):
        _warn(f"Only the first {len(data):,} bytes are searched.")
    rep = Report(f"Network Artifacts — {Path(path).name}")
    total_found = 0
    for key, matches in ForensicEngine.network_artifacts(data).items():
        if not matches:
            continue
        label = NETWORK_PATTERNS[key][0].upper()
        _sec(label)
        rep.section(label)
        for m in matches[:40]:
            print(f"  {color('→', C.DIM)}  {color(plain(m), C.TEAL)}")
        for m in matches:
            rep.line(m)
        if len(matches) > 40:
            _info(f"  … and {len(matches)-40} more, a report holds all")
        total_found += len(matches)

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
    if not is_plain_file(path):
        _err("No such file."); pause(); return

    data = read_evidence(path)
    if os.path.getsize(path) > len(data):
        _warn(f"Only the first {len(data):,} bytes are searched.")

    fe  = ForensicEngine()
    rep = Report(f"Binary Inspection — {Path(path).name}")

    ftype = fe.identify(data)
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
        for d in dlls:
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
        for lib in libs:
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
    sort_by = _ask("Sort by: [m]odified / [c]hanged (inode) / [a]ccessed", "m").lower()

    if recurse:
        all_files = list(Path(dirpath).rglob("*"))
    else:
        all_files = list(Path(dirpath).glob("*"))
    all_files = [f for f in all_files if f.is_file()]

    events: list[tuple[float, str, str]] = []
    unread = 0
    for fp in all_files:
        try:
            st = fp.stat()
            if   sort_by == "c": ts = st.st_ctime
            elif sort_by == "a": ts = st.st_atime
            else:                 ts = st.st_mtime
            events.append((ts, str(fp), f"{st.st_size:,} B"))
        except OSError:
            unread += 1

    events.sort(key=lambda x: x[0], reverse=True)

    rep = Report(f"Timeline — {dirpath}")
    rep.section("FILE TIMELINE (newest first)")
    ts_label = {"m": "Modified", "c": "Changed", "a": "Accessed"}.get(sort_by, "Modified")

    print()
    print(f"  {color((ts_label + ' (UTC)').ljust(19), C.DIM)}"
          f"  {color('Size'.rjust(12), C.DIM)}"
          f"  {color('Path', C.DIM)}")
    print(SEP)

    for n, (ts, fp, sz) in enumerate(events):
        ts_str = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if n < 200:
            print(f"  {color(ts_str, C.DIM)}  {color(sz.rjust(12), C.GREY)}  {color(plain(fp), C.WHITE)}")
        rep.line(f"  {ts_str}  {sz}  {fp}")

    if len(events) > 200:
        _warn(f"Showing 200 of {len(events):,} files, a report holds all.")
    if unread:
        _warn(f"{unread} file(s) could not be looked at.")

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
    unread, partly = [], []

    for fp in all_files:
        try:
            raw = read_evidence(str(fp))
            if fp.stat().st_size > len(raw):
                partly.append(fp)
            wide = raw[:2] in (b"\xff\xfe", b"\xfe\xff")
            text = raw.decode("utf-16" if wide else "utf-8", errors="replace")
            file_hits = []
            for lineno, line in enumerate(text.splitlines(), 1):
                if pat.search(line):
                    file_hits.append((lineno, plain(line.rstrip().replace("\t", "    "))))
            if file_hits:
                total += len(file_hits)
                print()
                print(f"  {color(plain(fp), C.YELLOW + C.BOLD)}")
                rep.line(f"FILE: {fp}")
                for lineno, line in file_hits:
                    rep.line(f"  {lineno:5} │ {line}")
                    if shown >= max_lines:
                        continue
                    highlighted = pat.sub(
                        lambda m: color(m.group(0), C.RED + C.BOLD), line)
                    print(f"  {color(str(lineno).rjust(5), C.DIM)} │ {highlighted}")
                    shown += 1
        except OSError:
            unread.append(fp)

    print()
    _info(f"Total matches: {color(str(total), C.GREEN)}  across {len(all_files):,} file(s)")
    if total > shown:
        _info(f"{total - shown} more line(s) are only in a report.")
    if unread:
        _warn(f"{len(unread)} file(s) could not be read, e.g. {plain(unread[0])}")
    if partly:
        _warn(f"{len(partly)} large file(s) were searched only in their first {MAX_SCAN:,} bytes, e.g. {plain(partly[0])}")
    _offer_save(rep, "obiopsy_keyword")
    pause()


MAX_EXTRACT = 1024 ** 3                    # a small archive can hold more than the disk

def _unsafe(name: str) -> bool:
    parts = name.replace("\\", "/").split("/")
    return name.startswith(("/", "\\")) or ".." in parts or bool(re.match(r"[A-Za-z]:", name))

def _copy_member(src, dest: Path, left: int) -> int:
    """Copies at most left bytes; returns how many, or raises."""
    done = 0
    with src, open(dest, "xb") as out:
        for chunk in iter(lambda: src.read(1 << 20), b""):
            done += len(chunk)
            if done > left:
                raise ValueError(f"more than {MAX_EXTRACT:,} bytes in all: stopped")
            out.write(chunk)
    return done

def action_archive_inspect():
    banner()
    _sec("ARCHIVE INSPECTOR")
    print(color("  List ZIP/TAR contents. Optional extract into a sandbox under reports/.\n",
                C.DIM))

    path = _ask_path("Archive path (.zip / .tar / .tar.gz / .tgz)")
    if not is_plain_file(path):
        _err("No such file."); pause(); return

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
                    bad = _unsafe(name)
                    flag = " !PATH" if bad else ""
                    members.append((name, info.file_size, flag))
                    print(f"  {color(f'{info.file_size:>12,} B', C.DIM)}  "
                          f"{color(plain(name), C.RED if bad else C.WHITE)}"
                          f"{color(flag, C.RED)}")
                    rep.line(f"  {info.file_size:>12}  {name}{flag}")
        elif tarfile.is_tarfile(path):
            _ok("Detected TAR archive")
            with tarfile.open(path, "r:*") as tf:
                for info in tf:
                    name = info.name
                    bad = _unsafe(name)
                    flag = " !PATH" if bad else ""
                    members.append((name, info.size, flag))
                    print(f"  {color(f'{info.size:>12,} B', C.DIM)}  "
                          f"{color(plain(name), C.RED if bad else C.WHITE)}"
                          f"{color(flag, C.RED)}")
                    rep.line(f"  {info.size:>12}  {name}{flag}")
        else:
            _err("Not a recognized ZIP or TAR archive.")
            pause(); return
    except (OSError, ValueError, EOFError, zlib.error, lzma.LZMAError, zipfile.BadZipFile, tarfile.TarError) as e:
        _err(f"Archive is broken or cut off: {e}")
        rep.line(f"Broken or cut off: {e}")

    print()
    _info(f"Members: {len(members)}")
    bad_n = sum(1 for _, _, f in members if f)
    if bad_n:
        _warn(f"{bad_n} member(s) have suspicious paths (zip-slip / absolute).")

    if _ask("Extract safe members into report sandbox? (y/n)", "n").lower() == "y":
        try:
            out = free_name(f"extract_{Path(path).stem}", "")
            out.mkdir(mode=0o700)
        except OSError as e:
            _err(f"No folder for it: {e}"); pause(); return
        out_res = out.resolve()
        extracted = used = 0
        try:
            if zipfile.is_zipfile(path):
                with zipfile.ZipFile(path, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        name = info.filename
                        if _unsafe(name):
                            _warn(f"Skipped unsafe: {plain(name)}")
                            continue
                        dest = (out / name).resolve()
                        if not str(dest).startswith(str(out_res) + os.sep):
                            _warn(f"Skipped escape: {plain(name)}")
                            continue
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        if dest.exists():
                            _warn(f"Skipped, name occurs twice: {plain(name)}")
                            continue
                        used += _copy_member(zf.open(info), dest, MAX_EXTRACT - used)
                        extracted += 1
            else:
                with tarfile.open(path, "r:*") as tf:
                    for info in tf.getmembers():
                        if not info.isfile():
                            continue
                        name = info.name
                        if _unsafe(name):
                            _warn(f"Skipped unsafe: {plain(name)}")
                            continue
                        dest = (out / name).resolve()
                        if not str(dest).startswith(str(out_res) + os.sep):
                            _warn(f"Skipped escape: {plain(name)}")
                            continue
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        srcf = tf.extractfile(info)
                        if srcf is None:
                            continue
                        if dest.exists():
                            _warn(f"Skipped, name occurs twice: {plain(name)}")
                            continue
                        used += _copy_member(srcf, dest, MAX_EXTRACT - used)
                        extracted += 1
            _ok(f"Extracted {extracted} file(s) → {out}")
            rep.line(f"Extracted {extracted} → {out}")
        except (OSError, ValueError, RuntimeError, EOFError, zlib.error, lzma.LZMAError, zipfile.BadZipFile, tarfile.TarError) as e:
            _err(f"Stopped after {extracted} file(s): {e}")
            rep.line(f"Extraction stopped after {extracted} file(s): {e}")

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

    iocs, useless = read_hash_list(list_path)
    if useless:
        _warn(f"{useless} line(s) of the list hold no MD5, SHA1 or SHA256 hash.")
    if not iocs:
        _err("No valid MD5/SHA1/SHA256 hashes in list."); pause(); return
    _info(f"Loaded {len(iocs):,} IOC hash(es)")

    if os.path.isfile(target):
        files = [Path(target)]
    else:
        files = [p for p in Path(target).rglob("*") if is_plain_file(str(p))]

    rep = Report(f"IOC List Compare — {Path(list_path).name}")
    rep.section("MATCHES")
    hits = unread = 0
    for i, fp in enumerate(files, 1):
        _progress("Hashing", i, len(files))
        try:
            h = ForensicEngine.hashes(str(fp), extra=False)
        except OSError as e:
            unread += 1
            _warn(plain(f"{fp}: {e.strerror}")); continue
        for alg, val in h.items():
            if val.lower() in iocs:
                hits += 1
                print(f"\n  {color('MATCH', C.RED + C.BOLD)}  {alg}  {color(plain(fp), C.WHITE)}")
                print(f"         {color(val, C.ORANGE)}")
                rep.line(f"MATCH {alg} {val} {fp}")
                break
    print()
    if hits:
        _warn(f"{hits} file(s) matched IOC list.")
    elif not files or unread == len(files):
        _warn("Nothing was compared.")
    else:
        _ok(f"No IOC matches in {len(files) - unread:,} file(s).")
    _offer_save(rep, "obiopsy_ioclist")
    pause()


def action_export_json():
    banner()
    _sec("EXPORT FULL REPORT")
    print(color("  Everything about a single file, as JSON and as a page (HTML).\n", C.DIM))

    path = _ask_path("File path")
    if not is_plain_file(path):
        _err("No such file."); pause(); return

    _info("Gathering data…")
    try:
        res = full_report(path)
        for suffix, text in ((".json", json.dumps(res, indent=2, ensure_ascii=False)), (".html", full_html(res))):
            fout = free_name(f"obiopsy_full_{Path(path).stem}", suffix)
            write_report(fout, text)
            _ok(f"Report saved  →  {fout.resolve()}")
    except OSError as e:
        _err(f"Not saved: {e}")
    pause()

def action_system_scan():
    banner()
    _sec("SYSTEM ARTIFACT SCAN")
    print(color("  Snapshot of local system forensic artifacts (Linux/macOS).\n", C.DIM))

    if platform.system() == "Windows":
        _warn("System scan has limited support on Windows."); pause(); return

    rep = Report("System Artifact Scan")

    env = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}
    if "LD_LIBRARY_PATH_ORIG" in env:       # a packaged program's libraries are not for others
        env["LD_LIBRARY_PATH"] = env.pop("LD_LIBRARY_PATH_ORIG")

    def _run(*cmds: list[str]) -> str:
        """Output of the first command that exists. Some find part of it and still report an error."""
        why = "(not installed)"
        for cmd in cmds:
            try:
                p = subprocess.run(cmd, capture_output=True, timeout=30, env=env)
            except FileNotFoundError:
                continue
            except (OSError, subprocess.TimeoutExpired) as e:
                why = f"({type(e).__name__})"
                continue
            text = p.stdout.decode("utf-8", errors="replace").strip()
            return text or (f"({p.stderr.decode('utf-8', 'replace').strip()})" if p.returncode and p.stderr.strip() else "(nothing)")
        return why

    def _show_section(title: str, data: str, max_lines: int = 20):
        _sec(title)
        rep.section(title)
        lines = data.splitlines()
        for ln in lines[:max_lines]:
            print(f"  {color(plain(ln.expandtabs()), C.WHITE)}")
        for ln in lines:
            rep.line(ln.expandtabs())
        if len(lines) > max_lines:
            _info(f"  … {len(lines) - max_lines} more lines, a report holds all.")

    _show_section("HOSTNAME & OS",
        f"Hostname : {platform.node()}\n"
        f"System   : {platform.system()} {platform.release()}\n"
        f"Version  : {platform.version()}\n"
        f"Machine  : {platform.machine()}\n"
        f"Python   : {platform.python_version()}")

    _show_section("LOGGED IN USERS",        _run(["who"]))
    _show_section("LAST LOGINS",            _run(["last", "-n", "20"], ["wtmpdb", "last", "-n", "20"]))
    _show_section("RUNNING PROCESSES",      _run(["ps", "aux"]), 30)
    _show_section("OPEN NETWORK CONNECTIONS", _run(["ss", "-tunap"], ["netstat", "-tunap"]), 30)
    _show_section("LISTENING PORTS",        _run(["ss", "-tlnp"], ["netstat", "-tlnp"]))
    _show_section("CRON JOBS (system)",     _run(["cat", "/etc/crontab"]))
    _show_section("CRON JOBS (user)",       _run(["crontab", "-l"] + (["-u", os.environ["SUDO_USER"]] if os.environ.get("SUDO_USER") else [])))
    _show_section("SUID/SGID BINARIES",     _run(["find", "/usr", "-perm", "/6000", "-type", "f"]), 20)
    _show_section("RECENTLY MODIFIED FILES (/tmp)",
                  _run(["find", "/tmp", "-newer", "/etc/passwd", "-type", "f"]))
    _show_section("BASH HISTORY",
                  _run(["cat", str(user_home() / ".bash_history")]), 30)

    # ARP cache
    arp = _run(["ip", "neigh"], ["arp", "-n"])
    _show_section("ARP CACHE", arp)

    # Hosts file
    _show_section("/etc/hosts", _run(["cat", "/etc/hosts"]))

    # Sudoers
    _show_section("/etc/sudoers (first 30 lines)",
                  _run(["head", "-n", "30", "/etc/sudoers"]))

    _offer_save(rep, "obiopsy_sysartifact")
    pause()
