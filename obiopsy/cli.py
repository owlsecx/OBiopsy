"""Non-interactive CLI subcommands and the entry point."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from .constants import NETWORK_PATTERNS, SUSPICIOUS_PATTERNS
from .engine import ForensicEngine, MAX_SCAN, is_plain_file, read_evidence
from .full import full_html, full_report, read_hash_list
from .identity import DEV, SITE, TOOL, VERSION
from .interrupt import single_interrupt
from .menu import main_menu
from .report import write_report
from .ui import C, color, plain

EXIT_CODES = """exit code: 0 done, 1 failed, 2 pattern found or wrong option, 10 hash matches

Without a command the interactive menu starts."""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog=TOOL, epilog=EXIT_CODES, formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"{TOOL} {VERSION} — Advanced Digital Forensics Suite",
    )
    ap.add_argument("-V", "--version", action="version", version=f"{TOOL} {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    def command(name: str, text: str) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=text, description=text)
        p.add_argument("dir" if name == "batch" else "file")
        return p

    command("hash", "Compute hashes of a file").add_argument("--extra", action="store_true", help="include SHA512 and BLAKE2b")
    command("identify", "Identify file type via magic bytes")
    command("entropy", "Compute Shannon entropy")
    p = command("strings", "Extract printable strings")
    p.add_argument("-n", "--min-len", type=int, default=8, help="shortest text (default 8)")
    p.add_argument("-g", "--grep", default="", help="only texts that hold this")
    command("ioc", "Compare file hash against a known one").add_argument("hash", help="known IOC hash (MD5/SHA1/SHA256)")
    command("json", "Everything about a file as JSON").add_argument("-o", "--output", default="", help="write to this file")
    command("html", "Everything about a file as a self-contained page").add_argument("-o", "--output", required=True, help="write to this file")
    command("patterns", "YARA-style pattern scan (exit 2 on a hit; addresses and host names alone do not count)")
    command("network", "Extract network artifacts as JSON")
    p = command("batch", "Batch scan a directory (JSON lines)")
    p.add_argument("--max", type=int, default=0, help="stop after so many files (default: all)")
    command("ioclist", "Compare a file against a hash list").add_argument("list")
    return ap


def _note(text: str) -> None:
    print(f"[!] {text}", file=sys.stderr)


def _searched(path: str) -> bytes:
    data = read_evidence(path)
    if os.path.getsize(path) > MAX_SCAN:
        _note(f"only the first {MAX_SCAN:,} bytes are searched")
    return data


def cli_mode() -> int:
    ap = build_parser()
    args = ap.parse_args()
    fe = ForensicEngine()

    if args.cmd == "batch":
        return _batch(fe, args.dir, args.max)
    if not is_plain_file(args.file):
        print(f"[✘] No such file: {plain(args.file)}", file=sys.stderr)
        return 1

    if args.cmd == "hash":
        for alg, val in fe.hashes(args.file, extra=args.extra).items():
            print(f"{alg:<10} {val}")
    elif args.cmd == "identify":
        print(fe.type_of(args.file))
    elif args.cmd == "entropy":
        ent = fe.file_entropy(args.file)
        print(f"{ent:.6f}  {fe.entropy_label(ent)[0]}")
    elif args.cmd == "strings":
        if args.min_len < 1:
            ap.error("--min-len must be at least 1")
        for offset, enc, s in fe.extract_strings(_searched(args.file), min_len=args.min_len):
            if args.grep.lower() in s.lower():
                print(f"0x{offset:08X}  [{enc}]  {s}")
    elif args.cmd == "ioc":
        known = args.hash.strip().lower()
        algo = {32: "MD5", 40: "SHA1", 64: "SHA256"}.get(len(known))
        if not algo or not re.fullmatch(r"[0-9a-f]+", known):
            print("[✘] That is no MD5, SHA1 or SHA256 hash (32, 40 or 64 hex digits)", file=sys.stderr)
            return 1
        actual = fe.hashes(args.file)[algo]
        print(f"Algorithm : {algo}")
        print(f"File      : {actual}")
        print(f"IOC       : {known}")
        print(f"Match     : {'YES — ALERT' if actual == known else 'NO'}")
        return 10 if actual == known else 0
    elif args.cmd in ("json", "html"):
        res = full_report(args.file)
        text = full_html(res) if args.cmd == "html" else json.dumps(res, indent=2, ensure_ascii=False)
        if args.output:
            write_report(Path(args.output), text)
            print(f"[✔] Saved: {args.output}")
        else:
            print(text)
    elif args.cmd == "patterns":
        hits = fe.scan_patterns(_searched(args.file), SUSPICIOUS_PATTERNS)
        for h in hits:
            print(f"[{h['severity']}] {h['label']} ×{h['count']}")
            for m in h["matches"]:
                print(f"  → {plain(m)}")
        return 2 if any(h["severity"] != "INFO" for h in hits) else 0
    elif args.cmd == "network":
        found = fe.network_artifacts(_searched(args.file))
        print(json.dumps({k: found[k] for k in NETWORK_PATTERNS}, indent=2))
    elif args.cmd == "ioclist":
        iocs, useless = read_hash_list(args.list)
        if useless:
            _note(f"{useless} line(s) of the list hold no hash")
        if not iocs:
            print("[✘] The list holds no MD5, SHA1 or SHA256 hash", file=sys.stderr)
            return 1
        h = fe.hashes(args.file)
        matched = [alg for alg, val in h.items() if val in iocs]
        print(json.dumps({"file": args.file, "matched": matched, "hashes": h}))
        return 10 if matched else 0
    return 0


def _batch(fe: ForensicEngine, folder: str, limit: int) -> int:
    if not os.path.isdir(folder):
        print(f"[✘] Directory not found: {plain(folder)}", file=sys.stderr)
        return 1
    done = failed = 0
    denied: list[str] = []
    for root, dirs, names in os.walk(folder, onerror=lambda e: denied.append(str(e.filename))):
        dirs.sort()
        for name in sorted(names):
            fp = os.path.join(root, name)
            if not is_plain_file(fp):
                continue
            if limit > 0 and done >= limit:
                _note(f"stopped after {limit} file(s), there are more (--max)")
                return 0
            done += 1
            try:
                row = {"path": fp, "type": fe.type_of(fp), "entropy": round(fe.file_entropy(fp), 6),
                       "sha256": fe.hashes(fp)["SHA256"], "size": os.path.getsize(fp)}
            except OSError as e:
                failed += 1
                row = {"path": fp, "error": str(e)}
            print(json.dumps(row, ensure_ascii=False).encode("utf-8", "replace").decode())
    for d in denied:
        _note(f"folder cannot be read: {plain(d)}")
    return 1 if failed or denied else 0


def main() -> None:
    single_interrupt()
    code = 0
    try:
        if len(sys.argv) > 1:
            code = cli_mode()
        else:
            main_menu()
    except EOFError:
        print()
    except KeyboardInterrupt:
        print(color(f"\n  [!] OBiopsy interrupted.  {DEV}  ·  {SITE}\n", C.YELLOW), file=sys.stderr)
        code = 130
    except BrokenPipeError:                     # "OBiopsy strings FILE | head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        code = 1
    except OSError as e:
        print(f"[✘] {plain(e)}", file=sys.stderr)
        code = 1
    sys.exit(code)


if __name__ == "__main__":
    main()
