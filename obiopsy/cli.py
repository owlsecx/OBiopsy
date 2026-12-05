"""Non-interactive CLI subcommands and the entry point."""

from __future__ import annotations

import os
import re
import sys
import json
import argparse
from pathlib import Path
from datetime import datetime

from . import DEV, SITE, TOOL, VERSION
from .constants import SUSPICIOUS_PATTERNS
from .engine import ForensicEngine
from .menu import main_menu
from .ui import C, clear, color


def cli_mode():
    ap = argparse.ArgumentParser(
        prog=TOOL,
        description=f"{TOOL} {VERSION} — Advanced Digital Forensics Suite",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    # hash
    p_hash = sub.add_parser("hash", help="Compute hashes of a file")
    p_hash.add_argument("file")
    p_hash.add_argument("--extra", action="store_true",
                         help="Include SHA512 and BLAKE2b")

    # identify
    p_id = sub.add_parser("identify", help="Identify file type via magic bytes")
    p_id.add_argument("file")

    # entropy
    p_ent = sub.add_parser("entropy", help="Compute Shannon entropy")
    p_ent.add_argument("file")

    # strings
    p_str = sub.add_parser("strings", help="Extract printable strings")
    p_str.add_argument("file")
    p_str.add_argument("-n", "--min-len", type=int, default=8)
    p_str.add_argument("-g", "--grep", default="")

    # ioc
    p_ioc = sub.add_parser("ioc", help="Compare file hash against IOC")
    p_ioc.add_argument("file")
    p_ioc.add_argument("hash", help="Known IOC hash (MD5/SHA1/SHA256)")

    # json
    p_json = sub.add_parser("json", help="Export JSON report")
    p_json.add_argument("file")
    p_json.add_argument("-o", "--output", default="")

    # patterns
    p_pat = sub.add_parser("patterns", help="YARA-style pattern scan")
    p_pat.add_argument("file")

    # network
    p_net = sub.add_parser("network", help="Extract network artifacts")
    p_net.add_argument("file")

    # batch
    p_bat = sub.add_parser("batch", help="Batch scan a directory (JSON lines)")
    p_bat.add_argument("dir")
    p_bat.add_argument("--max", type=int, default=200)

    # ioclist
    p_il = sub.add_parser("ioclist", help="Compare file against hash list")
    p_il.add_argument("file")
    p_il.add_argument("list")

    ap.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")

    args = ap.parse_args()
    fe = ForensicEngine()

    if args.cmd == "hash":
        if not os.path.exists(args.file):
            print(f"[✘] File not found: {args.file}", file=sys.stderr); sys.exit(1)
        h = fe.hashes(args.file, extra=args.extra)
        for alg, val in h.items():
            print(f"{alg:<10} {val}")

    elif args.cmd == "identify":
        if not os.path.exists(args.file):
            print(f"[✘] File not found: {args.file}", file=sys.stderr); sys.exit(1)
        with open(args.file, "rb") as f:
            header = f.read(256)
        print(fe.identify(header))

    elif args.cmd == "entropy":
        if not os.path.exists(args.file):
            print(f"[✘] File not found: {args.file}", file=sys.stderr); sys.exit(1)
        with open(args.file, "rb") as f:
            data = f.read(10 * 1024 * 1024)
        ent = fe.entropy(data)
        label, _ = fe.entropy_label(ent)
        print(f"{ent:.6f}  {label}")

    elif args.cmd == "strings":
        if not os.path.exists(args.file):
            print(f"[✘] File not found: {args.file}", file=sys.stderr); sys.exit(1)
        with open(args.file, "rb") as f:
            data = f.read(50 * 1024 * 1024)
        strs = fe.extract_strings(data, min_len=args.min_len)
        for offset, enc, s in strs:
            if args.grep and args.grep.lower() not in s.lower():
                continue
            print(f"0x{offset:08X}  [{enc}]  {s}")

    elif args.cmd == "ioc":
        if not os.path.exists(args.file):
            print(f"[✘] File not found: {args.file}", file=sys.stderr); sys.exit(1)
        known = args.hash.lower()
        expected = {32: "MD5", 40: "SHA1", 64: "SHA256"}
        algo = expected.get(len(known), "SHA256")
        h = fe.hashes(args.file)
        actual = h.get(algo, "").lower()
        match = actual == known
        print(f"Algorithm : {algo}")
        print(f"File      : {actual}")
        print(f"IOC       : {known}")
        print(f"Match     : {'YES — ALERT' if match else 'NO'}")
        sys.exit(10 if match else 0)

    elif args.cmd == "json":
        if not os.path.exists(args.file):
            print(f"[✘] File not found: {args.file}", file=sys.stderr); sys.exit(1)
        with open(args.file, "rb") as f:
            header = f.read(256)
            f.seek(0)
            sample = f.read(10 * 1024 * 1024)
        ent = fe.entropy(sample)
        out = {
            "tool":      TOOL,
            "version":   VERSION,
            "generated": datetime.now().isoformat(),
            "target":    str(Path(args.file).resolve()),
            "identity":  fe.identify(header),
            "metadata":  fe.metadata(args.file),
            "hashes":    fe.hashes(args.file, extra=True),
            "entropy":   {"value": round(ent, 6),
                          "label": fe.entropy_label(ent)[0]},
        }
        serialised = json.dumps(out, indent=2, ensure_ascii=False)
        if args.output:
            Path(args.output).write_text(serialised, encoding="utf-8")
            print(f"[✔] Saved: {args.output}")
        else:
            print(serialised)

    elif args.cmd == "patterns":
        if not os.path.exists(args.file):
            print(f"[✘] File not found: {args.file}", file=sys.stderr); sys.exit(1)
        with open(args.file, "rb") as f:
            text = f.read(10 * 1024 * 1024).decode("latin-1", errors="replace")
        any_hit = False
        for pattern, label, sev in SUSPICIOUS_PATTERNS:
            try:
                matches = list(dict.fromkeys(re.findall(pattern, text)))[:5]
            except re.error:
                continue
            if matches:
                any_hit = True
                print(f"[{sev}] {label}")
                for m in matches:
                    print(f"  → {m[:120]}")
        sys.exit(2 if any_hit else 0)

    elif args.cmd == "network":
        if not os.path.exists(args.file):
            print(f"[✘] File not found: {args.file}", file=sys.stderr); sys.exit(1)
        with open(args.file, "rb") as f:
            text = f.read(20 * 1024 * 1024).decode("latin-1", errors="replace")
        pats = {
            "url": r"https?://[^\s'\"<>]{5,200}",
            "ipv4": r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
            "email": r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
        }
        out = {}
        for k, p in pats.items():
            out[k] = list(dict.fromkeys(re.findall(p, text)))[:200]
        print(json.dumps(out, indent=2))

    elif args.cmd == "batch":
        if not os.path.isdir(args.dir):
            print(f"[✘] Directory not found: {args.dir}", file=sys.stderr); sys.exit(1)
        files = [p for p in Path(args.dir).rglob("*") if p.is_file()][:max(1, args.max)]
        for fp in files:
            try:
                with open(fp, "rb") as f:
                    header = f.read(256)
                    f.seek(0)
                    sample = f.read(2 * 1024 * 1024)
                row = {
                    "path": str(fp),
                    "type": fe.identify(header),
                    "entropy": round(fe.entropy(sample), 6),
                    "sha256": fe.hashes(str(fp))["SHA256"],
                    "size": os.path.getsize(fp),
                }
                print(json.dumps(row, ensure_ascii=False))
            except Exception as e:
                print(json.dumps({"path": str(fp), "error": str(e)}))

    elif args.cmd == "ioclist":
        if not os.path.exists(args.file) or not os.path.isfile(args.list):
            print("[✘] File or list not found", file=sys.stderr); sys.exit(1)
        iocs = set()
        with open(args.list, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                tok = line.strip().split()[0].lower() if line.strip() and not line.strip().startswith("#") else ""
                if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", tok):
                    iocs.add(tok)
        h = fe.hashes(args.file)
        matched = [alg for alg, val in h.items() if val.lower() in iocs]
        print(json.dumps({"file": args.file, "matched": matched, "hashes": h}))
        sys.exit(10 if matched else 0)


def main():
    CLI_CMDS = {"hash", "identify", "entropy", "strings", "ioc", "json",
                "patterns", "network", "batch", "ioclist"}
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help", "--version", "-V"):
        if sys.argv[1] in ("--version", "-V"):
            print(f"{TOOL} v{VERSION.lstrip('v')}")
            sys.exit(0)
        print(f"{TOOL} v{VERSION.lstrip('v')} — Advanced Digital Forensics Suite")
        print("Interactive: run with no arguments")
        print("CLI: hash | identify | entropy | strings | ioc | json | patterns | network | batch | ioclist")
        print("Use: OBiopsy <cmd> -h  for per-command help")
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] in CLI_CMDS:
        try:
            cli_mode()
        except KeyboardInterrupt:
            sys.exit(0)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            clear()
            print(color(
                f"\n  [!] OBiopsy interrupted.  {DEV}  ·  {SITE}\n",
                C.YELLOW))
            sys.exit(0)


if __name__ == "__main__":
    main()
