"""Main menu, dispatch table and help screen."""

from __future__ import annotations

import time

from .identity import DEV, SITE
from .actions import action_archive_inspect, action_batch_scan, action_binary_inspector, action_export_json, action_file_forensics, action_hex_viewer, action_ioc_compare, action_ioc_list, action_keyword_search, action_metadata, action_network_probe, action_pattern_match, action_strings, action_system_scan, action_timeline
from .browser import action_browser
from .report import Report
from .ui import C, SEP, _err, _warn, banner, clear, color, pause, plain


def show_help():
    banner()
    print(color("""
  ╔══════════════════════════════════════════════════════════════════════════╗
  ║                        OBiopsy v2.0.0 — HELP                             ║
  ╠══════════════════════════════════════════════════════════════════════════╣
  ║                                                                         ║
  ║  MODULE OVERVIEW                                                        ║
  ║  ─────────────                                                          ║
  ║  [1] Deep File Forensics    Magic bytes, entropy, hashes, strings,     ║
  ║                             PE/ELF headers, YARA pattern match         ║
  ║  [2] Browser Artifacts      Chrome: History/Logins/Cookies/Downloads   ║
  ║                             Firefox: History/Cookies/Downloads         ║
  ║                             Auto-detect browser profiles               ║
  ║  [3] Metadata & Hashes      Full file metadata + 5 hash algorithms     ║
  ║  [4] IOC Hash Compare       MD5/SHA1/SHA256 vs known IOC               ║
  ║  [5] String Extractor       ASCII + UTF-16LE, grep filter              ║
  ║  [6] Hex Viewer             Interactive paged hex dump                 ║
  ║  [7] Batch File Scanner     Scan entire directories, ranked by entropy ║
  ║  [8] Pattern Match          YARA-style regex, custom patterns          ║
  ║  [9] Network Artifact Probe IPs, URLs, domains, emails, MACs          ║
  ║  [A] Binary Inspector       PE/ELF deep parse, imports, symbols        ║
  ║  [B] Timeline Analysis      File times, sorted chronologically         ║
  ║  [C] Keyword Search         Grep across files with regex support       ║
  ║  [D] Export Full Report     Everything about a file, JSON and HTML     ║
  ║  [E] System Artifact Scan   Users, processes, ports, cron, history     ║
  ║  [F] Archive Inspector      ZIP/TAR list, zip-slip detect, sandbox     ║
  ║  [G] IOC Hash List          Bulk compare against hash list file        ║
  ║                                                                         ║
  ║  ENTROPY GUIDE                                                          ║
  ║  ─────────────                                                          ║
  ║  < 3.0   Very low  — sparse, repeated bytes                            ║
  ║  3–5.4   Low       — text, source code, structured data                ║
  ║  5.4–6.8 Moderate  — ordinary program or mixed data                    ║
  ║  6.8–7.5 High      — partly compressed or packed                       ║
  ║  > 7.5   Very high — compressed or encrypted                           ║
  ║                                                                         ║
  ║  BROWSER DATABASE PATHS                                                 ║
  ║  ──────────────────────                                                 ║
  ║  Chrome  ~/.config/google-chrome/Default/History                       ║
  ║  Chrome  ~/.config/google-chrome/Default/Cookies                       ║
  ║  Chrome  ~/.config/google-chrome/Default/Login Data                    ║
  ║  Firefox ~/.mozilla/firefox/<profile>/places.sqlite                    ║
  ║  Firefox ~/.mozilla/firefox/<profile>/cookies.sqlite                   ║
  ║                                                                         ║
  ║  OUTPUT                                                                 ║
  ║  ──────                                                                 ║
  ║  Reports saved to: obiopsy_reports/  (text, JSON, HTML)                ║
  ║                                                                         ║
  ║  FORENSIC INTEGRITY                                                     ║
  ║  ──────────────────                                                     ║
  ║  OBiopsy NEVER modifies original evidence files.                       ║
  ║  Browser DBs are copied to a secure temp dir (auto-deleted).           ║
  ║                                                                         ║
  ╚══════════════════════════════════════════════════════════════════════════╝
""", C.CYAN))
    pause()


MENU_ITEMS = [
    ("1", "Deep File Forensics",      "magic · entropy map · strings · PE/ELF · YARA"),
    ("2", "Browser Artifacts",        "Chrome/Edge/Brave/Firefox · auto-detect profiles"),
    ("3", "Metadata & Hashes",        "full metadata · MD5/SHA1/SHA256/SHA512/BLAKE2b"),
    ("4", "IOC Hash Compare",         "match file hash against a known IOC"),
    ("5", "String Extractor",         "ASCII + UTF-16LE · grep filter · offset display"),
    ("6", "Hex Viewer",               "interactive paged hex dump with goto"),
    ("7", "Batch File Scanner",       "directory scan · entropy rank · SHA256 · CSV"),
    ("8", "Pattern Match",            "YARA-style regex · built-in + custom patterns"),
    ("9", "Network Artifact Probe",   "IPs · URLs · domains · emails · MACs · paths"),
    ("A", "Binary Inspector",         "PE/ELF deep parse · imports · symbols · APIs"),
    ("B", "Timeline Analysis",        "MAC time sort · chronological file listing"),
    ("C", "Keyword Search",           "grep across files · regex · case options"),
    ("D", "Export Full Report",       "everything about a file as JSON and HTML"),
    ("E", "System Artifact Scan",     "users · processes · ports · cron · bash history"),
    ("F", "Archive Inspector",        "ZIP/TAR list · zip-slip detect · safe extract"),
    ("G", "IOC Hash List",            "compare file(s) against a hash list file"),
]


DISPATCH = {
    "1": action_file_forensics,
    "2": action_browser,
    "3": action_metadata,
    "4": action_ioc_compare,
    "5": action_strings,
    "6": action_hex_viewer,
    "7": action_batch_scan,
    "8": action_pattern_match,
    "9": action_network_probe,
    "A": action_binary_inspector,
    "B": action_timeline,
    "C": action_keyword_search,
    "D": action_export_json,
    "E": action_system_scan,
    "F": action_archive_inspect,
    "G": action_ioc_list,
    "H": show_help,
}


def main_menu():
    while True:
        banner()

        mid = (len(MENU_ITEMS) + 1) // 2
        col1 = MENU_ITEMS[:mid]
        col2 = MENU_ITEMS[mid:]

        for i in range(max(len(col1), len(col2))):
            line = ""
            if i < len(col1):
                k, name, desc = col1[i]
                k_c   = color(f"[{k}]", C.GREEN)
                n_c   = color(f"{name:<28}", C.WHITE)
                d_c   = color(f"─ {desc}".ljust(50), C.DIM)
                line += f"  {k_c}  {n_c} {d_c}"
            else:
                line += " " * 80
            if i < len(col2):
                k, name, desc = col2[i]
                k_c   = color(f"[{k}]", C.GREEN + C.BOLD)
                n_c   = color(f"{name:<28}", C.WHITE)
                d_c   = color(f"─ {desc}", C.DIM)
                line += f"  {k_c}  {n_c} {d_c}"
            print(line)

        print()
        k_h = color("[H]", C.YELLOW)
        k_x = color("[X]", C.RED)
        print(f"  {k_h}  {color('Help', C.YELLOW)}"
              f"                                        "
              f"{k_x}  {color('Exit', C.RED)}")
        print()
        print(SEP)

        choice = input(color("  [»] Select: ", C.CYAN)).strip().upper()

        if choice in DISPATCH:
            try:
                DISPATCH[choice]()
            except KeyboardInterrupt:
                print()
                _warn("Interrupted.")
                pause()
            except (OSError, ValueError, RuntimeError) as e:
                _err(plain(e))
                pause()
        elif choice in ("X", "Q", "0", "EXIT", "QUIT"):
            clear()
            print(color(
                f"\n  [✔] OBiopsy closed.  {DEV}  ·  {SITE}\n",
                C.CYAN))
            return
        else:
            _warn("Invalid choice — use the key shown in brackets.")
            time.sleep(0.5)
