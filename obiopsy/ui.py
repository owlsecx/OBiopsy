"""Terminal colours, banner, prompts and progress helpers."""

from __future__ import annotations

import os
import sys

from .identity import DEV, SITE, TOOL, VERSION, YEAR


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    PURPLE  = "\033[38;5;141m"
    TEAL    = "\033[38;5;80m"
    PINK    = "\033[38;5;213m"
    GREY    = "\033[38;5;245m"

    @staticmethod
    def supports_color() -> bool:
        if os.environ.get("NO_COLOR"):
            return False
        return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def color(text: str, clr: str) -> str:
    if not C.supports_color():
        return str(text)
    return clr + str(text) + C.RESET


def plain(text) -> str:
    """Names and texts from evidence may hold characters that change the terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))

def clear():
    if sys.stdout.isatty():
        print("\033[H\033[2J", end="", flush=True)


def pause():
    input(color("\n  [↩] Press Enter to return to main menu…", C.YELLOW))


SEP  = color("─" * 76, C.CYAN)


SEP2 = color("═" * 76, C.BLUE)


def _ok(msg):    print(f"  {color('[✔]', C.GREEN)}  {msg}")


def _warn(msg):  print(f"  {color('[!]', C.ORANGE)}  {msg}")


def _err(msg):   print(f"  {color('[✘]', C.RED)}  {msg}")


def _info(msg):  print(f"  {color('[*]', C.CYAN)}  {msg}")


def _sec(msg):   print(f"\n  {color('┌─ ' + msg, C.YELLOW + C.BOLD)}")


def _hit(label: str, value, col: str = C.WHITE):
    lbl = color(f"  {label:<26}", C.DIM)
    val = color(str(value), col)
    print(lbl + val)


def _progress(label: str, current: int, total: int, width: int = 30):
    if not sys.stdout.isatty():
        return
    pct   = current / total if total else 0
    done  = int(pct * width)
    bar   = color("█" * done, C.CYAN) + color("░" * (width - done), C.DIM)
    sys.stdout.write(
        f"\r  {color(label, C.DIM)} [{bar}] {color(f'{pct*100:5.1f}%', C.WHITE)}"
    )
    sys.stdout.flush()
    if current >= total:
        print()


def banner():
    clear()
    print(color(r"""
  ██████╗ ██████╗ ██╗ ██████╗ ██████╗ ███████╗██╗   ██╗
 ██╔═══██╗██╔══██╗██║██╔═══██╗██╔══██╗██╔════╝╚██╗ ██╔╝
 ██║   ██║██████╔╝██║██║   ██║██████╔╝███████╗ ╚████╔╝
 ██║   ██║██╔══██╗██║██║   ██║██╔═══╝ ╚════██║  ╚██╔╝
 ╚██████╔╝██████╔╝██║╚██████╔╝██║     ███████║   ██║
  ╚═════╝ ╚═════╝ ╚═╝ ╚═════╝ ╚═╝     ╚══════╝   ╚═╝""", C.CYAN))
    print(
        color(f"  {TOOL}", C.MAGENTA + C.BOLD) +
        color(f"  ─  Advanced Digital Forensics & Intelligence Suite  ", C.WHITE) +
        color("v" + VERSION.lstrip("v"), C.CYAN)
    )
    print(
        color(f"  {DEV}", C.TEAL) +
        color(f"  ·  {SITE}", C.TEAL) +
        color(f"  ·  {YEAR}", C.DIM)
    )
    print(SEP)


def _ask(prompt: str, default: str = "") -> str:
    hint = f"  [{color('default: ' + default, C.DIM)}]" if default else ""
    raw  = input(color(f"\n  [»] {prompt}{hint}: ", C.CYAN)).strip()
    return raw.strip("'\"") or default


def _ask_path(prompt: str) -> str:
    return _ask(prompt).strip("'\"")


def _ask_int(prompt: str, default: int, lo: int = 1, hi: int = 99999) -> int:
    while True:
        raw = _ask(prompt, str(default))
        if raw.isdigit() and lo <= int(raw) <= hi:
            return int(raw)
        _err(f"A number from {lo} to {hi} is needed.")
