"""Plain-text / JSON report builder and the interactive save prompt."""

from __future__ import annotations

import json
import platform
from pathlib import Path
from datetime import datetime

from . import DEV, SITE, TOOL, VERSION
from .constants import REPORT_DIR
from .ui import C, _ok, color


class Report:
    def __init__(self, title: str):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ver = VERSION.lstrip("v")
        self._lines: list[str] = [
            f"{TOOL} v{ver}  ·  {DEV}  ·  {SITE}",
            "=" * 76,
            f"Report    : {title}",
            f"Generated : {now}",
            f"Host      : {platform.node()}  ({platform.system()} {platform.release()})",
            "=" * 76, "",
        ]
        self._json: dict = {
            "tool": TOOL, "version": ver,
            "title": title, "generated": now,
            "host": platform.node(), "sections": [],
        }
        self._cur_section: dict | None = None

    def section(self, title: str):
        self._lines += ["", f"── {title} " + "─" * max(0, 62 - len(title)), ""]
        self._cur_section = {"name": title, "fields": [], "raw": []}
        self._json["sections"].append(self._cur_section)

    def row(self, label: str, value: str):
        self._lines.append(f"  {label:<26} {value}")
        if self._cur_section is not None:
            self._cur_section["fields"].append({"key": label, "value": value})

    def line(self, text: str = ""):
        self._lines.append(text)
        if self._cur_section is not None:
            self._cur_section["raw"].append(text)

    def save(self, path: str):
        REPORT_DIR.mkdir(exist_ok=True)
        self._lines += ["", "─" * 76, f"{TOOL}  ·  {DEV}  ·  {SITE}"]
        Path(path).write_text("\n".join(self._lines), encoding="utf-8")

    def save_json(self, path: str):
        REPORT_DIR.mkdir(exist_ok=True)
        Path(path).write_text(
            json.dumps(self._json, indent=2, ensure_ascii=False), encoding="utf-8"
        )


def _offer_save(report: Report, prefix: str):
    print()
    ans = input(color("  [»] Save report? (t=text / j=json / b=both / n): ",
                      C.YELLOW)).strip().lower()
    if ans not in ("t", "j", "b"):
        return
    REPORT_DIR.mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    if ans in ("t", "b"):
        p = str(REPORT_DIR / f"{prefix}_{ts}.txt")
        report.save(p)
        _ok(f"Text report  →  {p}")
    if ans in ("j", "b"):
        p = str(REPORT_DIR / f"{prefix}_{ts}.json")
        report.save_json(p)
        _ok(f"JSON report  →  {p}")
