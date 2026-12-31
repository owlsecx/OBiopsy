"""Plain-text / JSON / HTML report builder and the interactive save prompt."""

from __future__ import annotations

import html
import json
import os
import platform
import re
from pathlib import Path
from datetime import datetime

from .constants import REPORT_DIR
from .identity import DEV, SITE, TOOL, VERSION
from .htmlkit import html_page, html_search, html_table
from .ui import C, _err, _ok, color, plain


class Report:
    def __init__(self, title: str):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ver = VERSION.lstrip("v")
        self._lines: list[str] = [
            f"{TOOL} v{ver}  ·  {DEV}  ·  {SITE}",
            "=" * 76,
            f"Report    : {plain(title)}",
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
        title = plain(title)
        self._lines += ["", f"── {title} " + "─" * max(0, 62 - len(title)), ""]
        self._cur_section = {"name": title, "fields": [], "raw": []}
        self._json["sections"].append(self._cur_section)

    def row(self, label: str, value: str):
        label, value = plain(label), plain(value)
        self._lines.append(f"  {label:<26} {value}")
        if self._cur_section is not None:
            self._cur_section["fields"].append({"key": label, "value": value})

    def line(self, text: str = ""):
        text = plain(text)
        self._lines.append(text)
        if self._cur_section is not None:
            self._cur_section["raw"].append(text)

    def text(self) -> str:
        return "\n".join(self._lines + ["", "─" * 76, f"{TOOL}  ·  {DEV}  ·  {SITE}", ""])

    def json(self) -> str:
        return json.dumps(self._json, indent=2, ensure_ascii=False)

    def html(self) -> str:
        """Self-contained page; everything from the evidence is escaped."""
        body = ""
        for sec in self._json["sections"]:
            body += f"<h2>{html.escape(sec['name'])}</h2>"
            if sec["fields"]:
                body += html_table(["Field", "Value"], [[f["key"], f["value"]] for f in sec["fields"]], True)
            if sec["raw"]:
                body += html_table(["Line"], [[x.strip()] for x in sec["raw"]], True)
            if not sec["fields"] and not sec["raw"]:
                body += "<p>nothing</p>"
        return html_page(TOOL, VERSION, f"{DEV} · {SITE}", self._json["title"],
                         [("Host", self._json["host"]), ("Generated", self._json["generated"])], html_search("Filter…") + body)

def free_name(prefix: str, suffix: str) -> Path:
    """Two reports of the same second must not share a file."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    base = re.sub(r"[^\w.-]", "_", prefix)[:80] + "_" + datetime.now().strftime("%Y%m%d_%H%M%S")
    path, n = REPORT_DIR / (base + suffix), 1
    while path.exists():
        n += 1
        path = REPORT_DIR / f"{base}_{n}{suffix}"
    return path

def write_report(path: Path, text: str) -> None:
    """Reports hold private things: only for the owner."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as f:
        f.write(text)

def _offer_save(report: Report, prefix: str):
    print()
    ans = input(color("  [»] Save report? (t=text / j=json / h=html / a=all / n): ",
                      C.YELLOW)).strip().lower()
    for key, name, suffix, make in (("t", "Text", ".txt", report.text), ("j", "JSON", ".json", report.json), ("h", "HTML", ".html", report.html)):
        if ans in (key, "a"):
            try:
                p = free_name(prefix, suffix)
                write_report(p, make())
            except OSError as e:
                _err(f"Not saved: {e}")
                return
            _ok(f"{name} report  →  {p.resolve()}")
