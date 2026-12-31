"""Chrome/Edge/Brave/Firefox artifact extraction."""

from __future__ import annotations

import json
import os
import pwd
import shutil
import sqlite3
import tempfile
from pathlib import Path

from .engine import ForensicEngine, is_plain_file, open_evidence
from .report import Report, _offer_save
from .ui import C, _ask, _ask_int, _ask_path, _err, _hit, _info, _ok, _sec, _warn, banner, color, pause, plain


def user_home() -> Path:
    """Of the person who called sudo, not of root."""
    try:
        return Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir)
    except KeyError:
        return Path.home()

def _rows(cur, sql: str, args: tuple = ()) -> list[tuple]:
    """Texts come from web pages: made harmless for the terminal here."""
    return [tuple(plain(v) if isinstance(v, str) else v for v in row) for row in cur.execute(sql, args)]

def _more(cur, table: str, shown: int) -> None:
    n = cur.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    if n > shown:
        _info(f"{shown} of {n} shown")

def _browser_chrome_history(cur, rep: Report, limit: int = 50):
    _sec("CHROME BROWSING HISTORY")
    rep.section("BROWSING HISTORY")
    try:
        rows = _rows(cur,
            "SELECT url, title, last_visit_time, visit_count "
            "FROM urls ORDER BY last_visit_time DESC LIMIT ?", (limit,))
        if not rows:
            _info("No history records found."); return
        for url, title, lvt, cnt in rows:
            ts  = ForensicEngine.chrome_ts(lvt)
            ttl = (title or "(no title)")
            print(f"  {color(f'[{ts}]', C.DIM)}  {color(f'×{cnt}', C.ORANGE)}")
            print(f"    {color('↳', C.DIM)}  {color(url, C.CYAN)}")
            print(f"    {color('  ' + ttl, C.DIM)}")
            rep.line(f"  [{ts}] ×{cnt} {url}")
            rep.line(f"    {ttl}")
    except sqlite3.Error as e:
        _err(f"History query: {e}")


def _browser_chrome_logins(cur, rep: Report):
    _sec("CHROME SAVED LOGINS")
    rep.section("SAVED LOGINS")
    try:
        rows = _rows(cur,
            "SELECT origin_url, username_value, date_created FROM logins")
        if not rows:
            _info("No saved logins."); return
        for url, user, dc in rows:
            ts = ForensicEngine.chrome_ts(dc)
            _hit("URL",      url, C.ORANGE)
            _hit("Username", user or "(empty)", C.WHITE)
            _hit("Created",  ts, C.DIM)
            print()
            rep.line(f"  URL: {url}  User: {user or '(empty)'}  [{ts}]")
    except sqlite3.Error as e:
        _err(f"Logins query: {e}")


def _browser_chrome_cookies(cur, rep: Report, limit: int = 50):
    _sec("CHROME COOKIES")
    rep.section("COOKIES")
    try:
        rows = _rows(cur,
            "SELECT host_key, name, path, expires_utc, is_secure "
            "FROM cookies ORDER BY host_key LIMIT ?", (limit,))
        if not rows:
            _info("No cookies."); return
        for host, name, cpath, exp, secure in rows:
            exp_s = ForensicEngine.chrome_ts(exp)
            sec_s = color("SECURE", C.GREEN) if secure else color("plain", C.DIM)
            _hit(host, f"{name}  {sec_s}  exp:{exp_s}", C.CYAN)
            rep.line(f"  {host} | {name} | {exp_s} | {'secure' if secure else 'plain'}")
    except sqlite3.Error as e:
        _err(f"Cookies query: {e}")


def _browser_chrome_downloads(cur, rep: Report, limit: int = 30):
    _sec("CHROME DOWNLOAD HISTORY")
    rep.section("DOWNLOADS")
    try:
        rows = _rows(cur,
            "SELECT target_path, tab_url, start_time, received_bytes "
            "FROM downloads ORDER BY start_time DESC LIMIT ?", (limit,))
        if not rows:
            _info("No download records."); return
        for tgt, src, ts, size in rows:
            ts_s   = ForensicEngine.chrome_ts(ts)
            size_s = f"{size:,} bytes" if size else "?"
            _hit("File",   tgt, C.WHITE)
            _hit("Source", src or "?", C.CYAN)
            _hit("Time",   ts_s, C.DIM)
            _hit("Size",   size_s, C.DIM)
            print()
            rep.line(f"  {tgt}  [{ts_s}]  {size_s}")
            rep.line(f"  src: {src}")
    except sqlite3.Error as e:
        _err(f"Downloads query: {e}")


def _browser_chrome_keywords(cur, rep: Report, limit: int = 50):
    """Chrome Omnibox keyword searches from keyword_search_terms."""
    _sec("CHROME SEARCH TERMS")
    rep.section("SEARCH TERMS")
    try:
        rows = _rows(cur,
            "SELECT k.term, u.last_visit_time FROM keyword_search_terms k JOIN urls u ON u.id = k.url_id "
            "ORDER BY u.last_visit_time DESC LIMIT ?", (limit,))
        if not rows:
            _info("No search terms found."); return
        for term, ts in rows:
            _hit(ForensicEngine.chrome_ts(ts), term, C.PINK)
            rep.line(f"  {ForensicEngine.chrome_ts(ts)} | {term}")
    except sqlite3.Error as e:
        _err(f"Search terms query: {e}")


def _browser_firefox_history(cur, rep: Report, limit: int = 50):
    _sec("FIREFOX BROWSING HISTORY")
    rep.section("FIREFOX HISTORY")
    try:
        rows = _rows(cur,
            "SELECT url, title, last_visit_date, visit_count "
            "FROM moz_places WHERE last_visit_date IS NOT NULL "
            "ORDER BY last_visit_date DESC LIMIT ?", (limit,))
        if not rows:
            _info("No Firefox history."); return
        for url, title, lvd, cnt in rows:
            ts  = ForensicEngine.firefox_ts(lvd)
            ttl = (title or "(no title)")
            print(f"  {color(f'[{ts}]', C.DIM)}  {color(f'×{cnt}', C.ORANGE)}")
            print(f"    {color('↳', C.DIM)}  {color(url, C.CYAN)}")
            print(f"    {color('  ' + ttl, C.DIM)}")
            rep.line(f"  [{ts}] ×{cnt} {url}")
            rep.line(f"    {ttl}")
    except sqlite3.Error as e:
        _err(f"Firefox history: {e}")


def _browser_firefox_cookies(cur, rep: Report, limit: int = 50):
    _sec("FIREFOX COOKIES")
    rep.section("FIREFOX COOKIES")
    try:
        rows = _rows(cur,
            "SELECT host, name, path, expiry, isSecure "
            "FROM moz_cookies ORDER BY host LIMIT ?", (limit,))
        if not rows:
            _info("No cookies.")
        _more(cur, "moz_cookies", len(rows))
        for host, name, cpath, exp, secure in rows:
            exp_s = ForensicEngine.firefox_ts(exp)
            sec_s = color("SECURE", C.GREEN) if secure else color("plain", C.DIM)
            _hit(host, f"{name}  {sec_s}  exp:{exp_s}", C.CYAN)
            rep.line(f"  {host} | {name} | {exp_s} | {'secure' if secure else 'plain'}")
    except sqlite3.Error as e:
        _err(f"Firefox cookies: {e}")


def _browser_firefox_downloads(cur, rep: Report, limit: int = 30):
    _sec("FIREFOX DOWNLOAD HISTORY")
    rep.section("FIREFOX DOWNLOADS")
    try:
        rows = _rows(cur,
            "SELECT a.content, a.dateAdded, p.url FROM moz_annos a "
            "JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id "
            "LEFT JOIN moz_places p ON p.id = a.place_id "
            "WHERE n.name IN ('downloads/destinationFileURI', 'downloads/destinationFileName') "
            "ORDER BY a.dateAdded DESC LIMIT ?", (limit,))
        if not rows:
            _info("No Firefox download records found."); return
        for fname, ts, url in rows:
            _hit(ForensicEngine.firefox_ts(ts), fname, C.WHITE)
            _hit("  from", url or "?", C.CYAN)
            rep.line(f"  [{ForensicEngine.firefox_ts(ts)}] {fname}  from {url or '?'}")
    except sqlite3.Error as e:
        _err(f"Firefox downloads: {e}")


def action_browser():
    banner()
    _sec("BROWSER ARTIFACT EXTRACTION")
    print(color(
        "  Chrome/Chromium: History · Logins · Cookies · Downloads · Search Terms\n"
        "  Firefox        : History · Cookies · Downloads\n", C.DIM))

    path = _ask_path("SQLite database path  (or 'auto' to scan default locations)")
    if path.lower() == "auto":
        _scan_browser_auto()
        return

    if not is_plain_file(path):
        _err("No such file.")
        pause(); return
    _analyse(path, "obiopsy_browser_" + Path(path).stem)

def _bookmarks(path: str, rep: Report) -> None:
    """Chrome keeps them as JSON"""
    _sec("CHROME BOOKMARKS")
    rep.section("BOOKMARKS")
    todo = list(json.loads(Path(path).read_text(encoding="utf-8")).get("roots", {}).values())
    while todo:
        node = todo.pop(0)
        if not isinstance(node, dict):
            continue
        todo = list(node.get("children", [])) + todo
        if node.get("type") == "url":
            _hit(ForensicEngine.chrome_ts(node.get("date_added")), plain(node.get("name", "")), C.WHITE)
            _hit("", plain(node.get("url", "")), C.CYAN)
            rep.line(f"[{ForensicEngine.chrome_ts(node.get('date_added'))}] {node.get('name', '')}  {node.get('url', '')}")

def _analyse(path: str, prefix: str) -> None:
    limit = _ask_int("Result limit per table", 50, 1, 9999)
    rep   = Report(f"Browser Artifacts — {path}")
    tmp_dir = tempfile.mkdtemp(prefix="obiopsy_")
    try:
        if Path(path).name == "Bookmarks":
            _bookmarks(path, rep)
        else:
            tmp_db = os.path.join(tmp_dir, "evidence.db")
            # what was visited last can still stand in the -wal file beside the database
            for suffix in ("", "-wal", "-journal"):
                if os.path.exists(path + suffix):
                    with open_evidence(path + suffix) as src, open(tmp_db + suffix, "wb") as dst:
                        shutil.copyfileobj(src, dst)
            conn = sqlite3.connect(tmp_db)
            conn.text_factory = lambda b: b.decode("utf-8", "replace")
            try:
                _tables(conn.cursor(), rep, limit)
            finally:
                conn.close()
        _offer_save(rep, prefix)
    except (OSError, sqlite3.Error, ValueError) as e:
        _err(f"Not readable as a browser database: {plain(e)}")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    pause()

def _tables(cur, rep: Report, limit: int) -> None:
    tables = {row[0] for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    print()
    _info(f"Tables found: {color(plain(', '.join(sorted(tables))), C.DIM)}")
    chrome_cookies = "cookies" in tables and "host_key" in {col[1] for col in cur.execute("PRAGMA table_info(cookies)")}
    known = [
        ("urls",        "urls" in tables, "Chrome/Chromium History", lambda: _browser_chrome_history(cur, rep, limit)),
        ("",            {"urls", "keyword_search_terms"} <= tables, "", lambda: _browser_chrome_keywords(cur, rep, limit)),
        ("downloads",   "downloads" in tables, "Chrome Downloads", lambda: _browser_chrome_downloads(cur, rep, limit)),
        ("",            "logins" in tables, "Chrome Login Data", lambda: _browser_chrome_logins(cur, rep)),
        ("cookies",     chrome_cookies, "Chrome Cookies", lambda: _browser_chrome_cookies(cur, rep, limit)),
        ("",            "moz_places" in tables, "Firefox Places", lambda: _browser_firefox_history(cur, rep, limit)),
        ("",            "moz_annos" in tables, "", lambda: _browser_firefox_downloads(cur, rep, limit)),
        ("",            "moz_cookies" in tables, "Firefox Cookies", lambda: _browser_firefox_cookies(cur, rep, limit)),
    ]
    for table, there, name, show in known:
        if not there:
            continue
        if name:
            _ok(f"Detected: {name}")
            rep.section(name)
        show()
        if table:
            _more(cur, table, limit)
    if any(there for _, there, _, _ in known):
        return
    _warn("Not a browser database that is known here.")
    if tables:
        t = sorted(tables)[0]
        _info(f"First 10 rows of '{plain(t)}':")
        rep.section(t)
        quoted = t.replace('"', '""')
        rows = _rows(cur, f'SELECT * FROM "{quoted}" LIMIT 10')
        for row in rows:
            for col, val in zip([d[0] for d in cur.description], row):
                _hit(plain(col), val)
                rep.row(col, val)
            print()

def _scan_browser_auto():
    """Auto-detect and list browser profile databases."""
    home = user_home()
    candidates: list[tuple[str, str]] = []

    config = home / ".config"
    for name, base in (("chrome", config / "google-chrome"), ("chrome-beta", config / "google-chrome-beta"), ("chromium", config / "chromium"),
                       ("edge", config / "microsoft-edge"), ("brave", config / "BraveSoftware" / "Brave-Browser"),
                       ("vivaldi", config / "vivaldi"), ("opera", config / "opera"),
                       ("chromium-snap", home / "snap" / "chromium" / "common" / "chromium"),
                       ("chrome-flatpak", home / ".var" / "app" / "com.google.Chrome" / "config" / "google-chrome"),
                       ("brave-flatpak", home / ".var" / "app" / "com.brave.Browser" / "config" / "BraveSoftware" / "Brave-Browser")):
        for profile in [base] + sorted(base.glob("Default")) + sorted(base.glob("Profile*")) + sorted(base.glob("Guest Profile")):
            for fname in ("History", "Network/Cookies", "Cookies", "Login Data", "Bookmarks"):
                fp = profile / fname
                if fp.is_file():
                    candidates.append((str(fp), f"{name}/{profile.name}/{fname}"))
    for name, base in (("Firefox", home / ".mozilla" / "firefox"), ("Firefox-snap", home / "snap" / "firefox" / "common" / ".mozilla" / "firefox"),
                       ("Firefox-flatpak", home / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox"),
                       ("LibreWolf", home / ".librewolf"), ("Tor-Browser", home / ".tor-browser")):
        for fp in sorted(base.glob("*/places.sqlite")) + sorted(base.glob("*/cookies.sqlite")):
            candidates.append((str(fp), f"{name}/{fp.parent.name}/{fp.name}"))

    if not candidates:
        _warn("No browser profiles detected automatically.")
        pause(); return

    print()
    for i, (fp, label) in enumerate(candidates, 1):
        sz = os.path.getsize(fp)
        print(f"  {color(f'[{i:2}]', C.GREEN)}  {color(plain(label).ljust(46), C.WHITE)}  "
              f"{color(f'{sz:,} B', C.DIM)}")

    print()
    choice = _ask("Select database number (or Enter to cancel)", "")
    if not choice.isdigit():
        pause(); return
    idx = int(choice) - 1
    if not (0 <= idx < len(candidates)):
        _err("Invalid selection."); pause(); return

    _analyse(candidates[idx][0], "obiopsy_browser_auto")
