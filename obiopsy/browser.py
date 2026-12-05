"""Chrome/Edge/Brave/Firefox artifact extraction."""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import tempfile
import traceback
from pathlib import Path
from datetime import datetime, timezone

from .engine import ForensicEngine
from .report import Report, _offer_save
from .ui import C, _ask, _ask_int, _ask_path, _err, _hit, _info, _ok, _sec, _warn, banner, color, pause


def _browser_chrome_history(cur, rep: Report, limit: int = 50):
    _sec("CHROME BROWSING HISTORY")
    rep.section("BROWSING HISTORY")
    try:
        cur.execute(
            "SELECT url, title, last_visit_time, visit_count "
            "FROM urls ORDER BY last_visit_time DESC LIMIT ?", (limit,))
        rows = cur.fetchall()
        if not rows:
            _info("No history records found."); return
        for url, title, lvt, cnt in rows:
            ts  = ForensicEngine.chrome_ts(lvt)
            ttl = (str(title)[:60] if title else "(no title)")
            print(f"  {color(f'[{ts}]', C.DIM)}  {color(f'×{cnt}', C.ORANGE)}")
            print(f"    {color('↳', C.DIM)}  {color(url[:110], C.CYAN)}")
            print(f"    {color('  ' + ttl, C.DIM)}")
            rep.line(f"  [{ts}] ×{cnt} {url}")
            rep.line(f"    {ttl}")
    except Exception as e:
        _err(f"History query: {e}")


def _browser_chrome_logins(cur, rep: Report):
    _sec("CHROME SAVED LOGINS")
    rep.section("SAVED LOGINS")
    try:
        cur.execute(
            "SELECT origin_url, username_value, date_created FROM logins")
        rows = cur.fetchall()
        if not rows:
            _info("No saved logins."); return
        for url, user, dc in rows:
            ts = ForensicEngine.chrome_ts(dc)
            _hit("URL",      url[:80], C.ORANGE)
            _hit("Username", user or "(empty)", C.WHITE)
            _hit("Created",  ts, C.DIM)
            print()
            rep.line(f"  URL: {url}  User: {user or '(empty)'}  [{ts}]")
    except Exception as e:
        _err(f"Logins query: {e}")


def _browser_chrome_cookies(cur, rep: Report, limit: int = 50):
    _sec("CHROME COOKIES")
    rep.section("COOKIES")
    try:
        cur.execute(
            "SELECT host_key, name, path, expires_utc, is_secure "
            "FROM cookies ORDER BY host_key LIMIT ?", (limit,))
        rows = cur.fetchall()
        if not rows:
            _info("No cookies."); return
        for host, name, cpath, exp, secure in rows:
            exp_s = ForensicEngine.chrome_ts(exp)
            sec_s = color("SECURE", C.GREEN) if secure else color("plain", C.DIM)
            _hit(host[:40], f"{name}  {sec_s}  exp:{exp_s}", C.CYAN)
            rep.line(f"  {host} | {name} | {exp_s} | {'secure' if secure else 'plain'}")
    except Exception as e:
        _err(f"Cookies query: {e}")


def _browser_chrome_downloads(cur, rep: Report, limit: int = 30):
    _sec("CHROME DOWNLOAD HISTORY")
    rep.section("DOWNLOADS")
    try:
        cur.execute(
            "SELECT target_path, tab_url, start_time, received_bytes "
            "FROM downloads ORDER BY start_time DESC LIMIT ?", (limit,))
        rows = cur.fetchall()
        if not rows:
            _info("No download records."); return
        for tgt, src, ts, size in rows:
            ts_s   = ForensicEngine.chrome_ts(ts)
            size_s = f"{size:,} bytes" if size else "?"
            _hit("File",   tgt[:80], C.WHITE)
            _hit("Source", (src or "?")[:80], C.CYAN)
            _hit("Time",   ts_s, C.DIM)
            _hit("Size",   size_s, C.DIM)
            print()
            rep.line(f"  {tgt}  [{ts_s}]  {size_s}")
            rep.line(f"  src: {src}")
    except Exception as e:
        _err(f"Downloads query: {e}")


def _browser_chrome_keywords(cur, rep: Report):
    """Chrome Omnibox keyword searches from keyword_search_terms."""
    _sec("CHROME SEARCH TERMS")
    rep.section("SEARCH TERMS")
    try:
        cur.execute(
            "SELECT term, last_visit_time FROM keyword_search_terms "
            "ORDER BY last_visit_time DESC LIMIT 50")
        rows = cur.fetchall()
        if not rows:
            _info("No search terms found."); return
        for term, ts in rows:
            _hit(ForensicEngine.chrome_ts(ts), term, C.PINK)
            rep.line(f"  {ForensicEngine.chrome_ts(ts)} | {term}")
    except Exception:
        pass   # Table may not exist in older profiles


def _browser_firefox_history(cur, rep: Report, limit: int = 50):
    _sec("FIREFOX BROWSING HISTORY")
    rep.section("FIREFOX HISTORY")
    try:
        cur.execute(
            "SELECT url, title, last_visit_date, visit_count "
            "FROM moz_places WHERE last_visit_date IS NOT NULL "
            "ORDER BY last_visit_date DESC LIMIT ?", (limit,))
        rows = cur.fetchall()
        if not rows:
            _info("No Firefox history."); return
        for url, title, lvd, cnt in rows:
            ts  = ForensicEngine.chrome_ts(lvd)
            ttl = (str(title)[:60] if title else "(no title)")
            print(f"  {color(f'[{ts}]', C.DIM)}  {color(f'×{cnt}', C.ORANGE)}")
            print(f"    {color('↳', C.DIM)}  {color(url[:110], C.CYAN)}")
            print(f"    {color('  ' + ttl, C.DIM)}")
            rep.line(f"  [{ts}] ×{cnt} {url}")
    except Exception as e:
        _err(f"Firefox history: {e}")


def _browser_firefox_cookies(cur, rep: Report, limit: int = 50):
    _sec("FIREFOX COOKIES")
    rep.section("FIREFOX COOKIES")
    try:
        cur.execute(
            "SELECT host, name, path, expiry, isSecure "
            "FROM moz_cookies LIMIT ?", (limit,))
        for host, name, cpath, exp, secure in cur.fetchall():
            exp_s = (datetime.fromtimestamp(exp, tz=timezone.utc)
                     .strftime("%Y-%m-%d %H:%M UTC") if exp else "N/A")
            sec_s = color("SECURE", C.GREEN) if secure else color("plain", C.DIM)
            _hit(host[:40], f"{name}  {sec_s}  exp:{exp_s}", C.CYAN)
            rep.line(f"  {host} | {name} | {'secure' if secure else 'plain'}")
    except Exception as e:
        _err(f"Firefox cookies: {e}")


def _browser_firefox_downloads(cur, rep: Report):
    _sec("FIREFOX DOWNLOAD HISTORY")
    rep.section("FIREFOX DOWNLOADS")
    try:
        cur.execute(
            "SELECT content, dateAdded FROM moz_annos "
            "WHERE anno_attribute_id = ("
            "  SELECT id FROM moz_anno_attributes WHERE name='downloads/destinationFileName'"
            ") ORDER BY dateAdded DESC LIMIT 30")
        rows = cur.fetchall()
        if not rows:
            _info("No Firefox download records found."); return
        for fname, ts in rows:
            _hit(ForensicEngine.chrome_ts(ts), fname, C.WHITE)
            rep.line(f"  [{ForensicEngine.chrome_ts(ts)}] {fname}")
    except Exception as e:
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

    if not path or not os.path.exists(path):
        _err("File not found.")
        pause(); return

    limit = _ask_int("Result limit per table", 50, 1, 9999)

    tmp_dir = tempfile.mkdtemp(prefix="obiopsy_")
    tmp_db  = os.path.join(tmp_dir, "evidence.db")
    try:
        shutil.copy2(path, tmp_db)
        conn = sqlite3.connect(f"file:{tmp_db}?mode=ro", uri=True)
        cur  = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {t[0] for t in cur.fetchall()}
        rep    = Report(f"Browser Artifacts — {Path(path).name}")

        print()
        _info(f"Tables found: {color(', '.join(sorted(tables)), C.DIM)}")
        print()

        dispatched = False

        if "urls" in tables:
            _ok("Detected: Chrome / Chromium History DB")
            rep.line("Type: Chrome/Chromium History")
            _browser_chrome_history(cur, rep, limit)
            _browser_chrome_keywords(cur, rep)
            dispatched = True

        if "logins" in tables:
            _ok("Detected: Chrome Login Data DB")
            rep.line("Type: Chrome Login Data")
            _browser_chrome_logins(cur, rep)
            dispatched = True

        if "cookies" in tables and "host_key" in {
            col[1] for col in cur.execute("PRAGMA table_info(cookies)")
        }:
            _ok("Detected: Chrome Cookies DB")
            rep.line("Type: Chrome Cookies")
            _browser_chrome_cookies(cur, rep, limit)
            dispatched = True

        if "downloads" in tables:
            _ok("Detected: Chrome Downloads table")
            rep.line("Type: Chrome Downloads")
            _browser_chrome_downloads(cur, rep, limit)
            dispatched = True

        if "moz_places" in tables:
            _ok("Detected: Firefox Places DB")
            rep.line("Type: Firefox Places")
            _browser_firefox_history(cur, rep, limit)
            if "moz_cookies" in tables:
                _browser_firefox_cookies(cur, rep, limit)
            _browser_firefox_downloads(cur, rep)
            dispatched = True

        elif "moz_cookies" in tables:
            _ok("Detected: Firefox Cookies DB")
            rep.line("Type: Firefox Cookies")
            _browser_firefox_cookies(cur, rep, limit)
            dispatched = True

        if not dispatched:
            _warn("Unknown SQLite schema.")
            _info(f"Tables: {', '.join(sorted(tables))}")
            if tables:
                t = sorted(tables)[0]
                _info(f"Attempting dump of first 10 rows from '{t}' …")
                try:
                    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", t):
                        raise ValueError("unsafe table name")
                    cur.execute(f'SELECT * FROM "{t}" LIMIT 10')
                    cols = [d[0] for d in cur.description]
                    for row in cur.fetchall():
                        for col, val in zip(cols, row):
                            _hit(col, str(val)[:90])
                        print()
                except Exception as e:
                    _err(str(e))

        conn.close()
        _offer_save(rep, f"obiopsy_browser_{Path(path).stem}")

    except Exception as e:
        _err(f"Analysis error: {e}")
        _err(traceback.format_exc())
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    pause()


def _scan_browser_auto():
    """Auto-detect and list browser profile databases."""
    home = Path.home()
    candidates: list[tuple[str, str]] = []

    chrome_base_dirs = [
        home / ".config" / "google-chrome",
        home / ".config" / "chromium",
        home / ".config" / "microsoft-edge",
        home / ".config" / "brave-browser",
        home / "Library" / "Application Support" / "Google" / "Chrome",
        home / "Library" / "Application Support" / "Microsoft Edge",
        home / "Library" / "Application Support" / "BraveSoftware" / "Brave-Browser",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "User Data",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "Edge" / "User Data",
        Path(os.environ.get("LOCALAPPDATA", "")) / "BraveSoftware" / "Brave-Browser" / "User Data",
    ]
    chrome_files = ["History", "Cookies", "Login Data", "Bookmarks"]

    for base in chrome_base_dirs:
        if base.exists():
            for profile_dir in base.glob("Profile*"):
                for fname in chrome_files:
                    fp = profile_dir / fname
                    if fp.exists():
                        bname = base.name.replace("google-", "").replace("-browser", "")
                        candidates.append((str(fp), f"{bname}/{profile_dir.name}/{fname}"))
            default = base / "Default"
            for fname in chrome_files:
                fp = default / fname
                if fp.exists():
                    bname = base.name.replace("google-", "").replace("-browser", "")
                    candidates.append((str(fp), f"{bname}/Default/{fname}"))

    ff_bases = [
        home / ".mozilla" / "firefox",
        home / "Library" / "Application Support" / "Firefox" / "Profiles",
    ]
    for base in ff_bases:
        if base.exists():
            for profile_dir in base.iterdir():
                for fname in ["places.sqlite", "cookies.sqlite"]:
                    fp = profile_dir / fname
                    if fp.exists():
                        candidates.append((str(fp), f"Firefox/{profile_dir.name}/{fname}"))

    if not candidates:
        _warn("No browser profiles detected automatically.")
        pause(); return

    print()
    for i, (fp, label) in enumerate(candidates, 1):
        sz = os.path.getsize(fp)
        print(f"  {color(f'[{i:2}]', C.GREEN)}  {color(label, C.WHITE):<50}  "
              f"{color(f'{sz:,} B', C.DIM)}")

    print()
    choice = _ask("Select database number (or Enter to cancel)", "")
    if not choice.isdigit():
        return
    idx = int(choice) - 1
    if not (0 <= idx < len(candidates)):
        _err("Invalid selection."); return

    # Re-use action_browser with the chosen path
    path = candidates[idx][0]
    limit = _ask_int("Result limit per table", 50, 1, 9999)
    tmp_dir = tempfile.mkdtemp(prefix="obiopsy_")
    tmp_db  = os.path.join(tmp_dir, "evidence.db")
    try:
        shutil.copy2(path, tmp_db)
        conn = sqlite3.connect(f"file:{tmp_db}?mode=ro", uri=True)
        cur  = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {t[0] for t in cur.fetchall()}
        rep    = Report(f"Browser Auto-Scan — {Path(path).name}")
        if "urls"       in tables: _browser_chrome_history(cur, rep, limit)
        if "logins"     in tables: _browser_chrome_logins(cur, rep)
        if "cookies"    in tables: _browser_chrome_cookies(cur, rep, limit)
        if "downloads"  in tables: _browser_chrome_downloads(cur, rep, limit)
        if "moz_places" in tables: _browser_firefox_history(cur, rep, limit)
        if "moz_cookies" in tables: _browser_firefox_cookies(cur, rep, limit)
        conn.close()
        _offer_save(rep, f"obiopsy_browser_auto")
    except Exception as e:
        _err(str(e))
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    pause()
