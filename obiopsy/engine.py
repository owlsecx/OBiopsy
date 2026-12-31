"""ForensicEngine: identity, entropy, hashes, metadata, strings, PE/ELF."""

from __future__ import annotations

import grp
import ipaddress
import os
import math
import pwd
import re
import stat
import struct
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

from .constants import CUSTOM, MAGIC, MAGIC_AT, NETWORK_PATTERNS, SEV_ORDER
from .ui import C


MAX_SCAN = 64 * 1024 * 1024               # for texts and patterns; entropy and hashes cover the whole file

def open_evidence(path: str):
    """Read only, and where the system allows it without changing the access time."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOATIME)
    except PermissionError:                 # only the owner and root may leave the time alone
        fd = os.open(path, os.O_RDONLY)
    return os.fdopen(fd, "rb")

def read_evidence(path: str, limit: int = MAX_SCAN) -> bytes:
    with open_evidence(path) as f:
        return f.read(limit)

def is_plain_file(path: str) -> bool:
    """A pipe or a device would block or never end."""
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except OSError:
        return False

def _pe_offset(data: bytes) -> int:
    if len(data) < 0x40:
        return 0
    off = struct.unpack_from("<I", data, 0x3C)[0]
    return off if data[off:off + 4] == b"PE\0\0" or off + 4 > len(data) >= 33 * 1024 else 0

def _is_text(data: bytes) -> bool:
    if b"\0" in data:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as e:
        return len(data) - e.start < 4 and e.start > 0 and e.reason == "unexpected end of data"      # cut in a letter
    return True

def _views(data: bytes) -> list[bytes]:
    """The texts in it, and those that take two bytes per letter."""
    wide = [m.group()[::2] for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data)]
    return [b"\n".join(re.findall(rb"[\t\x20-\x7e]{4,}", data)), b"\n".join(wide)]

def _is_ipv6(text: str) -> bool:
    try:
        return ipaddress.ip_address(text).version == 6 and len(text.replace(":", "")) > 3
    except ValueError:
        return False

def _utc(seconds: float) -> str:
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, OverflowError, OSError):
        return "not a valid time"

class ForensicEngine:

    # ── FILE IDENTITY ──
    @staticmethod
    def identify(data: bytes) -> str:
        """data: the first bytes, 33 KB to recognise every format."""
        if not data:
            return "Empty File"
        if data[:4] == b"\xca\xfe\xba\xbe" and len(data) >= 8:
            # the same mark: a small number of architectures, or the version of a class file
            return "Java Class File" if struct.unpack(">I", data[4:8])[0] > 40 else "macOS Mach-O Fat Binary"
        if data[:2] == b"MZ" and not _is_text(data):
            return "Windows PE Executable" if _pe_offset(data) else "DOS Executable (MZ)"
        for offset, sig, desc in MAGIC_AT:
            if data[offset:offset + len(sig)] == sig:
                return desc
        for sig, desc in MAGIC:
            # two letters like BM also begin a sentence
            if data[:len(sig)] == sig and not (len(sig) <= 3 and sig.isalnum() and _is_text(data)):
                return desc
        head = data[:8192]
        if _is_text(head):
            return "UTF-8 Text / Script"
        if b"\0" not in head and sum(b < 32 and b not in b"\t\n\r\f\x1b" or 127 <= b < 160 for b in head) * 200 < len(head):
            return "Text in an older 8-bit encoding"
        return "Unknown Binary"

    @staticmethod
    def type_of(path: str) -> str:
        return ForensicEngine.identify(read_evidence(path, 33 * 1024))

    @staticmethod
    def file_entropy(path: str) -> float:
        """Of the whole file"""
        freq: Counter = Counter()
        with open_evidence(path) as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                freq.update(chunk)
        n = sum(freq.values())
        return max(0.0, -sum((c / n) * math.log2(c / n) for c in freq.values())) if n else 0.0

    # ── PATTERNS ──
    @staticmethod
    def scan_patterns(data: bytes, patterns: list) -> list[dict]:
        """Every pattern that hits, the worst first. Texts of two bytes per letter are read too."""
        views = _views(data)
        hits = []
        for pattern, label, sev in patterns:
            rx = re.compile(pattern.encode("utf-8"))
            found = [m.group(0) for view in ([data, views[1]] if label == CUSTOM else views) for m in rx.finditer(view)]
            if found:
                hits.append({"label": label, "severity": sev, "count": len(found),
                             "matches": [m[:200].decode("latin-1") for m in dict.fromkeys(found)][:5]})
        return sorted(hits, key=lambda h: SEV_ORDER.index(h["severity"]))

    @staticmethod
    def network_artifacts(data: bytes) -> dict[str, list[str]]:
        views, out = _views(data), {}
        for key, (_label, pattern) in NETWORK_PATTERNS.items():
            rx = re.compile(pattern.encode("latin-1"))
            values = list(dict.fromkeys(m.group(0).decode("latin-1").rstrip(".,;)") for view in views for m in rx.finditer(view)))
            if key == "ipv6":
                values = [v for v in values if _is_ipv6(v)]
            out[key] = values
        return out

    # ── ENTROPY ───────────────────────────────────────────────────────────────
    @staticmethod
    def entropy(data: bytes) -> float:
        if not data:
            return 0.0
        freq = Counter(data)
        n    = len(data)
        return -sum((f / n) * math.log2(f / n) for f in freq.values())

    # ── ENTROPY LABEL ─────────────────────────────────────────────────────────
    @staticmethod
    def entropy_label(e: float) -> tuple[str, str]:
        if e < 3.0:
            return "Very low — sparse, repeated bytes",      C.GREEN
        if e < 5.4:
            return "Low — text or structured data",          C.GREEN
        if e < 6.8:
            return "Moderate — ordinary program or mixed data", C.YELLOW
        if e < 7.5:
            return "High — partly compressed or packed",     C.ORANGE
        return  "Very high — compressed or encrypted",       C.RED

    # ── HASHES ────────────────────────────────────────────────────────────────
    @staticmethod
    def hashes(path: str, *, extra: bool = False) -> dict[str, str]:
        md5    = hashlib.md5()
        sha1   = hashlib.sha1()
        sha256 = hashlib.sha256()
        sha512 = hashlib.sha512() if extra else None
        b3     = hashlib.blake2b(digest_size=32) if extra else None
        with open_evidence(path) as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                md5.update(chunk);    sha1.update(chunk);   sha256.update(chunk)
                if sha512: sha512.update(chunk)
                if b3:     b3.update(chunk)
        result = {
            "MD5":    md5.hexdigest(),
            "SHA1":   sha1.hexdigest(),
            "SHA256": sha256.hexdigest(),
        }
        if extra:
            result["SHA512"]  = sha512.hexdigest()
            result["BLAKE2b"] = b3.hexdigest()
        return result

    # ── SSDEEP-LIKE FUZZY HASH (simple rolling hash — no library needed) ──────
    @staticmethod
    def rolling_hash_fingerprint(data: bytes, chunk: int = 4096) -> str:
        """Simple block-hash fingerprint for similarity comparison."""
        parts = []
        for i in range(0, len(data), chunk):
            h = hashlib.md5(data[i:i + chunk]).hexdigest()[:8]
            parts.append(h)
        return ":".join(parts[:16])  # first 16 blocks

    # ── FILE METADATA ─────────────────────────────────────────────────────────
    @staticmethod
    def metadata(path: str) -> dict[str, str]:
        st   = os.stat(path)
        size = st.st_size

        def _sz(n: float) -> str:
            for unit in ("B", "KB", "MB", "GB", "TB"):
                if n < 1024:
                    return f"{n:.2f} {unit}"
                n /= 1024
            return f"{n:.2f} PB"

        def _ts(t: float) -> str:
            return datetime.fromtimestamp(t, tz=timezone.utc)\
                           .strftime("%Y-%m-%d %H:%M:%S UTC")

        perms = stat.filemode(st.st_mode)
        result = {
            "Full path":     str(Path(path).resolve()),
            "File name":     Path(path).name,
            "Extension":     Path(path).suffix or "(none)",
            "Size":          f"{size:,} bytes  ({_sz(float(size))})",
            "Inode changed": _ts(st.st_ctime),
            "Modified":      _ts(st.st_mtime),
            "Accessed":      _ts(st.st_atime),
            "Permissions":   perms,
            "Owner UID":     str(st.st_uid),
            "Owner GID":     str(st.st_gid),
            "Inode":         str(st.st_ino),
            "Hard links":    str(st.st_nlink),
            "Device":        str(st.st_dev),
        }
        # Try to get owner name
        try:
            result["Owner name"] = pwd.getpwuid(st.st_uid).pw_name
            result["Group name"] = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            pass
        return result

    # ── BROWSER TIMESTAMPS ──
    @staticmethod
    def chrome_ts(ts) -> str:
        """Microseconds since 1601-01-01"""
        return _utc(int(ts) / 1_000_000 - 11_644_473_600) if ts else "N/A"

    @staticmethod
    def firefox_ts(ts) -> str:
        """Since 1970: visits in microseconds, cookies in seconds or, in new versions, milliseconds"""
        if not ts:
            return "N/A"
        ts = int(ts)
        return _utc(ts / (1_000_000 if ts > 100_000_000_000_000 else 1000 if ts > 100_000_000_000 else 1))

    # ── HEX DUMP ──────────────────────────────────────────────────────────────
    @staticmethod
    def hexdump(data: bytes, width: int = 16) -> list[str]:
        lines = []
        for i in range(0, len(data), width):
            chunk   = data[i:i + width]
            hex_str = " ".join(f"{b:02X}" for b in chunk)
            asc_str = "".join(
                chr(b) if 0x20 <= b < 0x7F else "." for b in chunk
            )
            lines.append(f"  {i:08X}  {hex_str:<{width*3}}  {asc_str}")
        return lines

    # ── STRINGS EXTRACTOR ─────────────────────────────────────────────────────
    @staticmethod
    def extract_strings(
        data: bytes,
        min_len: int = 6,
        max_count: int = 0,
        include_wide: bool = True,
    ) -> list[tuple[int, str, str]]:
        """Returns list of (offset, encoding, string)."""
        results = [(m.start(), "ASCII", m.group().decode("ascii")) for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data)]
        if include_wide:
            results += [(m.start(), "UTF-16LE", m.group()[::2].decode("ascii"))
                        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data)]
        results.sort(key=lambda x: x[0])
        return results[:max_count] if max_count else results

    # ── PE HEADER PARSER (basic) ──────────────────────────────────────────────
    @staticmethod
    def parse_pe(data: bytes) -> dict:
        info = {}
        try:
            if data[:2] != b"MZ":
                return info
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if data[e_lfanew:e_lfanew+4] != b"PE\x00\x00":
                info["Note"] = "DOS program without a PE header"
                return info
            off   = e_lfanew + 4
            machine = struct.unpack_from("<H", data, off)[0]
            machine_map = {
                0x014C: "x86 (i386)",  0x8664: "x86-64 (AMD64)",
                0xAA64: "ARM64",       0x01C0: "ARM",
                0x0200: "IA-64",
            }
            info["Machine"]        = machine_map.get(machine, f"0x{machine:04X}")
            info["Num sections"]   = str(struct.unpack_from("<H", data, off+2)[0])
            ts                     = struct.unpack_from("<I", data, off+4)[0]
            info["Compile time"]   = datetime.fromtimestamp(
                ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") \
                if ts > 0 else "N/A"
            characteristics        = struct.unpack_from("<H", data, off+18)[0]
            flags = []
            if characteristics & 0x0002: flags.append("Executable")
            if characteristics & 0x2000: flags.append("DLL")
            if characteristics & 0x0020: flags.append("Large address aware")
            info["Characteristics"] = ", ".join(flags) or f"0x{characteristics:04X}"

            # Optional header (Subsystem is at +68 for both PE32 and PE32+)
            opt_off  = off + 20
            magic    = struct.unpack_from("<H", data, opt_off)[0]
            is_pe32p = magic == 0x020B
            info["PE type"] = "PE32+" if is_pe32p else "PE32"
            if opt_off + 70 <= len(data):
                info["Entry point"] = f"0x{struct.unpack_from('<I', data, opt_off + 16)[0]:X}"
                if is_pe32p and opt_off + 32 <= len(data):
                    info["Image base"] = f"0x{struct.unpack_from('<Q', data, opt_off + 24)[0]:X}"
                elif opt_off + 32 <= len(data):
                    info["Image base"] = f"0x{struct.unpack_from('<I', data, opt_off + 28)[0]:X}"
                subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
                sub_map = {1: "Native", 2: "GUI", 3: "Console",
                           9: "EFI Application", 10: "EFI Boot Driver",
                           11: "EFI Runtime Driver", 14: "Xbox"}
                info["Subsystem"] = sub_map.get(subsystem, str(subsystem))
        except (struct.error, IndexError, ValueError, OverflowError, OSError) as ex:
            info["Parse error"] = str(ex)
        return info

    # ── ELF HEADER PARSER (basic) ─────────────────────────────────────────────
    @staticmethod
    def parse_elf(data: bytes) -> dict:
        info = {}
        try:
            if data[:4] != b"\x7fELF":
                return info
            ei_class  = data[4]
            ei_data   = data[5]
            ei_osabi  = data[7]
            e_type    = struct.unpack_from("<H" if ei_data == 1 else ">H",
                                           data, 16)[0]
            e_machine = struct.unpack_from("<H" if ei_data == 1 else ">H",
                                           data, 18)[0]
            info["Class"]      = {1: "ELF32", 2: "ELF64"}.get(ei_class, str(ei_class))
            info["Endian"]     = {1: "Little-Endian", 2: "Big-Endian"}.get(ei_data, "?")
            info["OS/ABI"]     = {0: "System V", 3: "Linux", 6: "Solaris",
                                   9: "FreeBSD"}.get(ei_osabi, f"0x{ei_osabi:02X}")
            info["Type"]       = {1: "Relocatable", 2: "Executable",
                                   3: "Shared Object", 4: "Core Dump"
                                   }.get(e_type, f"0x{e_type:04X}")
            info["Machine"]    = {
                0x03: "x86",        0x3E: "x86-64",
                0x28: "ARM",        0xB7: "ARM64 (AArch64)",
                0x08: "MIPS",       0x16: "PowerPC",
                0x32: "IA-64",      0xF3: "RISC-V",
                0x15: "PowerPC64",  0x2A: "SuperH",
            }.get(e_machine, f"0x{e_machine:04X}")
            end, wide = "<" if ei_data == 1 else ">", ei_class == 2
            info["Entry point"]  = f"0x{struct.unpack_from(end + ('Q' if wide else 'I'), data, 24)[0]:X}"
            info["Num segments"] = str(struct.unpack_from(end + "H", data, 56 if wide else 44)[0])
            info["Num sections"] = str(struct.unpack_from(end + "H", data, 60 if wide else 48)[0])
        except (struct.error, IndexError, ValueError, OverflowError, OSError) as ex:
            info["Parse error"] = str(ex)
        return info
