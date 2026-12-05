"""ForensicEngine: identity, entropy, hashes, metadata, strings, PE/ELF."""

from __future__ import annotations

import os
import math
import stat
import struct
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

from .constants import MAGIC
from .ui import C


class ForensicEngine:

    # ── FILE IDENTITY ─────────────────────────────────────────────────────────
    @staticmethod
    def identify(data: bytes) -> str:
        for sig, desc in MAGIC:
            sig_b = sig.encode() if isinstance(sig, str) else sig
            if data[:len(sig_b)] == sig_b:
                return desc
        try:
            data[:512].decode("utf-8")
            return "UTF-8 Text / Script"
        except Exception:
            pass
        try:
            data[:512].decode("latin-1")
            return "Latin-1 Text"
        except Exception:
            pass
        return "Unknown Binary"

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
            return "Very low — likely plain text or sparse", C.GREEN
        if e < 4.5:
            return "Low — plain / structured data",          C.GREEN
        if e < 6.0:
            return "Moderate — partially compressed",        C.YELLOW
        if e < 7.2:
            return "High — packed or compressed",            C.ORANGE
        return  "Very high — encrypted / obfuscated",        C.RED

    # ── HASHES ────────────────────────────────────────────────────────────────
    @staticmethod
    def hashes(path: str, *, extra: bool = False) -> dict[str, str]:
        md5    = hashlib.md5()
        sha1   = hashlib.sha1()
        sha256 = hashlib.sha256()
        sha512 = hashlib.sha512() if extra else None
        b3     = hashlib.blake2b(digest_size=32) if extra else None
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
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
            "Created":       _ts(st.st_ctime),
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
            import pwd, grp
            result["Owner name"] = pwd.getpwuid(st.st_uid).pw_name
            result["Group name"] = grp.getgrgid(st.st_gid).gr_name
        except Exception:
            pass
        return result

    # ── CHROME TIMESTAMP ──────────────────────────────────────────────────────
    @staticmethod
    def chrome_ts(ts) -> str:
        if not ts:
            return "N/A"
        try:
            ts = int(ts)
            if ts <= 0:
                return "N/A"
            # WebKit epoch (microseconds since 1601-01-01)
            if ts > 1_000_000_000_000_000:
                epoch = 11_644_473_600_000_000
                return datetime.fromtimestamp(
                    (ts - epoch) / 1_000_000, tz=timezone.utc
                ).strftime("%Y-%m-%d %H:%M:%S UTC")
            # Milliseconds since Unix epoch
            if ts > 1_000_000_000_000:
                return datetime.fromtimestamp(
                    ts / 1000, tz=timezone.utc
                ).strftime("%Y-%m-%d %H:%M:%S UTC")
            # Seconds since Unix epoch
            return datetime.fromtimestamp(
                ts, tz=timezone.utc
            ).strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:
            return "N/A"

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
        max_count: int = 500,
        include_wide: bool = True,
    ) -> list[tuple[int, str, str]]:
        """Returns list of (offset, encoding, string)."""
        results = []
        printable = set(range(0x20, 0x7F))

        # ASCII strings
        cur, start = [], 0
        for idx, b in enumerate(data):
            if b in printable:
                if not cur:
                    start = idx
                cur.append(chr(b))
            else:
                if len(cur) >= min_len:
                    results.append((start, "ASCII", "".join(cur)))
                cur = []
        if len(cur) >= min_len:
            results.append((start, "ASCII", "".join(cur)))

        # Wide (UTF-16LE) strings
        if include_wide:
            i = 0
            while i < len(data) - 1:
                if data[i] in printable and data[i + 1] == 0:
                    start2, wchars = i, []
                    while i < len(data) - 1 and data[i] in printable and data[i+1] == 0:
                        wchars.append(chr(data[i]))
                        i += 2
                    if len(wchars) >= min_len:
                        results.append((start2, "UTF-16LE", "".join(wchars)))
                else:
                    i += 1

        results.sort(key=lambda x: x[0])
        return results[:max_count]

    # ── PE HEADER PARSER (basic) ──────────────────────────────────────────────
    @staticmethod
    def parse_pe(data: bytes) -> dict:
        info = {}
        try:
            if data[:2] != b"MZ":
                return info
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if data[e_lfanew:e_lfanew+4] != b"PE\x00\x00":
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
        except Exception as ex:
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
                0x32: "IA-64",
            }.get(e_machine, f"0x{e_machine:04X}")
        except Exception as ex:
            info["Parse error"] = str(ex)
        return info
