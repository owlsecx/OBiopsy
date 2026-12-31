"""Magic-byte signatures, YARA-style patterns and severity colours."""

from __future__ import annotations

from pathlib import Path

from .ui import C


REPORT_DIR = Path("obiopsy_reports")


# also at a place of their own: (offset, signature, description)
MAGIC_AT: list = [
    (257, b"ustar",                   "TAR Archive"),
    (512, b"EFI PART",                "Disk Image with GPT Partition Table"),
    (4,   b"ftyp",                    "ISO Base Media File (MP4/MOV/HEIC)"),
    (32769, b"CD001",                 "ISO 9660 Disc Image"),
    (1080, b"\x53\xef",               "ext2/3/4 File System Image"),
]

# compressed by nature: high entropy says nothing about them
COMPRESSED = ("ZIP", "RAR", "GZIP", "BZIP2", "XZ", "7-Zip", "LZW", "Cabinet", "LZ4", "Zstandard", "JPEG", "PNG",
              "GIF", "WebP", "ISO Base Media", "MP3", "OGG", "FLAC", "ASF", "Flash Video", "Matroska", "Web Open Font",
              "PDF", "Debian Package", "RPM", "SquashFS", "MPEG", "LUKS")

MAGIC: list = [
    # ── Executables ──
    (b"\x7fELF",                    "Linux ELF Executable"),
    (b"MZ",                          "Windows PE Executable"),
    (b"\xfe\xed\xfa\xce",            "macOS Mach-O 32-bit BE"),
    (b"\xce\xfa\xed\xfe",            "macOS Mach-O 32-bit LE"),
    (b"\xfe\xed\xfa\xcf",            "macOS Mach-O 64-bit BE"),
    (b"\xcf\xfa\xed\xfe",            "macOS Mach-O 64-bit LE"),
    (b"#!/",                          "Script with Shebang"),
    (b"#!",                           "Script (generic shebang)"),
    # ── Archives ──
    (b"PK\x03\x04",                  "ZIP / Office Open XML (DOCX/XLSX/…)"),
    (b"PK\x05\x06",                  "ZIP (empty)"),
    (b"Rar!\x1a\x07\x01\x00",        "RAR v5 Archive"),
    (b"Rar!\x1a\x07\x00",            "RAR v4 Archive"),
    (b"\x1f\x8b",                     "GZIP Compressed"),
    (b"BZh",                          "BZIP2 Compressed"),
    (b"\xfd7zXZ\x00",                "XZ Compressed"),
    (b"7z\xbc\xaf'\x1c",             "7-Zip Archive"),
    (b"\x1f\x9d",                     "LZW / UNIX compress"),
    (b"MSCF",                         "Microsoft Cabinet (.cab)"),
    (b"!<arch>\ndebian",             "Debian Package"),
    (b"!<arch>\n",                   "AR Archive / Static Library"),
    (b"\xed\xab\xee\xdb",            "RPM Package"),
    (b"hsqs",                         "SquashFS Image"),
    (b"\x04\x22\x4d\x18",            "LZ4 Frame"),
    (b"\x28\xb5\x2f\xfd",            "Zstandard (ZSTD)"),
    # ── Documents ──
    (b"%PDF",                         "PDF Document"),
    (b"%!PS",                         "PostScript Document"),
    (b"\xd0\xcf\x11\xe0",            "MS Office 97-2003 (OLE2 / DOC/XLS/PPT)"),
    (b"{\x5crtf",                     "Rich Text Format (RTF)"),
    (b"<?xml",                        "XML Document"),
    (b"<html",                        "HTML Document"),
    (b"<!DOCTYPE",                    "HTML Document (DOCTYPE)"),
    (b"\xef\xbb\xbf",                "UTF-8 BOM Text"),
    (b"\xff\xfe",                     "UTF-16 LE Text"),
    (b"\xfe\xff",                     "UTF-16 BE Text"),
    # ── Images ──
    (b"\xff\xd8\xff",                 "JPEG Image"),
    (b"\x89PNG\r\n\x1a\n",           "PNG Image"),
    (b"GIF87a",                       "GIF Image (87a)"),
    (b"GIF89a",                       "GIF Image (89a)"),
    (b"BM",                           "BMP Image"),
    (b"II*\x00",                      "TIFF Image (Little-Endian)"),
    (b"MM\x00*",                      "TIFF Image (Big-Endian)"),
    (b"\x00\x00\x01\x00",            "Windows ICO Icon"),
    (b"8BPS",                         "Adobe Photoshop PSD"),
    (b"RIFF",                         "RIFF Container (WAV/AVI/WebP)"),
    (b"\x00\x00\x00\x0cjP  ",         "JPEG 2000 Image"),
    (b"gimp xcf",                     "GIMP Image (XCF)"),
    # ── Media ──
    (b"ID3",                          "MP3 Audio (ID3 Tag)"),
    (b"\xff\xfb",                     "MP3 Audio Frame"),
    (b"\xff\xf3",                     "MP3 Audio Frame (CBR)"),
    (b"\xff\xf2",                     "MP3 Audio Frame (CBR)"),
    (b"OggS",                         "OGG Container (Ogg Vorbis/Opus/Theora)"),
    (b"fLaC",                         "FLAC Lossless Audio"),
    (b".snd",                         "AU Audio"),
    (b"FORM",                         "AIFF Audio (IFF)"),
    (b"\x30\x26\xb2\x75\x8e\x66",    "ASF/WMV/WMA (Microsoft)"),
    (b"FLV\x01",                      "Flash Video (FLV)"),
    (b"\x1a\x45\xdf\xa3",            "Matroska / WebM (MKV)"),
    # ── Databases / Keys / Certs ──
    (b"SQLite format 3",              "SQLite 3 Database"),
    (b"-----BEGIN",                   "PEM Certificate or Key"),
    (b"\x30\x82",                     "DER Encoded Certificate"),
    # ── Disk images / boot sectors ──
    (b"\xeb\x3c\x90",                "FAT Boot Sector"),
    (b"\xeb\x52\x90",                "NTFS Boot Sector"),
    # ── Virtual Machines ──
    (b"KDMV",                         "VMware Disk Image (VMDK)"),
    (b"# Disk DescriptorFile",        "VMware Disk Image descriptor (VMDK)"),
    (b"QFI\xfb",                      "QEMU Disk Image (QCOW)"),
    (b"conectix",                     "VHD Virtual Disk"),
    (b"vhdxfile",                     "VHDX Virtual Disk"),
    # ── Fonts ──
    (b"\x00\x01\x00\x00",            "TrueType Font (TTF)"),
    (b"OTTO",                         "OpenType Font (OTF)"),
    (b"wOFF",                         "Web Open Font (WOFF)"),
    (b"wOF2",                         "Web Open Font (WOFF2)"),
    # ── Java / .NET ──
    (b"BSJB",                         ".NET Assembly (CLR)"),
    # ── Misc ──
    (b"\x1b\x4c\x75\x61",            "Lua Bytecode"),
    (b"\x00asm",                     "WebAssembly Module"),
    (b"regf",                         "Windows Registry Hive"),
    (b"ElfFile\x00",                 "Windows Event Log (EVTX)"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows Shortcut (LNK)"),
    (b"PAGEDU64",                     "Windows Crash Dump (64-bit)"),
    (b"MDMP",                         "Windows Minidump"),
    (b"\xd4\xc3\xb2\xa1",            "PCAP Network Capture"),
    (b"\x0a\x0d\x0d\x0a",            "PCAPNG Network Capture"),
    (b"LUKS\xba\xbe",                "LUKS Encrypted Volume"),
    (b"\x00\x00\x01\xb3",            "MPEG-1 / MPEG-2 Video"),
    (b"\x00\x00\x01\xba",            "MPEG Program Stream"),
]


_TLD = (r"(?:com|net|org|info|biz|io|co|me|tv|xyz|top|site|online|club|shop|onion|ru|su|cn|ir|kp|de|fr|uk|nl|it|es|eu|us|ca|br|in|jp|kr|"
        r"tr|ua|by|kz|vn|pw|cc|ws|tk|ml|ga|cf|gq|gov|edu|mil|dev|app|cloud|tech|live|icu|link|click)")

_QUAD = r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w]|\.\d)"

IPV4 = r"(?<![\w.])" + _QUAD

HOSTNAME = r"(?i)(?<![\w.@-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+" + _TLD + r"(?![\w(]|\.\w|-)"

SUSPICIOUS_PATTERNS: list[tuple[str, str, str]] = [
    # (regex_pattern, label, severity)
    (r"(?i)(CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|NtUnmapViewOfSection|QueueUserAPC)",
     "Process Injection API",   "HIGH"),
    (r"(?i)(RegSetValueEx|SOFTWARE\\{1,2}Microsoft\\{1,2}Windows\\{1,2}CurrentVersion\\{1,2}Run\w*)",
     "Registry Persistence",    "HIGH"),
    (r"(?i)(?<!\w)(cmd\.exe|powershell(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?|regsvr32(?:\.exe)?)(?!\w)",
     "LOLBin Reference",        "MEDIUM"),
    (r"(?i)(frombase64string|b64decode\s*\(|base64\s+(?:-d|--decode)\b|base64_decode\s*\()",
     "Base64 Decoding",         "MEDIUM"),
    (r"(?i)(?<![\w.])(eval|exec)\s*\(\s*(?:base64|gzinflate|str_rot13|atob|unescape|compile|\$_(?:GET|POST|REQUEST|COOKIE)|b64decode|__import__|zlib)",
     "Decoded or Foreign Text is Run", "HIGH"),
    (r"(?i)\b(?:wget|curl)\s[^\n|;]{0,200}https?://[^\s|;]+\s*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
     "Download piped into a Shell", "HIGH"),
    (r"(?i)\b(?:wget|curl)\s+(?:-\S+\s+)*['\"]?https?://\S+",
     "Download Command",        "MEDIUM"),
    (r"https?://(?!127\.|0\.0\.0\.0)" + _QUAD,
     "Hardcoded IP URL",        "HIGH"),
    (r"(?i)(your (?:personal )?files (?:have been|are|were) (?:\w+ )?(?:encrypted|locked)|(?:decrypt|recover|restore) (?:all )?your files"
     r"|\b(?:pay|send)\b[^\n]{0,40}\d[\d.,]*\s*(?:bitcoins?|btc|monero|xmr)\b"
     r"|vssadmin(?:\.exe)? delete shadows|wbadmin delete catalog)",
     "Ransomware Text or Command", "CRITICAL"),
    (r"(?i)(mimikatz|sekurlsa::|lsadump::|(?<!\w)wce\.exe|fgdump|pwdump\d?\.exe)",
     "Credential Dumping Tool", "CRITICAL"),
    (r"(?i)(/dev/tcp/[\w.]+/\d+|\b(?:nc|ncat|netcat)(?:\.exe)?\s+(?:-\w+\s+)*-\w*e\w*\s+\S+|\bsocat\b[^\n]{0,80}\bexec:|(?<!\w)nc\.exe(?!\w))",
     "Netcat / Reverse Shell",  "HIGH"),
    (r"/etc/shadow\b|/proc/(?:self|\d+)/mem\b",
     "Linux Sensitive Path",    "MEDIUM"),
    (r"(?i)\bUNION\s+(?:ALL\s+)?SELECT\b|\bDROP\s+TABLE\b|'\s*OR\s+'?1'?\s*=\s*'?1",
     "SQL Statement",           "LOW"),
    (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s*[A-Za-z0-9+/]",
     "Private Key",             "HIGH"),
    (IPV4,
     "IP Address",              "INFO"),
    (HOSTNAME,
     "Hostname / Domain",       "INFO"),
]

CUSTOM = "Custom Pattern"                  # a pattern of the user may look for any bytes

NETWORK_PATTERNS: dict[str, tuple[str, str]] = {
    "url":      ("HTTP/HTTPS URLs", r"(?i)https?://[^\s'\"<>\x00-\x1f\x7f-\xff]{3,2000}"),
    "ftp":      ("FTP URLs", r"(?i)ftps?://[^\s'\"<>\x00-\x1f\x7f-\xff]{3,2000}"),
    "ipv4":     ("IPv4 addresses", IPV4),
    "ipv6":     ("IPv6 addresses", r"(?<![\w:.])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?![\w:])"),
    "email":    ("Email addresses", r"(?i)(?<![\w.])[a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9-]+\.)+" + _TLD + r"(?![\w-])"),
    "hostname": ("Hostnames / Domains", HOSTNAME),
    "unc":      ("Windows UNC paths", r"\\\\[a-zA-Z0-9._-]+\\[^\s'\"\x00-\x1f\x7f-\xff]{1,200}"),
    "path":     ("Unix paths", r"(?<![\w/:.])/(?:[a-zA-Z0-9._-]+/){1,}[a-zA-Z0-9._-]*"),
    "registry": ("Registry keys", r"HKEY_[A-Z_]+(?:\\[A-Za-z0-9_ ]+){1,}"),
    "mac":      ("MAC addresses", r"(?<![\w:-])(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}(?![\w:-])|(?<![\w:-])(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}(?![\w:-])"),
    "bitcoin":  ("Bitcoin addresses", r"(?<!\w)(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[02-9ac-hj-np-z]{11,71})(?!\w)"),
}

SEV_COLOR = {
    "CRITICAL": C.RED + C.BOLD,
    "HIGH":     C.RED,
    "MEDIUM":   C.ORANGE,
    "LOW":      C.YELLOW,
    "INFO":     C.CYAN,
}

SEV_ORDER = list(SEV_COLOR)
