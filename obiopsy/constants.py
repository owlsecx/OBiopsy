"""Magic-byte signatures, YARA-style patterns and severity colours."""

from __future__ import annotations

from pathlib import Path

from .ui import C


REPORT_DIR = Path("obiopsy_reports")


MAGIC: list = [
    # ── Executables ──
    (b"\x7fELF",                    "Linux ELF Executable"),
    (b"MZ",                          "Windows PE Executable"),
    (b"\xca\xfe\xba\xbe",            "macOS Mach-O Fat Binary"),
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
    (b"ustar",                        "TAR Archive"),
    (b"\x04\x22\x4d\x18",            "LZ4 Frame"),
    (b"\x28\xb5\x2f\xfd",            "Zstandard (ZSTD)"),
    # ── Documents ──
    (b"%PDF",                         "PDF Document"),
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
    # ── Media ──
    (b"\x00\x00\x00\x18ftypmp4",     "MP4 Video"),
    (b"\x00\x00\x00\x1cftyp",        "ISO Base Media File (MP4/MOV)"),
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
    (b"\x4d\x47\x43\x31",            "GnuPG Keyring"),
    # ── Disk images / boot sectors ──
    (b"\xeb\x3c\x90",                "FAT Boot Sector"),
    (b"\xeb\x52\x90",                "NTFS Boot Sector"),
    (b"\x45\x46\x49\x20\x50\x41",    "GPT Partition Table (EFI)"),
    # ── Virtual Machines ──
    (b"VMDK",                         "VMware Disk Image (VMDK)"),
    (b"conectix",                     "VHD Virtual Disk"),
    (b"vhdxfile",                     "VHDX Virtual Disk"),
    # ── Fonts ──
    (b"\x00\x01\x00\x00",            "TrueType Font (TTF)"),
    (b"OTTO",                         "OpenType Font (OTF)"),
    (b"wOFF",                         "Web Open Font (WOFF)"),
    (b"wOF2",                         "Web Open Font (WOFF2)"),
    # ── Java / .NET ──
    (b"\xca\xfe\xba\xbe",            "Java Class File"),
    (b"CAFEBABE",                     "Java Class File (text repr)"),
    (b"BSJB",                         ".NET Assembly (CLR)"),
    # ── Misc ──
    (b"\x1b\x4c\x75\x61",            "Lua Bytecode"),
    (b"#!lua",                        "Lua Script"),
    (b"MOVI",                         "QuickTime MOV"),
    (b"\x00\x00\x01\xb3",            "MPEG-1 / MPEG-2 Video"),
    (b"\x00\x00\x01\xba",            "MPEG Program Stream"),
]


SUSPICIOUS_PATTERNS: list[tuple[str, str, str]] = [
    # (regex_pattern, label, severity)
    (r"(?i)(CreateRemoteThread|VirtualAllocEx|WriteProcessMemory)",
     "Process Injection API",   "HIGH"),
    (r"(?i)(RegSetValueEx|HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run)",
     "Registry Persistence",    "HIGH"),
    (r"(?i)(cmd\.exe|powershell|wscript|cscript|mshta|regsvr32)",
     "LOLBin Reference",        "MEDIUM"),
    (r"(?i)(base64|b64decode|frombase64string)",
     "Base64 Encoding",         "MEDIUM"),
    (r"(?i)(eval\s*\(|exec\s*\(|compile\s*\()",
     "Dynamic Code Execution",  "HIGH"),
    (r"(?i)(wget|curl)\s+https?://",
     "Download Command",        "MEDIUM"),
    (r"https?://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}",
     "Hardcoded IP URL",        "HIGH"),
    (r"(?i)(bitcoin|monero|wallet|ransom|decrypt|your files)",
     "Ransomware Indicator",    "CRITICAL"),
    (r"(?i)(mimikatz|sekurlsa|lsadump|wce\.exe|fgdump)",
     "Credential Dumping Tool", "CRITICAL"),
    (r"(?i)(netcat|nc\.exe|ncat|socat)",
     "Netcat / Reverse Shell",  "HIGH"),
    (r"(?i)/etc/passwd|/etc/shadow|/proc/self",
     "Linux Sensitive Path",    "MEDIUM"),
    (r"(?i)(DROP TABLE|SELECT .* FROM|INSERT INTO|UNION SELECT)",
     "SQL Statement",           "LOW"),
    (r"<script[^>]*>|javascript:",
     "JavaScript Injection",    "MEDIUM"),
    (r"(?i)(ssh-rsa|ecdsa-sha2|BEGIN RSA PRIVATE KEY)",
     "SSH Key Material",        "MEDIUM"),
    (r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
     "IP Address",              "INFO"),
    (r"(?i)[a-z0-9][a-z0-9\-]{0,61}[a-z0-9]\.[a-z]{2,}",
     "Hostname / Domain",       "INFO"),
]


SEV_COLOR = {
    "CRITICAL": C.RED + C.BOLD,
    "HIGH":     C.RED,
    "MEDIUM":   C.ORANGE,
    "LOW":      C.YELLOW,
    "INFO":     C.CYAN,
}
