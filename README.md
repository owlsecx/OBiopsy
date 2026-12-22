<h1 align="center">🦉 OBiopsy</h1>

<p align="center"><b>Offline Digital Forensics & File Intelligence Suite</b><br/>
file identity · entropy · hashes · strings · PE/ELF · YARA-style patterns · browser artifacts</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBiopsy/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only files and evidence you are authorised to examine. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBiopsy is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBiopsy inspects files and local artifacts **offline and read-only**: it identifies
file types from magic bytes, measures entropy, computes hashes, pulls metadata,
extracts strings, parses PE/ELF headers, runs YARA-style pattern matches, pulls
browser history/cookies/downloads from Chromium and Firefox profiles, walks
archives (with zip-slip detection) and checks files against IOC hashes. It has an
interactive menu and a scriptable CLI.

---

---

## 💭 Why I built this

When I triage a suspicious file I always run the same handful of checks — what is
it really (not what the extension claims), how random are its bytes, what strings
and URLs hide inside, is it a packed PE, does its hash match a known IOC. Doing
that with five separate tools (and an internet connection) is slow, and on an
air-gapped analysis box half of them aren't installed. I wanted one
no-dependency program that answers all of it from the file alone, prints a clean
report, and also works as a one-line command in a pipeline. That is OBiopsy.

— Khaled.s.Haddad

---

---

## ✨ Features

- **File identity** from 70+ magic-byte signatures, with a text/binary fallback
- **Shannon entropy** with a packed/encrypted verdict
- **Hashes** — MD5 / SHA1 / SHA256 (+ SHA512 / BLAKE2b)
- **Metadata** — size, MAC timestamps, permissions, owner, inode
- **String extractor** — ASCII + UTF-16LE with offsets and grep filter
- **Hex viewer** — paged, interactive, with goto
- **PE / ELF inspector** — machine, sections, entry point, subsystem, flags
- **YARA-style pattern scan** — injection APIs, LOLBins, ransomware, credential
  dumpers, hardcoded IPs and more
- **Browser artifacts** — Chrome / Edge / Brave / Firefox history, cookies,
  downloads and saved logins, with profile auto-detection
- **Archive inspector** — ZIP / TAR listing, zip-slip detection, safe extract
- **IOC checks** — single hash or a hash-list file
- **Batch scanner**, **timeline**, **keyword search**, **network artifact probe**,
  **system artifact scan** and **JSON report export**
- Interactive menu with no arguments, plus deterministic CLI subcommands

---

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBiopsy` from the
[v1.0 release](https://github.com/owlsecx/OBiopsy/releases/tag/v1.0):

```bash
chmod +x OBiopsy
./OBiopsy
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBiopsy.git
cd OBiopsy
python3 -m obiopsy --help
```

---

## 🚀 Usage

Interactive menu:

```bash
OBiopsy
```

Scriptable CLI subcommands:

```bash
OBiopsy hash  suspicious.bin --extra
OBiopsy identify suspicious.bin
OBiopsy entropy suspicious.bin
OBiopsy strings -n 8 -g http suspicious.bin
OBiopsy patterns suspicious.bin         # exit 2 if any pattern hits
OBiopsy network suspicious.bin          # URLs / IPs / emails as JSON
OBiopsy json suspicious.bin -o report.json
OBiopsy ioc suspicious.bin <known-hash> # exit 10 on match
OBiopsy ioclist suspicious.bin iocs.txt # exit 10 on match
OBiopsy batch ./dropzone --max 500      # JSON lines
```

Exit codes make the CLI pipeline-friendly: `patterns` returns `2` on a hit,
`ioc` / `ioclist` return `10` on a match.

---

Run `python3 -m obiopsy` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
obiopsy/
obiopsy/__init__.py
obiopsy/__main__.py
obiopsy/actions.py
obiopsy/browser.py
obiopsy/cli.py
obiopsy/constants.py
obiopsy/engine.py
obiopsy/menu.py
obiopsy/report.py
obiopsy/ui.py
```

---

## 🔍 Transparency

OBiopsy is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBiopsy/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
