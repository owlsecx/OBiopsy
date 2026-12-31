# OBiopsy — offline digital-forensics suite (read-only).
#
# File identity & entropy, hashes, metadata, string/hex inspection, PE/ELF
# parsing, YARA-style pattern matching, browser-artifact extraction, archive
# and IOC checks, with an interactive menu and scriptable CLI subcommands.
#
# Author  : khaled.s.haddad
# Website : owlsec.org

from .identity import DEV, SITE, TOOL, VERSION, YEAR

__version__ = VERSION
__author__ = DEV
__website__ = SITE
__license__ = "GPL-3.0"
