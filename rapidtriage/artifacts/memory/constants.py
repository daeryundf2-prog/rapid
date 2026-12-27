"""Memory-output and dump names, scan bounds, indicator terms and patterns."""

from __future__ import annotations

import ipaddress
import re

PROVIDER_NAME = "memory-volatility-artifacts"
PARSER_VERSION = "memory-volatility-v7"
MEMORY_OUTPUT_SUFFIXES = {".json", ".jsonl", ".ndjson"}
MEMORY_DUMP_SUFFIXES = {".dmp", ".hpak", ".mem", ".raw", ".vmem", ".vmsn", ".vmss"}
MEMORY_DUMP_GENERIC_SUFFIXES = {".bin"}
MEMORY_DUMP_NAME_HINTS = ("memory", "memdump", "ram", "ramdump", "dump")
DISK_MEMORY_FILE_NAMES = {"hiberfil.sys", "pagefile.sys", "swapfile.sys"}
CRASH_DUMP_FILE_NAMES = {"memory.dmp"}
MEMORY_DUMP_SCAN_LIMIT = 256 * 1024 * 1024
MEMORY_DUMP_HASH_DEFER_BYTES = 512 * 1024 * 1024
MEMORY_DUMP_RANGE_COUNT = 4
MEMORY_DUMP_CHUNK_SIZE = 1024 * 1024
# WHY: bytes read on both sides of a chunk. The longest value with its context (a 345-character address and a
# 180-character preview, or the 300 characters before an environment value) takes 1,050 bytes in UTF-16 evidence.
MEMORY_DUMP_OVERLAP = 2048
MEMORY_DUMP_PIVOT_LIMIT = 80
# WHY: evidence priority: a BitLocker recovery key deep in a dump outranks the process-name strings that fill the pivot
# limit in the first megabytes, so keys keep this many slots past the limit and are searched for to the end.
MEMORY_DUMP_KEY_PIVOT_RESERVE = 8
MEMORY_DUMP_PROCESS_CANDIDATE_LIMIT = 40
MEMORY_URL_CONTEXT_CHARS = 180
PLUGIN_HINTS = (
    "pslist",
    "pstree",
    "psscan",
    "cmdline",
    "netscan",
    "netstat",
    "malfind",
    "dlllist",
    "handles",
)
# WHY: format: Volatility 3 windows.netstat (walks the TCP/IP lists) writes the columns of windows.netscan (pool scan).
NETWORK_PLUGINS = frozenset({"netscan", "netstat"})
SUSPICIOUS_PROCESS_NAMES = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "wmic.exe",
    "certutil.exe",
    "bitsadmin.exe",
}
# Credential-theft / anti-forensics tooling: a hit is a real indicator.
MEMORY_HIGH_SIGNAL_TERMS = (
    "mimikatz",
    "sekurlsa",
    "procdump",
    "nanodump",
    "vssadmin delete shadows",
    "bcdedit /set",
)
MEMORY_SUSPICIOUS_TERMS = (
    "mimikatz",
    "sekurlsa",
    "lsass.exe",
    "procdump",
    "nanodump",
    "rundll32.exe",
    "powershell.exe",
    "cmd.exe",
    "wmic.exe",
    "certutil.exe",
    "bitsadmin",
    "vssadmin delete shadows",
    "bcdedit /set",
)
PRIVATE_BROWSING_TERMS = (
    "incognito",
    "inprivate",
    "private browsing",
    "off the record",
    "guest profile",
)
# WHY: these are prompt fields in the URL of an AI service; search engines are read by browser.urls.search_query, as in browser artifacts.
SEARCH_QUERY_PARAM_NAMES = {"q", "query", "search", "search_query", "text", "prompt", "p"}
BITLOCKER_RECOVERY_KEY_RE = re.compile(rb"\b(?:\d{6}-){7}\d{6}\b")
BITLOCKER_RECOVERY_KEY_TEXT_RE = re.compile(r"\b(?:\d{6}-){7}\d{6}\b")
URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,240}")
URL_TEXT_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,240}")
# WHY: URL_RE cuts a URL of the evidence at its bound; up to this many more characters are read to measure it.
URL_TAIL_LIMIT = 65536
URL_TEXT_TAIL_RE = re.compile(rf"[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{{0,{URL_TAIL_LIMIT}}}")
URL_TAIL_RE = re.compile(URL_TEXT_TAIL_RE.pattern.encode("ascii"))
# WHY: an address in pagefile/hiberfil/swapfile residue is evidence of mail client or webmail activity.
EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}")
EMAIL_TEXT_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}")
IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IP_TEXT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PROCESS_NAME_TEXT_RE = re.compile(r"\b[A-Za-z0-9_.-]{1,64}\.exe\b", re.IGNORECASE)
# ASN.1 object identifiers (X.509 / crypto tables) that look like dotted quads.
OID_PREFIXES = (
    "0.9.2342.",
    "1.2.840.",
    "1.2.410.",
    "1.3.6.",
    "1.3.14.",
    "1.3.36.",
    "1.3.101.",
    "1.3.132.",
    "2.5.",
    "2.16.840.",
    "2.23.",
    "2.25.",
)
# Text right before a dotted quad that marks it as a product/file version, not an address.
VERSION_CONTEXT_RE = re.compile(r"(?:version|\bver|\bv)[\s:=\"'(]*$", re.IGNORECASE)
PRINTF_CONVERSION_RE = re.compile(r"%(?:ll|l|h|I64|I32|z)?[sdiuxXSpc]")
# Environment entries in process memory may carry one header byte (e.g. ``\x8cComSpec=...``)
# between the NUL terminator of the previous entry and the variable name.
ENVIRONMENT_ASSIGNMENT_RE = re.compile(
    r"(?:^|[\x00\s])[\x01-\x1f\x7f-\xff]?[A-Za-z_][A-Za-z0-9_()]{1,40}=[^\x00=]*$"
)
ENVIRONMENT_VARIABLE_NAMES = ("COMPUTERNAME", "USERNAME", "USERDOMAIN", "LOGONSERVER", "USERPROFILE")
ENVIRONMENT_ANSI_RE = re.compile(rb"(?<![A-Za-z_])(" + b"|".join(name.encode("ascii") for name in ENVIRONMENT_VARIABLE_NAMES) + rb")=([^\x00\r\n]{1,96})\x00")
ENVIRONMENT_TEXT_RE = re.compile(r"(?<![A-Za-z_])(" + "|".join(ENVIRONMENT_VARIABLE_NAMES) + r")=([^\x00\r\n]{1,96})\x00")
LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(value)
    # WHY: fc00::/7 is IPv6 unique-local space (RFC 4193), the private ranges of IPv6.
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7")
)
