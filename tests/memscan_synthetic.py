"""Synthetic residue-memory evidence for the memory residue scan tests and benchmark.

Seeded generators, nothing real: pagefile-style raw pages and Windows 8+ hiberfil compression sets
(stored, plain LZ77 and XPRESS Huffman) that carry what the KakaoTalk memory analyses look for —
chat JSON (whole and broken), SQLite databases and bare headers, reverse indicators in ASCII and
UTF-16LE, SQLCipher key literals and near misses, and the needles of a key store (appstate blob,
salt, wrapped DEKs, path strings) — at random offsets, so that hits straddle page and segment
boundaries. :func:`corrupted_hiberfils` derives truncated and damaged variants.
"""

from __future__ import annotations

import random
import sqlite3
import struct
import tempfile
from functools import cache
from pathlib import Path

from rapidtriage.core.kakaotalk import MEMORY_REVERSE_INDICATOR_PATTERNS
from tests.test_kakaotalk_residue_memory import RESIDUE_PAGE_SIZE, compression_set
from tests.test_rapidtriage_kakaotalk_decrypt import (
    cbor_array_bytes,
    cbor_map,
    cbor_pair_array,
)

PAGE = RESIDUE_PAGE_SIZE
WRAPPED_PATHS = (b"chat_data\\chatLogs_9.edb", b"chat_data\\chatListInfo.edb", b"chat_data\\chatLogs_31.edb")
STORE_SEED = 7


@cache
def sqlite_image() -> bytes:
    """A small SQLite database with a chat-like table."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "chat.db"
        connection = sqlite3.connect(path)
        connection.execute("create table chatLogs (logId integer, message text)")
        connection.executemany("insert into chatLogs values (?, ?)", [(index, f"m{index}") for index in range(20)])
        connection.commit()
        connection.close()
        return path.read_bytes()


@cache
def key_store(seed: int = STORE_SEED) -> tuple[bytes, tuple[bytes, ...]]:
    """``(appstate.dat bytes, its needles)``: salt, wrapped DEKs and path strings."""
    rng = random.Random(seed)
    salt = rng.randbytes(32)
    wrapped = [rng.randbytes(40) for _ in WRAPPED_PATHS]
    appstate = cbor_map(
        {
            "info_prefix": cbor_array_bytes(b"v2:"),
            "salt": cbor_array_bytes(salt),
            "wrapped_dek_map": [cbor_pair_array(path, value) for path, value in zip(WRAPPED_PATHS, wrapped)],
        }
    )
    return appstate, (salt, *wrapped, *WRAPPED_PATHS)


def _hex(rng: random.Random, digits: int) -> bytes:
    return "".join(rng.choice("0123456789abcdefABCDEF") for _ in range(digits)).encode("ascii")


def needles(rng: random.Random) -> list[bytes]:
    """One of each thing the analyses look for, with near misses."""
    appstate, store = key_store()
    chat = (
        f'{{"attachment":"","authorId":{rng.randint(1, 99)},"chatId":{rng.randint(1, 9999)},"deleted":false,'
        f'"logId":{rng.randint(1, 10**9)},"message":"residue {rng.random():.6f}","sendAt":{rng.randint(1, 2 * 10**9)},"type":1}}'
    ).encode()
    indicator = rng.choice(MEMORY_REVERSE_INDICATOR_PATTERNS)
    items = [
        chat,
        chat[: rng.randint(5, len(chat) - 1)],
        b'{"authorId":' + rng.randbytes(8),
        b"x'" + _hex(rng, 64) + b"' PRAGMA kdf_iter",
        b"x'" + _hex(rng, 96) + b"'",
        b"x'" + _hex(rng, rng.choice((63, 65, 95, 97))) + b"'",
        b"x'" + _hex(rng, 64) + b"0'",
        indicator.encode("utf-8"),
        indicator.encode("utf-16le"),
        # A bare header with a small, plausible geometry (page size 4096, 1-4 pages).
        b"SQLite format 3\0" + struct.pack(">H", PAGE) + bytes(10) + struct.pack(">I", rng.randint(1, 4)),
        rng.choice(store),
    ]
    if rng.random() < 0.15:
        items.append(sqlite_image())
    if rng.random() < 0.05:
        items.append(appstate)
    return items


def residue_bytes(size: int, seed: int, *, hits_per_mib: int, at_least_one: bool = True) -> bytes:
    """``size`` bytes of zero, text and random pages with ``hits_per_mib`` planted needle groups per
    MiB (at least one group when ``at_least_one`` and ``hits_per_mib`` > 0)."""
    rng = random.Random(seed)
    data = bytearray(size)
    text = (b"The quick brown fox jumps over the lazy dog; ordinary memory page text. " * 60)[:PAGE]
    wide = ("Ordinary UTF-16 window text of another process. " * 60).encode("utf-16le")[:PAGE]
    for start in range(0, size, PAGE):
        kind = rng.random()
        if kind < 0.4:
            continue
        chunk = text if kind < 0.55 else wide if kind < 0.7 else rng.randbytes(PAGE)
        data[start : start + PAGE] = chunk[: size - start]
    groups = size * hits_per_mib // (1 << 20)
    if at_least_one and hits_per_mib > 0:
        groups = max(1, groups)
    for _ in range(groups):
        for item in needles(rng):
            if len(item) < size:
                at = rng.randrange(0, size - len(item))
                data[at : at + len(item)] = item
    return bytes(data)


def hiberfil_bytes(page_count: int, seed: int, *, hits_per_mib: int, sets_per_kind: int = 4) -> bytes:
    """A Windows 8+ hiberfil (layout 0x3E0) whose kernel restoration set holds ``page_count`` pages.

    Pages come in sets of 1-16; ``sets_per_kind`` distinct sets per method (stored, plain LZ77,
    XPRESS Huffman) are encoded once and reused under other page numbers, so that large files stay
    cheap to build while every set is still decompressed when read. Besides the needles those sets
    carry, ``hits_per_mib`` stored one-page sets per MiB each carry a needle group of their own.
    """
    rng = random.Random(seed)
    pool: list[tuple[int, bytes]] = []
    for method in ("raw", "lz77", "huffman"):
        for _ in range(sets_per_kind):
            count = rng.randint(1, 16)
            plain = residue_bytes(count * PAGE, rng.randrange(1 << 30), hits_per_mib=hits_per_mib, at_least_one=False)
            pages = [(0, plain[index * PAGE : (index + 1) * PAGE]) for index in range(count)]
            pool.append((count, compression_set(pages, method=method)))
    needle_sets = page_count * PAGE * hits_per_mib // (1 << 20)
    sets: list[bytes] = []
    pfn = 0x1000
    remaining = page_count
    while remaining > 0:
        if needle_sets and rng.randrange(remaining) < needle_sets:
            needle_sets -= 1
            count, encoded = 1, compression_set([(0, residue_bytes(PAGE, rng.randrange(1 << 30), hits_per_mib=1))], method="raw")
        else:
            count, encoded = rng.choice(pool)
        if count > remaining:
            count = remaining
            encoded = compression_set([(0, bytes(PAGE))] * count, method="raw")
        status = struct.unpack_from("<I", encoded, 0)[0]
        descriptors = b"".join(struct.pack("<Q", (pfn + index) << 4) for index in range(count))
        sets.append(struct.pack("<I", status) + descriptors + encoded[4 + 8 * count :])
        pfn += count + rng.randint(0, 3)
        remaining -= count
    boot = compression_set([(0x10, residue_bytes(PAGE, seed + 1, hits_per_mib=hits_per_mib))], method="raw")
    kernel_page = 1 + (len(boot) + PAGE - 1) // PAGE
    header = bytearray(PAGE)
    header[0:4] = b"HIBR"
    struct.pack_into("<I", header, 0x0C, 0x3E0)
    struct.pack_into("<I", header, 0x18, PAGE)
    struct.pack_into("<Q", header, 0x58, 1)
    struct.pack_into("<Q", header, 0x68, 1)
    struct.pack_into("<Q", header, 0x70, kernel_page)
    struct.pack_into("<Q", header, 0x230, page_count)
    return bytes(header) + boot.ljust((kernel_page - 1) * PAGE, b"\0") + b"".join(sets)


def corrupted_hiberfils(blob: bytes, seed: int) -> dict[str, bytes]:
    """Damaged variants: truncations, a broken set header, flipped bits, wiped header, bad layout."""
    rng = random.Random(seed)
    kernel_offset = struct.unpack_from("<Q", blob, 0x70)[0] * PAGE
    variants = {
        "truncated-in-set": blob[: rng.randrange(kernel_offset + 8, len(blob) - 1)],
        "truncated-header": blob[: PAGE - 1],
        "wiped-header": bytes(PAGE) + blob[PAGE:],
        "unknown-layout": blob[:0x0C] + struct.pack("<I", 0x123) + blob[0x10:],
        "past-end-kernel-set": blob[:0x70] + struct.pack("<Q", len(blob) // PAGE + 5) + blob[0x78:],
    }
    damaged = bytearray(blob)
    for _ in range(64):
        at = rng.randrange(kernel_offset, len(damaged))
        damaged[at] ^= 1 << rng.randrange(8)
    variants["bit-flips"] = bytes(damaged)
    broken = bytearray(blob)
    broken[kernel_offset] = 0
    variants["corrupt-set-header"] = bytes(broken)
    return variants


def write_case(root: Path, seed: int, *, pagefile_bytes: int, hiberfil_pages: int, hits_per_mib: int) -> None:
    """An evidence root: pagefile.sys, hiberfil.sys and a KakaoTalk appstate.dat whose needles they hold."""
    user = root / "KakaoTalk" / "users" / ("b" * 40)
    user.mkdir(parents=True, exist_ok=True)
    (user / "appstate.dat").write_bytes(key_store()[0])
    (root / "pagefile.sys").write_bytes(residue_bytes(pagefile_bytes, seed, hits_per_mib=hits_per_mib))
    (root / "hiberfil.sys").write_bytes(hiberfil_bytes(hiberfil_pages, seed + 1, hits_per_mib=hits_per_mib))
