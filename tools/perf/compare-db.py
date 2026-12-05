"""Per-table row comparison of two run case databases (rows hashed in natural order).

Tables whose read needs a SQLite function only the product registers (FTS virtual
tables and their views) are reported as skipped instead of failing the comparison.
Exit 1 when any compared table differs.
"""

from __future__ import annotations

import hashlib
import sqlite3
import sys


def table_hashes(path: str) -> tuple[dict[str, tuple[int, str]], dict[str, str]]:
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    out: dict[str, tuple[int, str]] = {}
    skipped: dict[str, str] = {}
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    for table in tables:
        hasher, count = hashlib.sha256(), 0
        try:
            for row in db.execute(f'SELECT * FROM "{table}"'):
                hasher.update(repr(row).encode("utf-8", "replace"))
                hasher.update(b"\0")
                count += 1
        except sqlite3.Error as exc:
            skipped[table] = f"{type(exc).__name__}: {exc}"
            continue
        out[table] = (count, hasher.hexdigest())
    db.close()
    return out, skipped


def main() -> int:
    left, left_skipped = table_hashes(sys.argv[1])
    right, right_skipped = table_hashes(sys.argv[2])
    different = [
        (table, left.get(table), right.get(table))
        for table in sorted(set(left) | set(right))
        if left.get(table) != right.get(table)
    ]
    skipped = sorted(set(left_skipped) | set(right_skipped))
    print(f"tables compared: {len(left)}/{len(right)}; differing: {len(different)}; skipped: {skipped}")
    for table, left_entry, right_entry in different:
        print(
            f"  {table}: rows {left_entry[0] if left_entry else None} vs "
            f"{right_entry[0] if right_entry else None} | hash "
            f"{left_entry[1][:16] if left_entry else None} vs {right_entry[1][:16] if right_entry else None}"
        )
    return 1 if different else 0


if __name__ == "__main__":
    raise SystemExit(main())
