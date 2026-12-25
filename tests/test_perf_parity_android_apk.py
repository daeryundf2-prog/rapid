from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.artifacts import android
from rapidtriage.artifacts.android import (
    APK_STRING_SCAN_LIMIT,
    APK_SUSPICIOUS_STRING_TERMS,
    IP_RE,
    URL_RE,
    add_pivot,
    valid_ipv4,
)


def old_scan_apk_string_pivots(archive: zipfile.ZipFile, entries: list[str]) -> list[dict[str, str]]:
    pivots: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for entry in entries[:50]:
        try:
            blob = archive.read(entry)[:APK_STRING_SCAN_LIMIT]
        except (KeyError, OSError, zipfile.BadZipFile):
            continue
        text = blob.decode("latin-1", errors="ignore")
        for term in APK_SUSPICIOUS_STRING_TERMS:
            if term.lower() in text.lower():
                add_pivot(pivots, seen, entry, "suspicious-string", term)
        for match in URL_RE.finditer(blob):
            add_pivot(pivots, seen, entry, "url", match.group(0).decode("latin-1", errors="ignore"))
        for match in IP_RE.finditer(blob):
            value = match.group(0).decode("ascii", errors="ignore")
            if valid_ipv4(value):
                add_pivot(pivots, seen, entry, "ip", value)
        if len(pivots) >= 50:
            break
    return pivots[:50]


def dump(value: object) -> str:
    return json.dumps(value, sort_keys=True, default=str)


class AndroidApkPerfParityTests(unittest.TestCase):
    def test_scan_apk_string_pivots_matches_old(self) -> None:
        terms = list(APK_SUSPICIOUS_STRING_TERMS)
        payloads = {
            "classes.dex": (" ".join(t.upper() for t in terms[:3]) + " http://Evil.example/x 10.0.0.1").encode(),
            "classes2.dex": ("ÄÖ\u0130 " + " ".join(t.swapcase() for t in terms) + " 999.1.1.1").encode("utf-8"),
            "lib/arm64/libx.so": bytes(range(256)) * 8 + b"\xc4\xd6 dexclassloader \xff",
            "assets/a.txt": b"nothing here",
            "empty.bin": b"",
            "big.bin": b"x" * (APK_STRING_SCAN_LIMIT - 5) + terms[0].encode(),
        }
        for i in range(60):
            payloads[f"many/{i}.txt"] = f"https://h{i}.example 1.2.3.{i}".encode()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.apk"
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in payloads.items():
                    archive.writestr(name, data)
            with zipfile.ZipFile(path) as archive:
                for entries in (list(payloads), ["missing.dex", *list(payloads)[:6]], []):
                    self.assertEqual(
                        dump(old_scan_apk_string_pivots(archive, entries)),
                        dump(android.scan_apk_string_pivots(archive, entries, set())[0]),
                    )


if __name__ == "__main__":
    unittest.main()
