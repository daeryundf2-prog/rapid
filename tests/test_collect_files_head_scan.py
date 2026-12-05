"""The merged category-magic/signature head read in the file inventory (speed round 2).

``scan_file_candidates`` used to open a file once for the category magic probe and
``apply_file_signature_profile`` opened it again for the signature; the inventory now
reads one head for both. These tests pin the equivalence with the read-per-file code
(same payload dicts, same profile, same inventory rows), the one-open claim, and the
skip/read-failure cases round 1's review called out.
"""

from __future__ import annotations

import errno
import io
import os
import stat
import tempfile
import unittest
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from rapidtriage.core import collection_index, files

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def pe_bytes(lfanew: int, size: int = 0x3000) -> bytes:
    blob = bytearray(b"\x00" * size)
    blob[0:2] = b"MZ"
    blob[0x3C:0x40] = lfanew.to_bytes(4, "little")
    if lfanew + 4 <= size:
        blob[lfanew : lfanew + 4] = b"PE\x00\x00"
    return bytes(blob)


# WHY: these are the branches the merged head read can get wrong -- a probe-only read
# (an ambiguous extension the signature pass skips), the PE ``e_lfanew`` inside and
# beyond the 4 KiB sniffer window, empty or short head bytes, and the skip names.
MATRIX_CONTENTS = {
    "empty": b"",
    "one": b"A",
    "short-mz": b"MZ not really a PE",
    "pe-40": pe_bytes(0x40, 0x200),
    "pe-beyond-4k": pe_bytes(0x2000),
    "pe-out-of-range": pe_bytes(0x11000, 0x30000),
    "png": PNG_MAGIC + b"\x00" * 200,
    "png-short": PNG_MAGIC[:6],
    "zip": b"PK\x03\x04" + b"\x00" * 200,
    "text": b"plain text " * 40,
    "zeros": b"\x00" * 5000,
    "mdmp": b"MDMP" + b"\x00" * 60,
    "sqlite": b"SQLite format 3\x00" + b"\x00" * 200,
}
MATRIX_EXTENSIONS = ("", ".bin", ".dat", ".tmp", ".png", ".exe", ".zip", ".docx", ".lnk", ".unknownext")
MATRIX_PREFIXES = ("~$lock-", "$Ritem-", "$Iitem-", "._resource-")


def build_matrix_tree(root: Path) -> None:
    root.mkdir()
    for extension in MATRIX_EXTENSIONS:
        for label, blob in MATRIX_CONTENTS.items():
            (root / f"plain-{label}{extension}").write_bytes(blob)
    for prefix in MATRIX_PREFIXES:
        for label in ("pe-40", "short-mz", "text"):
            (root / f"{prefix}{label}.bin").write_bytes(MATRIX_CONTENTS[label])


class _FaultyRaw(io.FileIO):
    """A file read on damaged media: a read reaching the bad sector returns only the
    bytes before it, and a read starting at it raises EIO."""

    def __init__(self, path: str, bad_offset: int) -> None:
        super().__init__(path, "rb")
        self._bad_offset = bad_offset

    def readinto(self, buffer) -> int:  # type: ignore[override]
        position = self.tell()
        if position <= self._bad_offset < position + len(buffer):
            if position == self._bad_offset:
                raise OSError(errno.EIO, "Input/output error (injected)")
            return super().readinto(memoryview(buffer)[: self._bad_offset - position])
        return super().readinto(buffer)


@contextmanager
def faulty_media(bad_offsets: dict[Path, int]):
    """Route every evidence open to a device whose reads fail at ``bad_offsets``."""
    real_open_content = collection_index.open_content
    by_real_path = {os.path.realpath(path): offset for path, offset in bad_offsets.items()}

    @contextmanager
    def open_content(path: Path):
        offset = by_real_path.get(os.path.realpath(path))
        if offset is None:
            with real_open_content(path) as handle:
                yield handle
            return
        with io.BufferedReader(_FaultyRaw(str(path), offset)) as handle:
            yield handle

    with mock.patch.object(collection_index, "open_content", open_content):
        yield


def count_open_content(work):
    real = collection_index.open_content
    calls = []

    def counting(path):
        calls.append(str(path))
        return real(path)

    with mock.patch.object(collection_index, "open_content", counting):
        result = work()
    return result, calls


def scan(root: Path, *, merged: bool, name_contains: tuple[str, ...] = ()) -> tuple:
    """Walk and signature-check ``root`` once, with or without the merged head read."""
    # WHY: a read moves the source atime on APFS and the payload records it, so pin it
    # back before each scan or the two runs differ by that timestamp alone.
    for path in root.rglob("*"):
        if path.is_symlink():
            continue
        info = path.lstat()
        os.utime(path, ns=(2051222400 * 10**9, info.st_mtime_ns))
    inventory: list[dict[str, object]] = []
    sink = {} if merged else None
    candidates, _scanned = files.scan_file_candidates(
        root,
        categories=files.normalize_categories(None),
        name_contains=name_contains,
        path_contains=(),
        extensions=(),
        modified_after=None,
        modified_before=None,
        limit=0,
        inventory=inventory,
        signature_sink=sink,
    )
    payloads = [candidate.to_dict() for candidate in candidates]
    result = files.apply_file_signature_profile(candidates, payloads, inventory=inventory, precomputed=sink)
    return candidates, without_ctime(payloads), without_ctime(inventory), without_ctime(result)


def without_ctime(value):
    """Drop ``source_file_ctime``: pinning the atime above is itself a metadata change."""
    # WHY: ``os.utime`` moves the inode change timestamp, so the second scan always
    # records a later ctime -- measured on the PR #257 ubuntu-latest run, not a merge effect.
    if isinstance(value, dict):
        return {key: without_ctime(item) for key, item in value.items() if key != "source_file_ctime"}
    if isinstance(value, list):
        return [without_ctime(item) for item in value]
    return value


def build_tree(root: Path) -> None:
    root.mkdir()
    (root / "keep-photo.png").write_bytes(PNG_MAGIC + b"\x00" * 128)
    (root / "keep-mismatch.png").write_bytes(b"this is not a png, it is a text blob")
    (root / "keep-note.bin").write_bytes(b"plain text content for the magic probe")
    (root / "keep-alloc.bin").write_bytes(b"PK\x03\x04" + b"\x00" * 100)
    (root / "keep-personal.dat").write_bytes(pe_bytes(0x2000))
    (root / "keep-app.exe").write_bytes(pe_bytes(0x40, 0x200))
    (root / "keep-empty.bin").write_bytes(b"")
    # WHY: an extensionless MZ file is a signature skip, so the merged scan reads the
    # probe's 16 bytes only and must still find the PE through ``e_lfanew``.
    (root / "keep-extensionless-pe").write_bytes(pe_bytes(0x40, 0x200))
    (root / "~$keep-lock.docx").write_bytes(b"")
    (root / "drop-note.bin").write_bytes(b"dropped by the name filter")
    (root / "drop-photo.png").write_bytes(PNG_MAGIC + b"\x00" * 32)
    (root / "sub").mkdir()
    (root / "sub" / "keep-deep.png").write_bytes(PNG_MAGIC + b"\x00" * 16)


class MergedSignatureScanTests(unittest.TestCase):
    def test_merged_scan_matches_the_read_per_file_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            build_tree(root)
            base_candidates, base_payloads, base_inventory, base_result = scan(root, merged=False, name_contains=("keep",))
            merged_candidates, merged_payloads, merged_inventory, merged_result = scan(root, merged=True, name_contains=("keep",))

        self.assertEqual(merged_payloads, base_payloads)
        self.assertEqual(merged_inventory, base_inventory)
        self.assertEqual(merged_result, base_result)
        self.assertEqual([candidate.path for candidate in merged_candidates], [candidate.path for candidate in base_candidates])
        # WHY: the fixture must exercise the branches the merge can break (signature
        # skip, empty head, read error, mismatch direction, probe-only magic), so the
        # profile assertions below have evidence to fail on.
        profile = merged_result["profile"]
        self.assertEqual(profile["read_error_count"], 0)
        self.assertEqual(
            profile["population"]["skip_counts"],
            {"office-owner-lock-file": 1, "extensionless": 1, "empty": 1},
        )
        self.assertEqual(profile["mismatch_direction_counts"], {"extension-expected-signature-missing": 1})
        self.assertEqual(profile["unrecognized_known_extension_count"], 1)
        self.assertEqual([Path(str(row["path"])).name for row in merged_result["mismatch_candidates"]], ["keep-mismatch.png"])
        self.assertEqual(len(merged_inventory), 2)
        # WHY: the extensionless PE is a signature skip, so its category must come from
        # the probe's own head bytes and the ``e_lfanew`` seek inside that one open.
        by_candidate = {str(candidate.name): candidate for candidate in merged_candidates}
        self.assertIn("executables", by_candidate["keep-extensionless-pe"].categories)
        self.assertIn("magic:windows-pe", by_candidate["keep-extensionless-pe"].reasons["executables"])
        # WHY: the inventory rows carry the signature the merged walk settled, but only
        # for an evidence row the read-per-file pass also recorded -- a not-applicable
        # row keeps no ``file_signature`` field at all.
        by_name = {str(row["name"]): row for row in merged_inventory}
        self.assertIn("file_signature", by_name["drop-photo.png"])
        self.assertNotIn("file_signature", by_name["drop-note.bin"])

    def test_ambiguous_extensions_are_not_read_twice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            for name in ("a.bin", "b.bin", "c.bin", "~$lock.docx", "note.dat"):
                (root / name).write_bytes(b"text content long enough to sniff")
            (root / "photo.png").write_bytes(PNG_MAGIC + b"\x00" * 64)

            (base_result, base_opens) = count_open_content(lambda: scan(root, merged=False))
            (merged_result, merged_opens) = count_open_content(lambda: scan(root, merged=True))

        self.assertEqual(base_result[3], merged_result[3])
        # WHY: each ambiguous-extension file was opened once for the probe bytes and
        # again for the signature; a known extension is signature-only and a signature
        # skip is not read at all.
        self.assertEqual(len(base_opens), 9)
        self.assertEqual(len(merged_opens), 5)

    def test_pe_signature_past_the_probe_window_still_classifies_as_windows_pe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            (root / "personal.dat").write_bytes(pe_bytes(0x2000))
            base_candidates, base_payloads, _base_inventory, base_result = scan(root, merged=False)
            merged_candidates, merged_payloads, _merged_inventory, merged_result = scan(root, merged=True)

        self.assertEqual(merged_payloads, base_payloads)
        self.assertEqual(merged_result, base_result)
        candidate = merged_candidates[0]
        self.assertIn("executables", candidate.categories)
        self.assertIn("magic:windows-pe", candidate.reasons["executables"])
        self.assertEqual(merged_payloads[0]["file_signature"]["status"], "signature-matches-extension")

    def test_every_probe_and_signature_branch_matches_the_read_per_file_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            build_matrix_tree(root)
            base_candidates, base_payloads, base_inventory, base_result = scan(root, merged=False)
            merged_candidates, merged_payloads, merged_inventory, merged_result = scan(root, merged=True)

        self.assertGreater(len(base_candidates), 100)
        self.assertEqual([candidate.path for candidate in merged_candidates], [candidate.path for candidate in base_candidates])
        self.assertEqual(merged_payloads, base_payloads)
        self.assertEqual(merged_inventory, base_inventory)
        self.assertEqual(merged_result, base_result)
        # WHY: the matrix must reach the probe-only and the PE-signature branches, so the
        # equality above is evidence for branches some head bytes actually reached.
        statuses = {row["file_signature"]["status"] for row in merged_payloads}
        self.assertEqual(statuses, {"not-applicable", "signature-matches-extension", "extension-signature-mismatch"})
        by_name = {str(candidate.name): candidate for candidate in merged_candidates}
        # WHY: the extensionless case is a signature skip, so its PE is known only from
        # the probe's own 16 head bytes plus the ``e_lfanew`` seek.
        self.assertIn("executables", by_name["plain-pe-beyond-4k"].categories)
        self.assertIn("magic:windows-pe", by_name["plain-pe-beyond-4k"].reasons["executables"])
        self.assertNotIn("executables", by_name["plain-pe-out-of-range"].categories)
        self.assertNotIn("executables", by_name["plain-short-mz"].categories)

    def test_unreadable_file_reports_the_read_error_in_both_scans(self) -> None:
        # WHY: a real read failure is what round 1's review found P1s in; root can read
        # every file's bytes and Windows ignores ``chmod(0)``, so skip where the file
        # cannot be made unreadable.
        if not hasattr(os, "geteuid") or os.geteuid() == 0:
            self.skipTest("chmod(0) does not make a file unreadable here")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            unreadable = root / "secret.bin"
            unreadable.write_bytes(b"hidden text")
            os.chmod(unreadable, 0)
            try:
                base_candidates, base_payloads, _bi, base_result = scan(root, merged=False)
                merged_candidates, merged_payloads, _mi, merged_result = scan(root, merged=True)
            finally:
                os.chmod(unreadable, stat.S_IRWXU)

        self.assertEqual(merged_payloads, base_payloads)
        self.assertEqual(merged_result, base_result)
        self.assertEqual(merged_result["profile"]["read_error_count"], 1)
        self.assertEqual(merged_payloads[0]["file_signature"]["status"], "read-error")
        self.assertEqual(merged_payloads[0]["file_signature"]["error"], "PermissionError")
        self.assertIn("other", merged_candidates[0].categories)

    def test_known_good_feed_argument_keeps_the_read_per_file_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            (root / "a.bin").write_bytes(b"text" * 16)
            (root / "b.bin").write_bytes(b"x" * 80)
            feed = Path(tmp) / "feed.tsv"
            feed.write_text("not-a-hash\n", encoding="utf-8")
            # WHY: a rejected token leaves the loaded feed empty; the argument alone must
            # keep the read-per-file code, so each file's head bytes are read twice.
            (with_feed, feed_opens) = count_open_content(
                lambda: files.run_files_scan(root, known_good_hash_feeds=[feed])
            )
            (without_feed, plain_opens) = count_open_content(lambda: files.run_files_scan(root))

        self.assertEqual(len(feed_opens), 4)
        self.assertEqual(len(plain_opens), 2)
        self.assertEqual(
            with_feed["file_signature_profile"]["population"]["skip_counts"],
            without_feed["file_signature_profile"]["population"]["skip_counts"],
        )
        self.assertEqual(with_feed["file_signature_profile"]["checked_count"], 0)
        self.assertEqual(without_feed["file_signature_profile"]["checked_count"], 0)


class PartialReadFailureTests(unittest.TestCase):
    """Re-review P1-1: a media error in the merged head read must keep base's result.

    Base read the probe's 16 bytes and the signature head in separate opens, so an EIO
    after the probe bytes still left the probe's magic, and an EIO at ``e_lfanew`` (past
    the 4 KiB head) still left the signature read from the bytes it did read. The merged
    read's single ``try`` lost both.
    """

    def test_a_media_error_keeps_the_read_per_file_category_signature_and_counters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            (root / "case-a-sqlite-magic.bin").write_bytes(b"SQLite format 3\x00" + b"s" * (8192 - 16))
            (root / "case-b-pe-lfanew.bin").write_bytes(pe_bytes(0x8000, 0x9000))
            (root / "control-known.pdf").write_bytes(b"%PDF-1.7\n" + b"p" * 8192)
            faults = {
                # WHY: case A puts the bad sector inside the 4 KiB head past the 16 probe
                # bytes, so base's probe still classified the file from those bytes and only
                # its signature read failed (re-review P1-1 case A).
                root / "case-a-sqlite-magic.bin": 1024,
                # WHY: case B puts it at e_lfanew past the head, where base's probe lost only
                # its own magic on the seek while those head bytes still fixed the signature
                # (re-review P1-1 case B).
                root / "case-b-pe-lfanew.bin": 0x8000,
                # WHY: a known extension is never probed, so both sides record the same
                # failed read of its bytes (control for the two cases above).
                root / "control-known.pdf": 1024,
            }
            with faulty_media(faults):
                base_candidates, base_payloads, base_inventory, base_result = scan(root, merged=False)
                merged_candidates, merged_payloads, merged_inventory, merged_result = scan(root, merged=True)

        self.assertEqual(merged_payloads, base_payloads)
        self.assertEqual(merged_inventory, base_inventory)
        self.assertEqual(merged_result, base_result)
        # WHY: the fixture must reach both failure cases, so the equality above is evidence
        # for the probe magic the merged read used to lose and the PE signature it used to
        # report as a read error (re-review P1-1 case A and case B).
        self.assertEqual(base_result["profile"]["checked_count"], 1)
        self.assertEqual(base_result["profile"]["read_error_count"], 2)
        by_name = {candidate.name: candidate for candidate in merged_candidates}
        self.assertIn("databases", by_name["case-a-sqlite-magic.bin"].categories)
        self.assertIn("magic:sqlite", by_name["case-a-sqlite-magic.bin"].reasons["databases"])
        by_payload = {Path(str(payload["path"])).name: payload for payload in merged_payloads}
        self.assertEqual(
            by_payload["case-b-pe-lfanew.bin"]["file_signature"]["status"],
            "signature-matches-extension",
        )


FRAUD_CATEGORIES = ("documents", "archives", "databases", "emails", "mobile-images", "images")


class KnownExtensionOpenTests(unittest.TestCase):
    """Review P2-2: the head read must not open a file base left unopened, or open one twice."""

    def test_an_inventory_off_scan_opens_only_the_files_it_can_select(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "narrow"
            root.mkdir()
            for index in range(40):
                (root / f"lib{index:03d}.dll").write_bytes(b"MZ" + b"\x00" * (200 + index))
            for index in range(10):
                (root / f"doc{index:02d}.pdf").write_bytes(b"%PDF-1.7\n" + b"x" * (5000 + index))
            _payload, opens = count_open_content(lambda: files.run_files_scan(root, categories=FRAUD_CATEGORIES))
        # WHY: the .dll rows fall outside the selected categories and inventory is off, so
        # base opened none of them; only the ten selected .pdf candidates carry evidence bytes.
        self.assertEqual(sorted(Path(path).name for path in opens), [f"doc{index:02d}.pdf" for index in range(10)])

    def test_a_duplicate_hash_target_is_opened_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "dups"
            root.mkdir()
            for index in range(30):
                blob = b"\xff\xd8\xff\xe0" + bytes([index]) * (3000 + index)
                (root / f"pair{index:02d}-a.jpg").write_bytes(blob)
                (root / f"pair{index:02d}-b.jpg").write_bytes(blob)
            for index in range(20):
                (root / f"solo{index:02d}.jpg").write_bytes(b"\xff\xd8\xff\xe0" + b"s" * (9000 + index))
            _payload, opens = count_open_content(lambda: files.run_files_scan(root, inventory_all_files=True))
        counts = Counter(opens)
        # WHY: every file here is a candidate; base read each one exactly once (the combined
        # hash read is the duplicate target's only open of those bytes), so a pair opened
        # twice is the regression.
        self.assertEqual(len(counts), 80)
        self.assertEqual(set(counts.values()), {1})

    def test_a_pe_signature_past_the_read_window_is_read_in_one_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            (root / "past.dat").write_bytes(pe_bytes(0x2000))
            (root / "far.dat").write_bytes(pe_bytes(0x10000, 0x10010))
            _result, opens = count_open_content(lambda: scan(root, merged=True))
        # WHY: base's probe read 16 bytes and seeks inside its one open for the PE signature
        # at ``e_lfanew``; the merged read must not reopen an evidence file for an offset past
        # the read window (review P3-3).
        self.assertEqual(len(opens), 2)


if __name__ == "__main__":
    unittest.main()