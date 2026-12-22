"""eMule .met tag decoding and damaged or odd BitTorrent client files.

Tag layout: eMule Packets.cpp ``CTag::CTag(CFileDataIO*, bool)`` and opcodes.h TAGTYPE_*
(HASH16 01, STRING 02, UINT32 03, FLOAT32 04, BOOL 05, BOOLARRAY 06, BLOB 07, UINT16 08, UINT8 09,
BSOB 0A, UINT64 0B, STR1..STR16 11..20); bit 0x80 of the type means a one-byte name id follows.
Bencode: BEP 3; info-hash over the bytes of ``info`` as stored: BEP 3; v2 / hybrid torrents: BEP 52; padding: BEP 47.
"""

from __future__ import annotations

import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import p2p

DATE = 1_700_000_000
INSTANT = "2023-11-14T22:13:20Z"


def tag(kind: int, name: int, value: bytes) -> bytes:
    return bytes([kind | 0x80, name]) + value


def old_tag(kind: int, name: bytes, value: bytes) -> bytes:
    return bytes([kind]) + struct.pack("<H", len(name)) + name + value


def text(value: str | bytes) -> bytes:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    return struct.pack("<H", len(raw)) + raw


def known_file(tags: list[bytes], *, file_hash: bytes = b"\x11" * 16, date: int = DATE, parts: int = 0) -> bytes:
    body = struct.pack("<I", date) + file_hash + struct.pack("<H", parts) + b"\xee" * (16 * parts)
    return body + struct.pack("<I", len(tags)) + b"".join(tags)


class _Temp(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, relative: str, data: bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def known(self, *files: bytes, count: int | None = None) -> list:
        data = b"\x0e" + struct.pack("<I", len(files) if count is None else count) + b"".join(files)
        return p2p.known_met_rows(self.write("emule/config/known.met", data))


class KnownMetTagTests(_Temp):
    def test_every_tag_type_is_skipped_by_its_own_width(self) -> None:
        """One wrong width shifts every later tag and file, so name and size are placed behind each type."""
        encodings = {
            0x01: b"\x22" * 16,
            0x02: text("ignored"),
            0x03: struct.pack("<I", 7),
            0x04: struct.pack("<f", 1.5),
            0x05: b"\x01",
            0x06: struct.pack("<H", 17) + b"\x33" * 3,  # 17 bits: eMule stores len / 8 + 1 bytes
            0x07: struct.pack("<I", 300) + b"\x44" * 300,
            0x08: struct.pack("<H", 0x0203),
            0x09: b"\x09",
            0x0A: b"\x05" + b"\x55" * 5,
            0x0B: struct.pack("<Q", 1 << 40),
            0x11: b"x",
            0x20: b"sixteen bytes ok",
        }
        for kind, value in encodings.items():
            with self.subTest(kind=f"0x{kind:02x}"):
                target = [tag(0x02, 0x01, text("이름.avi")), tag(0x03, 0x02, struct.pack("<I", 1234))]
                rows = self.known(known_file([tag(kind, 0x77, value), *target]), known_file([old_tag(kind, b"gap", value), *target]))
                self.assertEqual([r.artifact_type for r in rows], ["p2p-shared-file"] * 2)
                self.assertEqual({(r.details["file_name"], r.details["file_size"]) for r in rows}, {("이름.avi", 1234)})

    def test_values_by_name_id_and_width(self) -> None:
        """opcodes.h FT_FILENAME 01, FT_FILESIZE 02, FT_FILETYPE 03, FT_FILESIZE_HI 3A, FT_LASTSHARED 34,
        FT_ATTRANSFERRED 50 / HI 54, FT_ATREQUESTED 51, FT_ATACCEPTED 52; an old-style tag names the id in one byte."""
        rows = self.known(
            known_file(
                [
                    tag(0x15, 0x01, b"a.iso"),  # TAGTYPE_STR5
                    tag(0x03, 0x02, struct.pack("<I", 5)),
                    tag(0x03, 0x3A, struct.pack("<I", 1)),
                    old_tag(0x02, b"\x03", text("Iso")),
                    tag(0x03, 0x34, struct.pack("<I", DATE + 60)),
                    tag(0x03, 0x50, struct.pack("<I", 9)),
                    tag(0x03, 0x54, struct.pack("<I", 2)),
                    tag(0x08, 0x51, struct.pack("<H", 258)),
                    tag(0x09, 0x52, b"\x07"),
                ],
                file_hash=bytes(range(16)),
                parts=2,
            ),
            known_file([tag(0x02, 0x01, text("파일.avi".encode("cp949"))), tag(0x0B, 0x02, struct.pack("<Q", 5_000_000_000))]),
        )
        first, second = (r.details for r in rows)
        ed2k = "000102030405060708090A0B0C0D0E0F"
        self.assertEqual((first["file_name"], first["file_size"], first["file_type"], first["ed2k_hash"]), ("a.iso", 2**32 + 5, "Iso", ed2k))
        self.assertEqual(first["ed2k_link"], f"ed2k://|file|a.iso|4294967301|{ed2k}|/")
        self.assertEqual((first["all_time_uploaded_bytes"], first["all_time_requests"], first["all_time_accepted"]), (2 * 2**32 + 9, 258, 7))
        self.assertEqual((first["file_date"], first["last_shared_at"], first["timestamp"], first["timestamp_kind"]), (INSTANT, "2023-11-14T22:14:20Z", "2023-11-14T22:14:20Z", "last-shared"))
        self.assertEqual(first["part_hash_count"], 2)
        self.assertEqual((second["file_name"], second["file_size"], second["timestamp_kind"]), ("파일.avi", 5_000_000_000, "file-date"))

    def test_damage_ends_the_list_and_keeps_the_files_before_it(self) -> None:
        good = known_file([tag(0x02, 0x01, text("kept.bin"))])
        for name, bad in {
            "unknown tag type": known_file([tag(0x0C, 0x01, b"")]),
            "string past the end": known_file([tag(0x02, 0x01, struct.pack("<H", 500) + b"x")]),
            "impossible tag count": known_file([])[:-4] + struct.pack("<I", 1 << 30),
        }.items():
            with self.subTest(name):
                *rows, error = self.known(good, bad, good)
                self.assertEqual([r.details["file_name"] for r in rows], ["kept.bin"])
                self.assertEqual((error.artifact_type, error.details["truncated_after_rows"]), ("p2p-parse-error", 1))
        (wrong,) = p2p.known_met_rows(self.write("x/known.met", b"\x10" + bytes(8)))
        self.assertEqual((wrong.artifact_type, wrong.details["reason_code"]), ("p2p-parse-error", "known-met-unreadable"))

    def test_row_cap_is_disclosed(self) -> None:
        with patch.object(p2p, "MAX_ROWS_PER_SOURCE", 2):
            rows = self.known(*[known_file([])] * 3)
        self.assertEqual([r.artifact_type for r in rows], ["p2p-shared-file"] * 2 + ["p2p-parse-error"])


class TorrentTests(unittest.TestCase):
    def test_info_hash_covers_the_stored_bytes(self) -> None:
        """BEP 3: SHA-1 of the substring of the file, not of a re-encoded dictionary (keys here are unsorted, an
        integer has a leading zero, and a nested dictionary has its own ``info`` key)."""
        info = b"d6:pieces20:" + b"\x01" * 20 + b"4:name5:a.bin6:lengthi0042ee"
        data = b"d3:abcd4:infod4:name3:badee4:info" + info + b"13:creation datei%de4:zetad4:infod4:name3:badeee" % DATE
        summary = p2p.torrent_summary(data)
        self.assertEqual(summary["info_hash"], hashlib.sha1(info).hexdigest())
        self.assertEqual((summary["name"], summary["total_size"], summary["torrent_version"], summary["created_at"]), ("a.bin", 42, "v1", INSTANT))

    def test_v2_only_and_hybrid(self) -> None:
        """BEP 52: a v2-only info has no ``pieces`` and so no v1 hash; a hybrid carries both. File lengths come
        from the ``""`` leaf of the tree."""
        tree = b"9:file treed1:ad0:d6:lengthi3eee1:bd1:cd0:d6:lengthi4eeeee12:meta versioni2e"
        only = b"d" + tree + b"4:name1:ne"
        summary = p2p.torrent_summary(b"d4:info" + only + b"e")
        self.assertEqual((summary["torrent_version"], summary["info_hash"], summary["info_hash_v2"]), ("v2", "", hashlib.sha256(only).hexdigest()))
        self.assertEqual(([(f["path"], f["length"]) for f in summary["files"]], summary["total_size"]), ([("a", 3), ("b/c", 4)], 7))
        hybrid = b"d5:filesld6:lengthi3e4:pathl1:aeed4:attr1:p6:lengthi9e4:pathl4:.pad1:9eee" + tree + b"4:name1:n6:pieces0:e"
        summary = p2p.torrent_summary(b"d4:info" + hybrid + b"e")
        self.assertEqual((summary["torrent_version"], summary["info_hash"]), ("hybrid", hashlib.sha1(hybrid).hexdigest()))
        self.assertEqual((summary["file_count"], summary["total_size"]), (1, 3))

    def test_legacy_encodings_and_odd_dates(self) -> None:
        """``name.utf-8`` is the extension key older Asian clients add beside a code-page ``name``."""
        cp949 = "자료.zip".encode("cp949")
        only_cp949 = b"d4:infod4:name%d:%see" % (len(cp949), cp949)
        self.assertEqual(p2p.torrent_summary(only_cp949)["name"], "자료.zip")
        both = b"d13:creation datei12e4:infod4:name2:??10:name.utf-8%d:%see" % (len("자료".encode()), "자료".encode())
        summary = p2p.torrent_summary(both)
        self.assertEqual((summary["name"], summary["created_at"]), ("자료", None))

    def test_malformed_bencode(self) -> None:
        for data in (b"i1.5e", b"i--1e", b"ie", b"di1e1:ae", b"1x:a", b"d1:a", b"l1:a", b"", b"99999999999999999999999:a"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                p2p.bdecode(data)
        self.assertEqual(p2p.bdecode(b"d1:ai-7e1:bl0:i0eee")[0], {b"a": -7, b"b": [b"", 0]})


class ClientFileTests(_Temp):
    def collect(self) -> list:
        return list(p2p.P2PArtifactsProvider().collect(self.root))

    def test_resume_dat_entries_and_incomplete_transfers(self) -> None:
        """uTorrent resume.dat: one dictionary per ``<name>.torrent`` plus ``.fileguard`` / ``rec``; ``completed_on``
        is 0 until the download finishes, so 0 is "not completed", not 1970."""
        entry = b"d8:added_oni%de7:caption3:one12:completed_oni%de10:downloadedi10e4:info20:%s4:path4:D:\\a8:uploadedi7ee"
        data = b"d10:.fileguard2:xx9:a.torrent" + entry % (DATE, DATE + 1, b"\xab" * 20)
        data += b"9:b.torrent" + entry % (DATE, 0, b"\xcd" * 20) + b"9:c.torrenti5e3:recd1:ai1eee"
        self.write("Users/lee/AppData/Roaming/uTorrent/resume.dat", data)
        self.write("Users/lee/AppData/Roaming/BitTorrent/resume.dat", data[:-20])
        good = [r.details for r in self.collect() if r.details["client"] == "utorrent"]
        self.assertEqual(
            [(r["client_entry_key"], r["info_hash"], r["state"], r["timestamp"], r["timestamp_kind"], r["completed_at"]) for r in good],
            [
                ("a.torrent", "ab" * 20, "completed", "2023-11-14T22:13:21Z", "transfer-completed", "2023-11-14T22:13:21Z"),
                ("b.torrent", "cd" * 20, "incomplete", INSTANT, "transfer-added", None),
            ],
        )
        self.assertEqual({(r["user"], r["save_path"], r["uploaded_bytes"], r["downloaded_bytes"]) for r in good}, {("lee", "D:\\a", 7, 10)})
        (cut,) = [r for r in self.collect() if r.details["client"] == "bittorrent"]
        self.assertEqual((cut.artifact_type, cut.details["reason_code"]), ("p2p-parse-error", "resume-dat-unreadable"))

    def test_resume_of_a_v2_torrent_is_identified_by_its_v2_hash(self) -> None:
        """libtorrent 2 write_resume_data.cpp writes ``info-hash`` (v1, 20 bytes) and ``info-hash2`` (v2, 32 bytes) for
        every torrent; the version a torrent does not have is all zero (info_hash_t::has_v1 / has_v2)."""
        v1, v2 = b"\x11" * 20, b"\x22" * 32
        for name, first, second, expected in (
            ("v2", bytes(20), v2, (v2.hex(), v2.hex())),
            ("hybrid", v1, v2, (v1.hex(), v2.hex())),
            ("v1", v1, bytes(32), (v1.hex(), None)),
            ("none", bytes(20), bytes(32), ("", None)),
            ("short", bytes(20), v2[:-1], ("", None)),
        ):
            with self.subTest(name=name):
                data = b"d9:info-hash20:%s10:info-hash2%d:%s4:name%d:%se" % (first, len(second), second, len(name), name.encode())
                (row,) = p2p.resume_rows(self.write(f"Users/lee/AppData/Local/qBittorrent/BT_backup/{name}.fastresume", data))
                self.assertEqual((row.details["name"], row.details["info_hash"], row.details.get("info_hash_v2")), (name, *expected))

    def test_frostwire_resume_takes_the_name_from_the_embedded_torrent(self) -> None:
        self.write("Users/lee/.frostwire5/libtorrent/a.resume", b"d9:info-hash20:%s4:infod4:name6:in.isoee" % (b"\x01" * 20))
        self.write("Users/lee/.frostwire5/libtorrent/list.resume", b"le")
        self.write("Users/lee/Documents/unrelated.resume", b"d4:name1:xe")
        rows = {Path(r.path).name: r for r in self.collect()}
        self.assertEqual(set(rows), {"a.resume", "list.resume"})
        self.assertEqual((rows["a.resume"].details["name"], rows["a.resume"].details["info_hash"], rows["a.resume"].details["client"]), ("in.iso", "01" * 20, "frostwire"))
        self.assertEqual(rows["list.resume"].details["reason_code"], "resume-not-a-dictionary")

    def test_text_file_encodings(self) -> None:
        """Older eMule versions wrote ANSI files, later ones UTF-16LE with a BOM or UTF-8 with a BOM."""
        body = "report 검색\r\n\r\nsecond\r\n"
        for name, data in {
            "cp949": body.encode("cp949"),
            "utf-8 bom": b"\xef\xbb\xbf" + body.encode(),
            "utf-16 bom": b"\xff\xfe" + body.encode("utf-16-le"),
            "utf-16be bom": b"\xfe\xff" + body.encode("utf-16-be"),
            "utf-16 no bom": body.encode("utf-16-le"),
        }.items():
            with self.subTest(name):
                rows = p2p.search_string_rows(self.write("AC_SearchStrings.dat", data))
                self.assertEqual([(r.details["term"], r.details["list_position"]) for r in rows], [("report 검색", 0), ("second", 2)])

    def test_preferences_only_from_the_emule_section(self) -> None:
        ini = b"[Statistics]\r\nNick=wrong\r\n[eMule]\r\nNick=\xc7\xd5\xbc\xba\r\nTempDir=E:\\Temp=1\r\nnick=second\r\n"
        self.write("Users/lee/portable/config/preferences.ini", ini)
        self.assertEqual(self.collect(), [])  # another program's config folder
        self.write("Users/lee/portable/config/known.met", b"\x0e" + bytes(4))
        (row,) = self.collect()
        self.assertEqual((row.details["nick"], row.details["temp_dir"], row.details["user"]), ("합성", "E:\\Temp=1", "lee"))

    def test_user_is_read_below_the_evidence_root(self) -> None:
        case = self.root / "Users" / "examiner" / "case"
        self.assertEqual(p2p.user_of(case / "Documents and Settings" / "kim" / "a.torrent", case), "kim")
        self.assertEqual(p2p.user_of(case / "loose" / "a.torrent", case), "")
        self.assertEqual(p2p.user_of(case / "Users" / "a.torrent", case), "")


if __name__ == "__main__":
    unittest.main()
