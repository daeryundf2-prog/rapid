"""Ends of carved JPEG, GIF, PDF, SQLite and RAR candidates, against files made by other encoders."""

from __future__ import annotations

import contextlib
import io
import json
import random
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core.carving import (
    SIGNATURES,
    CarvingError,
    _scan_source,
    run_bounded_carving,
)

try:
    from PIL import Image
except ImportError:  # pragma: no cover - optional dependency
    Image = None

SLACK = b"\xe5" * 300


def carve(data: bytes, kind: str) -> list[tuple[int, int, str]]:
    """``(start, end, status)`` of the candidates of one kind."""
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "unallocated.bin"
        path.write_bytes(data)
        entries, _scanned = _scan_source(
            path, read_limit=len(data), source_root=path.parent, output_dir=path.parent, extract=False,
            max_carve_bytes=1 << 24, remaining=50, signatures=SIGNATURES,
        )
    return [(entry["offset"], entry["end_offset"], entry["status"]) for entry in entries if entry["kind"] == kind]


class RarTests(unittest.TestCase):
    def test_rar4_and_rar5_markers(self) -> None:
        """RAR technote: marker 52 61 72 21 1A 07 00 (RAR 1.5 to 4) then CRC, type 0x73 of the archive header; RAR 5 ends in 01 00."""
        for name, header in (("rar4", "526172211a0700cf907300000d00000000000000"), ("rar5", "526172211a070100f3e1826e0b01")):
            with self.subTest(name):
                data = bytes.fromhex(header) + SLACK
                self.assertEqual(carve(data, "rar"), [(0, len(data), "bounded-header-candidate")])
        self.assertEqual(carve(bytes.fromhex("526172211a0702") + SLACK, "rar"), [(0, 0, "false-positive-rejected")])


def noise_image(mode: str = "RGB", size: tuple[int, int] = (64, 64)):
    return Image.frombytes(mode, size, random.Random(3).randbytes(size[0] * size[1] * len(mode)))


@unittest.skipIf(Image is None, "Pillow is not installed")
class GifTests(unittest.TestCase):
    """GIF89a specification: the trailer 0x3B ends the block stream; the same byte is ordinary data elsewhere."""

    def gif(self) -> bytes:
        out = io.BytesIO()
        frames = [noise_image(), noise_image("RGB", (64, 64)).transpose(Image.Transpose.ROTATE_90)]
        frames[0].save(out, "GIF", save_all=True, append_images=frames[1:], comment=b"a;b")
        return out.getvalue()

    def test_image_ends_at_the_trailer_block(self) -> None:
        data = self.gif()
        self.assertGreater(data.count(b"\x3b"), 3)
        self.assertEqual(carve(data + SLACK, "gif"), [(0, len(data), "footer-validated")])

    def test_cut_and_damaged_images_do_not_claim_a_footer(self) -> None:
        data = self.gif()
        self.assertEqual(carve(data[:4000], "gif"), [(0, 4000, "bounded-no-footer")])
        self.assertEqual(carve(data[:-1] + SLACK, "gif"), [(0, len(data) - 1, "bounded-no-footer")])

    def test_text_that_names_the_format_is_rejected(self) -> None:
        self.assertEqual(carve(b"GIF89a or image/png; other text" + SLACK, "gif"), [(0, 0, "false-positive-rejected")])


@unittest.skipIf(Image is None, "Pillow is not installed")
class JpegTests(unittest.TestCase):
    """ITU-T T.81 B.1.1: segments carry their length, and only a marker outside them ends the image."""

    def with_thumbnail(self, **options: object) -> tuple[bytes, bytes]:
        thumbnail = io.BytesIO()
        noise_image(size=(16, 16)).save(thumbnail, "JPEG")
        out = io.BytesIO()
        noise_image().save(out, "JPEG", exif=b"Exif\0\0" + b"II*\0\x08\0\0\0" + bytes(6) + thumbnail.getvalue(), **options)
        return out.getvalue(), thumbnail.getvalue()

    def test_the_end_of_the_exif_thumbnail_is_not_the_end_of_the_photo(self) -> None:
        for options in ({}, {"progressive": True}, {"restart_marker_blocks": 2}):
            with self.subTest(options):
                data, thumbnail = self.with_thumbnail(**options)
                inner = data.index(thumbnail)
                self.assertLess(inner + len(thumbnail), len(data))
                self.assertEqual(
                    carve(data + SLACK, "jpeg"),
                    [(0, len(data), "footer-validated"), (inner, inner + len(thumbnail), "footer-validated")],
                )

    def test_cut_and_damaged_photos_do_not_claim_a_footer(self) -> None:
        data, _thumbnail = self.with_thumbnail()
        self.assertEqual(carve(data[:-2], "jpeg")[0], (0, len(data) - 2, "bounded-no-footer"))
        table = data.index(b"\xff\xdb", 600)
        self.assertEqual(carve(data[:table] + b"\0\0" + data[table + 2 :] + SLACK, "jpeg")[0], (0, len(data), "bounded-no-footer"))


def pdf_section(start: int, number: int, body: bytes, trailer: bytes = b"") -> bytes:
    """One object, a cross-reference section for it, and a trailer; ``start`` is the file offset of the section."""
    obj = b"%d 0 obj\n%s\nendobj\n" % (number, body)
    xref = start + len(obj)
    return obj + (
        b"xref\n%d 1\n%010d 00000 n \ntrailer\n<< /Size 9 /Root 1 0 R %s>>\nstartxref\n%d\n%%%%EOF" % (number, start, trailer, xref)
    )


class PdfTests(unittest.TestCase):
    """ISO 32000-1 7.5.5: the number after ``startxref`` is the offset of the last cross-reference section."""

    def base(self, body: bytes = b"<< /Type /Catalog >>") -> bytes:
        header = b"%PDF-1.7\n"
        return header + pdf_section(len(header), 1, body)

    def test_incremental_updates_belong_to_the_file(self) -> None:
        data = self.base()
        for number in (2, 3):
            data += b"\n"
            data += pdf_section(len(data), number, b"(signature or later edit)", b"/Prev 45 ")
        self.assertEqual(data.count(b"%%EOF"), 3)
        self.assertEqual(carve(b"\0" * 700 + data + SLACK, "pdf"), [(700, 700 + len(data), "footer-validated")])

    def test_linearized_file_does_not_end_with_its_first_page(self) -> None:
        """Annex F.3: the first-page section ends with ``startxref 0``; the last ``startxref`` names that section."""
        head = b"%PDF-1.5\n1 0 obj\n<< /Linearized 1 >>\nendobj\n"
        first = head + b"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 9 >>\nstartxref\n0\n%%EOF\n"
        data = first + b"2 0 obj\n(other pages)\nendobj\nxref\n0 1\n0000000000 65535 f \ntrailer\n<< >>\n"
        data += b"startxref\n%d\n%%%%EOF" % len(head)
        self.assertEqual(carve(data + SLACK, "pdf"), [(0, len(data), "footer-validated")])
        self.assertEqual(carve(first + SLACK, "pdf"), [(0, len(first) - 1, "bounded-no-footer")])

    def test_neighbouring_files_stay_apart(self) -> None:
        one, two = self.base(), self.base(b"<< /Type /Catalog /Lang (ko) >>")
        for second in (one, two):
            with self.subTest(size=len(second)):
                self.assertEqual(
                    carve(one + b"\n" + second + SLACK, "pdf"),
                    [(0, len(one), "footer-validated"), (len(one) + 1, len(one) + 1 + len(second), "footer-validated")],
                )

    def test_cross_reference_stream(self) -> None:
        """7.5.8: from PDF 1.5 the section may be a stream object, so the offset names ``N G obj``."""
        head = b"%PDF-1.5\n"
        data = head + b"7 0 obj\n<< /Type /XRef >>\nstream\n\nendstream\nendobj\nstartxref\r\n%d\r\n%%%%EOF" % len(head)
        self.assertEqual(carve(data + SLACK, "pdf"), [(0, len(data), "footer-validated")])


class SqliteTests(unittest.TestCase):
    """SQLite file format 1.3.7: the in-header size counts only when non-zero and the change counter equals field 92."""

    def database(self) -> bytes:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "x.db"
            with contextlib.closing(sqlite3.connect(path, isolation_level=None)) as connection:
                connection.execute("CREATE TABLE t(a)")
                connection.execute("INSERT INTO t VALUES('kept')")
            return path.read_bytes()

    def test_declared_size(self) -> None:
        data = self.database()
        self.assertEqual(carve(data + SLACK, "sqlite"), [(0, len(data), "length-field")])

    def test_wal_page_one_frames_are_not_standalone_databases(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "x.db"
            with contextlib.closing(sqlite3.connect(path, isolation_level=None)) as connection:
                connection.execute("PRAGMA page_size=1024")
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("CREATE TABLE t(a)")
                connection.execute("INSERT INTO t VALUES ('한글')")
                connection.execute("PRAGMA user_version=2")
                wal = Path(f"{path}-wal").read_bytes()
            database = path.read_bytes()
        frames = [at + 24 for at in range(32, len(wal), 1024 + 24) if wal[at : at + 4] == b"\0\0\0\1"]
        self.assertGreaterEqual(len(frames), 2)
        self.assertEqual(
            carve(wal + database, "sqlite"),
            [(at, at, "false-positive-rejected") for at in frames] + [(len(wal), len(wal) + len(database), "length-field")],
        )
        self.assertEqual(carve(wal[:56] + database, "sqlite"), [(56, 56 + len(database), "length-field")])

    def test_revision_three_reuses_standalone_databases_but_rescans_wal_frames(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            db = base / "x.db"
            with contextlib.closing(sqlite3.connect(db, isolation_level=None)) as connection:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("CREATE TABLE t(a)")
                wal = Path(f"{db}-wal").read_bytes()
            for name, data in (("db", db.read_bytes()), ("embedded", SLACK + db.read_bytes()), ("wal", wal)):
                root = base / name
                root.mkdir()
                (root / "source.bin").write_bytes(data)
                out = root / "out" if name != "wal" else base / "out"
                with patch("rapidtriage.core.carving.candidates._sqlite_wal_frame", return_value=False):
                    first = run_bounded_carving(root, out, kinds=["sqlite"], extract=True)
                saved = Path(first["entries"][0]["extracted_path"])
                checkpoint = Path(first["resume"]["checkpoint_path"])
                state = json.loads(checkpoint.read_bytes())
                state["result_revision"] = 3
                checkpoint.write_text(json.dumps(state), encoding="utf-8")
                resumed = run_bounded_carving(root, out, kinds=["sqlite"], extract=True, resume=True)
                if name == "wal":
                    self.assertEqual(resumed["entries"][0]["rejected_reason"], "sqlite-wal-frame")
                    self.assertEqual(resumed["resume"]["read_again"]["missing_candidate_count"], 1)
                else:
                    self.assertTrue(resumed["resume"]["resumed_from_checkpoint"])
                    self.assertEqual(first["entries"], resumed["entries"])
                    saved.write_bytes(b"changed")
                    checkpoint.write_text(json.dumps(state), encoding="utf-8")
                    with self.assertRaises(CarvingError):
                        run_bounded_carving(root, out, kinds=["sqlite"], extract=True, resume=True)

    def test_size_left_by_an_old_writer_is_not_the_length(self) -> None:
        data = self.database()
        for name, field in (("never written", bytes(4)), ("stale", (1).to_bytes(4, "big"))):
            with self.subTest(name):
                old = data[:28] + field + data[32:92] + (77).to_bytes(4, "big") + data[96:]
                with tempfile.TemporaryDirectory() as temp:
                    path = Path(temp) / "old.db"
                    path.write_bytes(old)
                    with contextlib.closing(sqlite3.connect(path)) as connection:
                        self.assertEqual(connection.execute("SELECT a FROM t").fetchall(), [("kept",)])
                self.assertEqual(carve(old + SLACK, "sqlite"), [(0, len(old) + len(SLACK), "bounded-header-candidate")])


@unittest.skipIf(Image is None, "Pillow is not installed")
class PngTests(unittest.TestCase):
    def test_thumbnail_does_not_end_the_outer_image(self):
        from PIL.PngImagePlugin import PngInfo

        inner = io.BytesIO()
        noise_image(size=(16, 16)).save(inner, "PNG")
        info = PngInfo()
        info.add(b"thMb", inner.getvalue())
        out = io.BytesIO()
        noise_image().save(out, "PNG", pnginfo=info)
        data = out.getvalue()
        self.assertEqual(carve(data + SLACK, "png")[0], (0, len(data), "footer-validated"))
        self.assertEqual(carve(data[:-12], "png")[0][2], "bounded-no-footer")

    def test_a_damaged_chunk_does_not_run_past_the_end(self):
        out = io.BytesIO()
        noise_image().save(out, "PNG")
        data = out.getvalue()
        for name, at, new in (("length into the slack", 33, b"\0\0\x77\0"), ("length past the window", 33, b"\x7f\0\0\0"), ("type", 37, b"\0\0\0\0")):
            with self.subTest(name):
                damaged = data[:at] + new + data[at + len(new) :]
                self.assertEqual(carve(damaged + bytes(100_000), "png")[0][:2], (0, len(data)))
