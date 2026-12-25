import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core.archive_image import ArchiveImageExtractionResult
from rapidtriage.core.run.input_preparation import prepare_run_input_root


def identity(path):
    info = path.stat()
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, stat.S_IFMT(info.st_mode))


class ApprovedImageTests(unittest.TestCase):
    def test_replacement_does_not_reach_image_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp).resolve() / "sample.iso"
            source.write_bytes(b"approved")
            approved = {str(source): identity(source)}
            replacement = source.with_name("replacement")
            replacement.write_bytes(b"revision")
            replacement.replace(source)
            with patch("rapidtriage.core.run.input_preparation.extract_archive_image_to_directory") as reader:
                with self.assertRaisesRegex((ValueError, OSError), "changed|identity|approved"):
                    prepare_run_input_root(source, input_kind=None, output_dir=source.parent, approved_inputs=approved)
                reader.assert_not_called()

    def test_image_reader_gets_the_original_approved_path_and_nothing_is_copied(self):
        # PR #198 review P1: no private copy of the evidence image (disk, kill -9 leftovers,
        # checkpoints bound to a temp path); the reader opens the approved segments in place.
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as scratch:
            source = Path(tmp).resolve() / "sample.iso"
            source.write_bytes(b"approved")
            approved = {str(source): identity(source)}

            def read_image(path, stage_dir):
                self.assertEqual(path, source)
                self.assertEqual(list(Path(scratch).iterdir()), [])
                return ArchiveImageExtractionResult(path, stage_dir, stage_dir / "filesystem", "test", ())

            with patch("tempfile.tempdir", scratch), \
                    patch("rapidtriage.core.run.input_preparation.extract_archive_image_to_directory", side_effect=read_image) as reader:
                root, result = prepare_run_input_root(source, input_kind=None, output_dir=source.parent, approved_inputs=approved)
            reader.assert_called_once()
            self.assertEqual(root.source_path, str(source))
            self.assertEqual(result.source_path, source)

    def test_a_segment_changed_while_the_reader_runs_is_reported(self):
        from rapidtriage.core.run.approved_image import approved_image

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp).resolve() / "sample.001"
            part = source.with_suffix(".002")
            source.write_bytes(b"first")
            part.write_bytes(b"second")
            approved = {str(path): identity(path) for path in (source, part)}
            with self.assertRaisesRegex(OSError, "changed"):
                with approved_image(source, approved) as image_path:
                    self.assertEqual(image_path, source)
                    part.write_bytes(b"updated revision")

    def test_new_split_member_is_refused_before_snapshot(self):
        from rapidtriage.core.run.approved_image import approved_image

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp).resolve() / "sample.Ex01"
            source.write_bytes(b"first")
            approved = {str(source): identity(source)}
            source.with_suffix(".Ex02").write_bytes(b"new member")
            with self.assertRaisesRegex(OSError, "segment set changed"):
                with approved_image(source, approved):
                    self.fail("unapproved set reached the consumer")

    def test_approved_segment_spelling_opens_once_on_case_insensitive_storage(self):
        from rapidtriage.api.app.models import RunCreateRequest
        from rapidtriage.api.app.run_inputs import run_request_from_body
        from rapidtriage.core.run.approved_image import approved_image

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            selected = folder / "Tiny.E01"
            selected.write_bytes(b"first")
            selected.with_suffix(".E02").write_bytes(b"second")
            alias = folder / "tiny.e01"
            if not alias.exists():
                self.skipTest("requires case-insensitive storage")
            request = run_request_from_body(RunCreateRequest(root=str(alias), mode="fraud"))
            with approved_image(Path(request.approved_root), request.approved_inputs) as staged:
                self.assertEqual(staged.read_bytes(), b"first")
                self.assertEqual(staged.with_suffix(".E02").read_bytes(), b"second")
                self.assertEqual(len(list(staged.parent.iterdir())), 2)


class EwfSegmentSetTests(unittest.TestCase):
    """PR #198 review P1: EnCase segments after E99 (EAA, EAB, ...) belong to the approved set."""

    def build(self, folder: Path, suffixes: list[str]) -> Path:
        for suffix in suffixes:
            (folder / f"disk{suffix}").write_bytes(suffix.encode())
        return folder / "disk.E01"

    def test_segments_past_e99_are_listed_approved_and_checked(self):
        from rapidtriage.core.run.approved_image import (
            approved_image,
            image_input_paths,
        )

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            suffixes = [f".E{number:02d}" for number in range(1, 100)] + [".EAA", ".EAB"]
            source = self.build(folder, suffixes)
            (folder / "disk.zip").write_bytes(b"not a segment")
            (folder / "disk.EAD").write_bytes(b"after a gap")
            members = image_input_paths(source)
            self.assertEqual([member.suffix for member in members], suffixes)
            approved = {str(member): identity(member) for member in members}
            with approved_image(source, approved) as image_path:
                self.assertEqual(image_path, source)
            (folder / "disk.EAC").write_bytes(b"appended")
            with self.assertRaisesRegex(OSError, "segment set changed"):
                with approved_image(source, approved):
                    self.fail("an appended segment reached the reader")

    def test_ex01_family_continues_with_letters(self):
        from rapidtriage.core.run.approved_image import ewf_segment_suffixes

        suffixes = list(ewf_segment_suffixes(".Ex01"))
        self.assertEqual(suffixes[98:101], [".Ex99", ".ExAA", ".ExAB"])
        self.assertEqual(list(ewf_segment_suffixes(".E01"))[98 + 676:98 + 678], [".EZZ", ".FAA"])
