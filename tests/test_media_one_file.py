from __future__ import annotations

import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PIL import Image

from rapidtriage.artifacts.media import provider
from rapidtriage.core import artifacts


def picture(width: int) -> bytes:
    data = io.BytesIO()
    with Image.new("RGB", (width, 2)) as image:
        image.save(data, format="PNG")
    return data.getvalue()


class OneFileTests(unittest.TestCase):
    """A photo that is replaced between the read of its digests and that of its facts."""

    def collect(self, replacements: int) -> tuple[list[dict[str, object]], dict[int, str]]:
        contents = {width: picture(width) for width in range(3, 3 + 1 + replacements)}
        widths = iter(contents)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "evidence"
            root.mkdir()
            photo = root / "photo.png"
            photo.write_bytes(contents[next(widths)])
            build = provider.build_image_record

            def replaced(path: Path, **known: object) -> object:
                width = next(widths, None)
                if width is not None:
                    other = Path(folder) / "other"
                    other.write_bytes(contents[width])
                    other.replace(photo)
                return build(path, **known)

            with patch.object(provider, "build_image_record", replaced):
                rows = artifacts.run_artifact_collection(root, kind="media-image", use_cache=False)["artifacts"]
        return rows, {width: hashlib.sha256(data).hexdigest() for width, data in contents.items()}

    def test_the_digest_and_the_size_are_of_the_same_file(self) -> None:
        rows, digests = self.collect(1)
        self.assertEqual([(row["details"]["width"], row["details"]["hashes"]["sha256"]) for row in rows], [(4, digests[4])])

    def test_a_photo_that_keeps_changing_is_reported(self) -> None:
        rows, _digests = self.collect(2)
        self.assertEqual([(row["artifact_type"], row["details"]["reason"]) for row in rows], [("collection-error", "changed during collection")])


if __name__ == "__main__":
    unittest.main()
