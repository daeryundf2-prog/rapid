import unittest
from pathlib import Path

from rapidtriage.api.app.files_ntfs import detect_volume_prefix


class VolumePrefixTests(unittest.TestCase):
    root = Path.cwd() / 'synthetic-stage'
    sentinels = frozenset({'users', 'windows'})

    def rows(self, *paths):
        return [{'path': str(self.root / p)} for p in paths]

    def test_single_volume(self):
        for prefix in ('', 'A', 'B', 'stage/1', 'stage/2', 'x/y/z'):
            with self.subTest(prefix=prefix):
                rows = self.rows(str(Path(prefix) / 'Users' / 'file.txt'))
                self.assertEqual(detect_volume_prefix([self.root], rows, self.sentinels)[0], str(self.root / prefix))

    def test_two_volumes_need_a_source(self):
        rows = self.rows('A/Users/x', 'A/Users/y', 'B/Users/x')
        self.assertIsNone(detect_volume_prefix([self.root], rows, self.sentinels)[0])
        self.assertEqual(detect_volume_prefix([self.root], rows, self.sentinels, mft_root=self.root / 'B')[0], str(self.root / 'B'))
