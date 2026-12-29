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

    def test_folders_every_volume_has_do_not_hide_the_system_volume(self):
        names = self.sentinels | {'$recycle.bin', 'system volume information'}
        rows = self.rows('C/Users/x', 'C/$Recycle.Bin/y', 'D/$RECYCLE.BIN/z', 'D/System Volume Information/t', 'D/Data/u')
        self.assertEqual(detect_volume_prefix([self.root], rows, names)[0], str(self.root / 'C'))

    def test_an_mft_beside_another_volume_does_not_hide_the_system_volume(self):
        rows = self.rows('C/Users/x', 'C/$MFT', 'D/$MFT', 'D/Data/u')
        self.assertEqual(detect_volume_prefix([self.root], rows, self.sentinels | {'$mft'})[0], str(self.root / 'C'))

    def test_only_a_competing_system_tree_disqualifies_a_partial_copy(self):
        for prefix in ("", "C", "case/C"):
            volume = self.root / prefix
            for marker in ("windows", "users"):
                with self.subTest(prefix=prefix, marker=marker):
                    names = frozenset({marker, "$mft"})
                    rows = self.rows(*(str(volume / path) for path in ("$MFT", "ProgramData/x.txt", "inetpub/y.log")))
                    self.assertEqual(detect_volume_prefix([self.root], rows, names, mft_root=volume), (str(volume), "source-mft"))
                    rows += self.rows(f"other/{marker}/file")
                    self.assertIsNone(detect_volume_prefix([self.root], rows, names, mft_root=volume)[0])

    def test_data_only_volume_can_use_its_source_mft(self):
        rows = self.rows('D/$MFT', 'D/Data/report.txt', 'E/$MFT')
        self.assertEqual(detect_volume_prefix([self.root], rows, frozenset({'$mft'}), mft_root=self.root / 'D')[0], str(self.root / 'D'))

    def test_an_exported_mft_cannot_identify_its_own_directory(self):
        rows = self.rows('C/Users/x', 'C/$MFT', 'meta/$MFT')
        names = self.sentinels | {'$mft'}
        self.assertEqual(detect_volume_prefix([self.root], rows, names, mft_root=self.root / 'meta')[0], str(self.root / 'C'))
        rows += self.rows('meta/Data/report.txt')
        self.assertIsNone(detect_volume_prefix([self.root], rows, names, mft_root=self.root / 'meta')[0])

    def test_an_exported_mft_beside_no_files_still_finds_the_one_volume(self):
        rows = self.rows('C/Users/x', 'meta/$MFT')
        self.assertEqual(detect_volume_prefix([self.root], rows, self.sentinels, mft_root=self.root / 'meta')[0], str(self.root / 'C'))
        rows += self.rows('meta/Data/report.txt')
        self.assertIsNone(detect_volume_prefix([self.root], rows, self.sentinels, mft_root=self.root / 'meta')[0])

    def test_selected_mft_wins_regardless_of_sample_order_or_file_count(self):
        for number in range(10):
            volume = self.root / f'volume-{number}'
            rows = self.rows(f'{volume}/Users/a.txt', *[f'other/Users/{i}.txt' for i in range(number + 1)])
            for sample in (rows, rows[::-1]):
                with self.subTest(volume=volume, first=sample[0]):
                    self.assertEqual(
                        detect_volume_prefix([self.root], sample, self.sentinels, mft_root=volume)[0],
                        str(volume),
                    )
