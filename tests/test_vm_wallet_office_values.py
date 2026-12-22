"""VMware configurations, wallet files and Office Backstage items.

Sources: VMware ``deviceType`` settings; Electrum ``storage.py`` and ``json_db.py``; Bitcoin Core wallet key records.
"""

from __future__ import annotations

import base64
import json
import unittest
from unittest import mock

from rapidtriage.artifacts.windows.system_extras import wallets
from rapidtriage.artifacts.windows.system_extras.office_backstage import (
    parse_backstage_json,
)
from rapidtriage.artifacts.windows.system_extras.virtual_machines import vmx_records
from rapidtriage.artifacts.windows.system_extras.wallets import (
    electrum_wallet_record,
    wallet_dat_record,
)
from tests.test_export_row_readers import TemporaryRoot


class MachineAndWalletTests(TemporaryRoot):
    def test_a_cd_drive_is_not_a_disk(self) -> None:
        text = 'scsi0:0.fileName = "disk.vmdk"\nide1:0.fileName = "auto detect"\nide1:0.deviceType = "cdrom-raw"\nsata0:1.fileName = "C:\\tools.iso"\nsata0:1.deviceType = "cdrom-image"\n'
        [record] = vmx_records(self.write("vm.vmx", text), "p", self.root)
        self.assertEqual(record.details["disk_paths"], ["disk.vmdk"])

    def test_electrum_files(self) -> None:
        wallet = json.dumps({"use_encryption": True, "addresses": {"receiving": ["bc1q" + "a" * 30], "change": []}})
        patch = ',\n{"op": "add", "path": "/labels/x", "value": "y"}'
        for data, expected in (
            (wallet, ("electrum-json", True, 1)),
            (wallet + patch, ("electrum-json", True, 1)),
            (base64.b64encode(b"BIE1\x02" + bytes(60)), ("electrum-encrypted", True, 0)),
            (base64.b64encode(b"BIE2\x03" + bytes(60)), ("electrum-encrypted", True, 0)),
        ):
            details = electrum_wallet_record(self.write("w", data), "p", self.root, ("electrum", "Electrum")).details
            self.assertEqual((details["wallet_format"], details["encrypted"], details["public_address_count"]), expected)

    def test_a_key_record_behind_the_scanned_part_is_unknown_not_absent(self) -> None:
        path = self.write("wallet.dat", b"SQLite format 3\0" + bytes(100) + b"\x04mkey")
        product = ("bitcoin-core", "Bitcoin Core")
        for limit, expected in ((1000, True), (50, None)):
            with mock.patch.object(wallets, "WALLET_MKEY_SCAN_BYTES", limit):
                self.assertIs(wallet_dat_record(path, "p", self.root, product=product).details["encrypted"], expected)
        path.write_bytes(b"SQLite format 3\0" + bytes(100))
        self.assertIs(wallet_dat_record(path, "p", self.root, product=product).details["encrypted"], False)

    def test_backstage_times_keep_their_meaning(self) -> None:
        items = [
            {"url": "https://a.example/x.docx", "LastAccessedTime": "2024-01-02T00:00:00Z"},
            {"url": "https://a.example/y.docx", "LastAccessedTime": "2024-01-02T00:00:00Z", "LastModifiedTime": "2024-01-01T00:00:00Z"},
        ]
        path = self.write("c.json", json.dumps(items))
        rows = [record.details for record in parse_backstage_json(path, "p", user="a", office_version="16.0")]
        self.assertEqual(
            [(row["timestamp"], row["timestamp_kind"], row["modified_at"], row["last_used_at"]) for row in rows],
            [("2024-01-02T00:00:00Z", "last-used", "", "2024-01-02T00:00:00Z"), ("2024-01-01T00:00:00Z", "modified", "2024-01-01T00:00:00Z", "2024-01-02T00:00:00Z")],
        )

    def test_every_ethereum_keystore_file_counts(self) -> None:
        """go-ethereum accounts/keystore keyFileName: ``UTC--<time>--<address>``."""
        for number in range(45):
            self.write(f"Users/kim/AppData/Roaming/Ethereum/keystore/UTC--2024-01-01T00-00-00.0Z--{number:040x}", "{}")
        [row] = [record.details for record in wallets.collect_wallets_in_homes(self.root, "p", set())]
        self.assertEqual((row["file_count"], row["public_address_count"], len(row["public_addresses"])), (45, 45, 20))


if __name__ == "__main__":
    unittest.main()
