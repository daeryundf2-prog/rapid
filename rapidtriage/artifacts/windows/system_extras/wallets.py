"""Desktop and browser-extension crypto wallet presence."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import read_prefix
from ..._walk import iter_evidence_paths
from ..common import isoformat_from_timestamp, iter_windows_user_homes
from .values import (
    APPDATA_LOCAL,
    APPDATA_ROAMING,
    MAX_DIR_FILES,
    MAX_JSON_BYTES,
    base_details,
    file_mtime,
    file_size,
    folder_entries,
    make_record,
    user_of,
)

WALLET_MKEY_SCAN_BYTES = 16 * 1024 * 1024
MAX_PUBLIC_ADDRESSES = 20

# Desktop wallets: (product id, Korean/English name, path under the user home, kind of entry).
DESKTOP_WALLETS: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    ("bitcoin-core", "Bitcoin Core", (*APPDATA_ROAMING, "Bitcoin", "wallets"), "dir"),
    ("electrum", "Electrum", (*APPDATA_ROAMING, "Electrum", "wallets"), "electrum-dir"),
    ("electrum-ltc", "Electrum-LTC", (*APPDATA_ROAMING, "Electrum-LTC", "wallets"), "electrum-dir"),
    ("exodus", "Exodus", (*APPDATA_ROAMING, "Exodus", "exodus.wallet"), "dir"),
    ("ledger-live", "Ledger Live", (*APPDATA_ROAMING, "Ledger Live", "app.json"), "file"),
    ("atomic", "Atomic Wallet", (*APPDATA_ROAMING, "atomic", "Local Storage", "leveldb"), "dir"),
    ("wasabi", "Wasabi Wallet", (*APPDATA_ROAMING, "WalletWasabi", "Client", "Wallets"), "dir"),
    ("ethereum-keystore", "Ethereum keystore(geth)", (*APPDATA_ROAMING, "Ethereum", "keystore"), "keystore-dir"),
    ("monero", "Monero GUI", ("Documents", "Monero", "wallets"), "dir"),
    ("coinomi", "Coinomi", (*APPDATA_LOCAL, "Coinomi", "Coinomi", "wallets"), "dir"),
    ("guarda", "Guarda", (*APPDATA_ROAMING, "Guarda", "Local Storage", "leveldb"), "dir"),
    ("jaxx-liberty", "Jaxx Liberty", (*APPDATA_ROAMING, "com.liberty.jaxx", "IndexedDB"), "dir"),
)
# Chromium extension IDs of wallet extensions (Chrome Web Store detail URLs, see the R5 L2
# known-limitations section). Firefox stores extensions under per-profile random UUIDs: not mapped.
WALLET_EXTENSIONS: dict[str, tuple[str, str]] = {
    "nkbihfbeogaeaoehlefnkodbefgpgknn": ("metamask", "MetaMask"),
    "bfnaelmomeimhlpmgjnjophhpkkoljpa": ("phantom", "Phantom"),
    "jblndlipeogpafnldhgmapagcccfchpi": ("kaikas", "Kaikas(Klaytn/Kaia)"),
    "hnfanknocfeofbddgcijnmhnfnkdnaad": ("coinbase-wallet", "Coinbase Wallet"),
    "egjidjbpglichdcondbcbdnbeeppgdph": ("trust-wallet", "Trust Wallet"),
    "fhbohimaelbohpjbbldcngcnapndodjp": ("binance-wallet", "Binance Wallet"),
    "ibnejdfjmmkpcnlpebklmnkoeoihofec": ("tronlink", "TronLink"),
    "fnjhmkhhmkbjkkabndcnnogagogbneec": ("ronin", "Ronin Wallet"),
    "dmkamcknogkgcdfhhbddcghachkejeap": ("keplr", "Keplr"),
    "mcohilncbfahbmgdjkbpemcciiolgcge": ("okx-wallet", "OKX Wallet"),
    "acmacodkjbdgmoleebolmdjonilkdbch": ("rabby", "Rabby"),
    "aholpfdialjgjfhomihkjbmgjidlcdno": ("exodus-web3", "Exodus Web3"),
}
WALLET_EXTENSION_CONTAINERS = {
    "local extension settings": "local-extension-settings",
    "sync extension settings": "sync-extension-settings",
    "extensions": "extension-package",
}
INDEXEDDB_EXTENSION = re.compile(r"^chrome-extension_(?P<id>[a-p]{32})_0\.indexeddb\.(?:leveldb|blob)$")
BDB_BTREE_MAGIC = 0x00053162
ETH_KEYSTORE_ADDRESS = re.compile(r"--(?P<address>[0-9a-fA-F]{40})$")


def _wallet_details(path: Path, root: Path, *, product: str, product_label: str, wallet_kind: str) -> dict[str, object]:
    details = base_details(path, source_format="crypto-wallet", recovery_method="inventory", hashes=False)
    details.update(
        {
            "user": user_of(path, root),
            "wallet_product": product,
            "wallet_product_label": product_label,
            "wallet_kind": wallet_kind,
            "wallet_kind_label": {"desktop": "데스크톱 지갑", "browser-extension": "브라우저 확장 지갑", "file": "지갑 파일"}.get(wallet_kind, wallet_kind),
            "wallet_path": str(path.resolve()),
            "secret_values_stored": False,
            "label": f"암호화폐 지갑 존재({product_label})",
            "evidence_note": "정책상 개인키·시드·xprv·키스토어 내용은 읽거나 저장하지 않습니다. 존재·위치·크기·형식·암호화 표시(평문 Electrum은 공개 주소)만 기록합니다.",
        }
    )
    return details


def _dir_summary(path: Path) -> dict[str, object]:
    files = []
    for index, item in enumerate(iter_evidence_paths(path, "*")):
        if index >= MAX_DIR_FILES:
            break
        if item.is_file():
            files.append(item)
    times = []
    for item in files:
        try:
            times.append(item.stat().st_mtime)
        except OSError:
            continue
    newest = max(times, default=None)
    return {
        "file_count": len(files),
        "total_size": sum(file_size(item) or 0 for item in files),
        "file_names": sorted(item.name for item in files)[:30],
        "source_file_mtime": isoformat_from_timestamp(newest) or "" if newest else "",
    }


def wallet_db_format(head: bytes) -> str:
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if len(head) >= 16 and int.from_bytes(head[12:16], "little") == BDB_BTREE_MAGIC:
        return "berkeley-db"
    return "unknown"


def wallet_dat_record(path: Path, provider: str, root: Path, *, product: tuple[str, str]) -> ArtifactRecord | None:
    head = read_prefix(path, 16)
    db_format = wallet_db_format(head)
    if db_format == "unknown" and path.name.lower() == "wallet.dat" and len(head) < 16:
        return None
    # ``mkey`` (master key record) present = wallet passphrase set; only the flag is kept.
    scan = read_prefix(path, WALLET_MKEY_SCAN_BYTES) if db_format != "unknown" else b""
    details = _wallet_details(path, root, product=product[0], product_label=product[1], wallet_kind="file")
    details.update(
        {
            "wallet_format": db_format,
            # WHY: evidence claim: a key record behind the scanned part would be missed, so its absence is then unknown.
            "encrypted": True if b"mkey" in scan else False if scan and (file_size(path) or 0) <= len(scan) else None,
            "file_count": 1,
            "total_size": file_size(path),
            "source_file_mtime": file_mtime(path),
            "raw_preview": f"{product[1]} {path.name} {db_format} {file_size(path) or 0} bytes",
        }
    )
    return make_record(provider, "crypto-wallet-presence", path, details)


def electrum_wallet_record(path: Path, provider: str, root: Path, product: tuple[str, str]) -> ArtifactRecord:
    size = file_size(path) or 0
    head = read_prefix(path, min(size, MAX_JSON_BYTES)) if size <= MAX_JSON_BYTES else b""
    details = _wallet_details(path, root, product=product[0], product_label=product[1], wallet_kind="desktop")
    addresses: list[str] = []
    info: dict[str, object] = {"wallet_format": "unknown", "encrypted": None}
    stripped = head.lstrip()
    if stripped.startswith(b"{"):
        try:
            # WHY: file format (Electrum json_db.py load_data): JSON patches may follow the wallet object.
            text = stripped.decode("utf-8", errors="replace")
            document, end = json.JSONDecoder().raw_decode(text)
            patched = bool(text[end:].strip())
        except (ValueError, RecursionError):
            document = None
            info = {"wallet_format": "electrum-json", "encrypted": None, "parse_status": "invalid-json"}
        if isinstance(document, Mapping):
            addresses = electrum_public_addresses(document)
            info = {
                "wallet_format": "electrum-json",
                "encrypted": bool(document.get("use_encryption")),
                "pending_json_patches": patched,
                "electrum_wallet_type": str(document.get("wallet_type") or "")[:40],
                "electrum_seed_version": document.get("seed_version") if isinstance(document.get("seed_version"), int) else None,
            }
    elif stripped.startswith((b"QklFMQ", b"QklFMg")):
        # WHY: file format (Electrum storage.py): base64 of BIE1 (password) or BIE2 (hardware device).
        info = {"wallet_format": "electrum-encrypted", "encrypted": True}
    details.update(
        {
            **info,
            "public_address_count": len(addresses),
            "public_addresses": addresses[:MAX_PUBLIC_ADDRESSES],
            "file_count": 1,
            "total_size": size,
            "source_file_mtime": file_mtime(path),
            "raw_preview": f"{product[1]} {path.name} {info.get('wallet_format')} 공개 주소 {len(addresses)}개",
        }
    )
    return make_record(provider, "crypto-wallet-presence", path, details)


def electrum_public_addresses(document: Mapping[str, object]) -> list[str]:
    """Receiving/change addresses of an Electrum JSON wallet (``addresses`` only; ``keystore`` never read)."""
    found: list[str] = []
    addresses = document.get("addresses")
    if isinstance(addresses, Mapping):
        for key in ("receiving", "change"):
            value = addresses.get(key)
            if isinstance(value, list):
                found.extend(item for item in value if isinstance(item, str) and re.fullmatch(r"[A-Za-z0-9]{25,90}", item))
        if not found:  # imported-address wallets: {address: {...}}
            found.extend(key for key in addresses if isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9]{25,90}", key))
    return list(dict.fromkeys(found))


def collect_wallets_in_homes(root: Path, provider: str, handled: set[str]) -> Iterable[ArtifactRecord]:
    for home in iter_windows_user_homes(root):
        roaming_bitcoin = home.joinpath(*APPDATA_ROAMING, "Bitcoin", "wallet.dat")
        if roaming_bitcoin.is_file():
            handled.add(str(roaming_bitcoin.resolve()).casefold())
            record = wallet_dat_record(roaming_bitcoin, provider, root, product=("bitcoin-core", "Bitcoin Core"))
            if record is not None:
                yield record
        for product, label, parts, entry in DESKTOP_WALLETS:
            target = home.joinpath(*parts)
            if entry == "file":
                if target.is_file():
                    details = _wallet_details(target, root, product=product, product_label=label, wallet_kind="desktop")
                    details.update({"file_count": 1, "total_size": file_size(target), "source_file_mtime": file_mtime(target), "raw_preview": f"{label} {target.name}"})
                    yield make_record(provider, "crypto-wallet-presence", target, details)
                continue
            if not target.is_dir():
                continue
            if entry == "electrum-dir":
                for path in folder_entries(target):
                    if path.is_file():
                        yield electrum_wallet_record(path, provider, root, (product, label))
            elif product == "bitcoin-core":
                for path in sorted(target.rglob("wallet.dat"), key=lambda item: str(item).lower())[:MAX_DIR_FILES]:
                    handled.add(str(path.resolve()).casefold())
                    record = wallet_dat_record(path, provider, root, product=(product, f"{label}({path.parent.name})"))
                    if record is not None:
                        yield record
            else:
                details = _wallet_details(target, root, product=product, product_label=label, wallet_kind="desktop")
                summary = _dir_summary(target)
                if entry == "keystore-dir":
                    details["public_addresses"] = sorted(
                        {"0x" + match.group("address").lower() for name in summary["file_names"] if (match := ETH_KEYSTORE_ADDRESS.search(str(name)))}  # type: ignore[union-attr]
                    )[:MAX_PUBLIC_ADDRESSES]
                    details["public_address_count"] = len(details["public_addresses"])  # type: ignore[arg-type]
                details.update({**summary, "raw_preview": f"{label} {target.name} 파일 {summary['file_count']}개"})
                yield make_record(provider, "crypto-wallet-presence", target, details)


def wallet_extension_record(
    path: Path, provider: str, root: Path, container: str, seen: set[str], *, extension_id: str = ""
) -> Iterable[ArtifactRecord]:
    ext_id = extension_id or path.name.lower()
    product, label = WALLET_EXTENSIONS[ext_id]
    profile_dir = path.parent.parent
    key = f"{str(profile_dir).lower()}|{ext_id}|{container}"
    if key in seen:
        return
    seen.add(key)
    details = _wallet_details(path, root, product=product, product_label=label, wallet_kind="browser-extension")
    summary = _dir_summary(path)
    details.update(
        {
            "extension_id": ext_id,
            "extension_store_url": f"https://chromewebstore.google.com/detail/{ext_id}",
            "extension_container": container,
            "browser_profile": profile_dir.name,
            "browser_user_data": str(profile_dir.parent),
            **summary,
            "raw_preview": f"{label} 확장 {ext_id} ({profile_dir.name}, {container})",
        }
    )
    yield make_record(provider, "crypto-wallet-presence", path, details)
