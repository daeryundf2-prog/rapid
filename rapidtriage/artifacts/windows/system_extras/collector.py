"""Entry point of the R5 system rows: per-type row cap and the single evidence walk."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._coverage import (
    failed_source_record,
    truncated_source_record,
    unreadable_path_record,
    without_repeated_refusals,
)
from ..._walk import iter_evidence_paths
from .credential_stores import collect_credential_store_presence
from .mcafee import MCAFEE_LOG_NAMES, mcafee_log_records
from .office_backstage import collect_office_backstage
from .ssh import collect_ssh_files, parse_winscp_ini, ssh_key_file_record
from .startup import collect_startup_folder_items
from .values import base_details, make_record, user_of
from .virtual_machines import (
    vbox_records,
    virtualbox_registry_records,
    vmcx_record,
    vmware_inventory_records,
    vmware_mru_records,
    vmx_records,
)
from .wallets import (
    INDEXEDDB_EXTENSION,
    WALLET_EXTENSION_CONTAINERS,
    WALLET_EXTENSIONS,
    collect_wallets_in_homes,
    wallet_dat_record,
    wallet_extension_record,
)
from .wallpaper import collect_wallpaper_files

MAX_ROWS_PER_TYPE = 20_000

R5_SYSTEM_EXTRAS_TYPES = (
    "startup-item",
    "ssh-known-host",
    "ssh-authorized-key",
    "ssh-client-session",
    "ssh-key-file",
    "ssh-server-config",
    "office-backstage-item",
    "vm-config",
    "crypto-wallet-presence",
    "credential-store-presence",
    "av-detection-log",
    "desktop-wallpaper",
)


class _Counter:
    """Rows per type across one collector run (``MAX_ROWS_PER_TYPE``)."""

    def __init__(self) -> None:
        self.seen: Counter[str] = Counter()

    def allow(self, artifact_type: str) -> bool:
        self.seen[artifact_type] += 1
        return self.seen[artifact_type] <= MAX_ROWS_PER_TYPE

    def capped(self) -> dict[str, int]:
        return {artifact_type: total for artifact_type, total in self.seen.items() if total > MAX_ROWS_PER_TYPE}



def collect_system_extras(root: Path, provider: str) -> Iterable[ArtifactRecord]:
    """All ``windows-system`` R5 L2 rows of an evidence root (each collector isolated, each stop disclosed)."""
    return without_repeated_refusals(_collect_system_extras(root, provider))


def _collect_system_extras(root: Path, provider: str) -> Iterable[ArtifactRecord]:
    # R6 S2 lane A (lazy: av_ahnlab imports this module).
    from ..av_ahnlab import collect_ahnlab_v3

    counter = _Counter()
    collectors: tuple[Callable[[Path, str], Iterable[ArtifactRecord]], ...] = (
        collect_startup_folder_items,
        collect_ssh_files,
        collect_office_backstage,
        collect_credential_store_presence,
        collect_wallpaper_files,
        collect_walk_dispatched,
        collect_ahnlab_v3,
    )
    for collector in collectors:
        try:
            for record in collector(root, provider):
                if counter.allow(record.artifact_type):
                    yield record
        except OSError as exc:
            yield unreadable_path_record(provider, root, exc, subject_ko="시스템 항목 폴더를")
        except Exception as exc:
            yield failed_source_record(
                provider,
                root,
                f"시스템 항목 수집기({collector.__name__})가 멈춰 그 뒤의 항목이 빠졌습니다({type(exc).__name__}). "
                "이 오류를 개발사에 알리고 해당 항목은 원본에서 직접 확인하세요.",
                collector=collector.__name__,
                error_type=type(exc).__name__,
            )
    for artifact_type, total in counter.capped().items():
        yield truncated_source_record(
            provider,
            root,
            f"{artifact_type} 행이 상한 {MAX_ROWS_PER_TYPE:,}개를 넘어 {total:,}개 중 앞부분만 남겼습니다. "
            "사용자 폴더 단위로 나누어 다시 수집하세요.",
            rows_read=MAX_ROWS_PER_TYPE,
            rows_total=total,
            row_type=artifact_type,
        )



def collect_walk_dispatched(root: Path, provider: str) -> Iterable[ArtifactRecord]:
    """One walk: VM configs, wallets, McAfee logs, .ppk and WinSCP.ini outside AppData."""
    handled: set[str] = set()
    yield from collect_wallets_in_homes(root, provider, handled)
    seen_extension_dirs: set[str] = set()
    for path in sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower()):
        name = path.name.lower()
        suffix = path.suffix.lower()
        parent = path.parent.name.lower()
        try:
            if parent in WALLET_EXTENSION_CONTAINERS and name in WALLET_EXTENSIONS and path.is_dir():
                yield from wallet_extension_record(path, provider, root, WALLET_EXTENSION_CONTAINERS[parent], seen_extension_dirs)
            elif parent == "indexeddb" and (match := INDEXEDDB_EXTENSION.match(name)) and path.is_dir():
                if match.group("id") in WALLET_EXTENSIONS:
                    yield from wallet_extension_record(path, provider, root, "indexeddb", seen_extension_dirs, extension_id=match.group("id"))
            elif not path.is_file():
                continue
            elif suffix == ".vmx":
                yield from vmx_records(path, provider, root)
            elif suffix == ".vbox":
                yield from vbox_records(path, provider, root)
            elif suffix == ".vmcx":
                yield vmcx_record(path, provider, root)
            elif name == "virtualbox.xml":
                yield from virtualbox_registry_records(path, provider, root)
            elif name == "preferences.ini" and parent == "vmware":
                yield from vmware_mru_records(path, provider, root)
            elif name == "inventory.vmls":
                yield from vmware_inventory_records(path, provider, root)
            elif name == "wallet.dat" and str(path.resolve()).casefold() not in handled:
                record = wallet_dat_record(path, provider, root, product=("bitcoin-core-family", f"wallet.dat({path.parent.name})"))
                if record is not None:
                    yield record
            elif suffix == ".ppk" and ".ssh" not in {part.lower() for part in path.parts}:
                record = ssh_key_file_record(path, provider, user=user_of(path, root), scope="user")
                if record is not None:
                    yield record
            elif name == "winscp.ini" and not (parent == "roaming" and path.parent.parent.name.lower() == "appdata"):
                # %APPDATA%\WinSCP.ini is read per user home; portable/installed copies are read here.
                yield from parse_winscp_ini(path, provider, user=user_of(path, root))
            elif "mcafee" in str(path).lower() and (name.endswith("_activity.log") or name in MCAFEE_LOG_NAMES):
                yield from mcafee_log_records(path, provider)
        except Exception as exc:  # one corrupt file (XML ParseError is a SyntaxError) never stops the walk
            details = base_details(path, source_format="system-extras", hashes=False)
            details.update({"parse_status": "error", "parse_error": f"{type(exc).__name__}: {exc}"[:200], "label": "해석 오류"})
            yield make_record(provider, _type_for_error(name, suffix), path, details)


def _type_for_error(name: str, suffix: str) -> str:
    if suffix in {".vmx", ".vbox", ".vmcx"} or name in {"virtualbox.xml", "preferences.ini", "inventory.vmls"}:
        return "vm-config"
    if name == "wallet.dat":
        return "crypto-wallet-presence"
    if suffix == ".ppk" or name == "winscp.ini":
        return "ssh-key-file" if suffix == ".ppk" else "ssh-client-session"
    if name.endswith(".log") or name.endswith(".txt"):
        return "av-detection-log"
    return "crypto-wallet-presence"
