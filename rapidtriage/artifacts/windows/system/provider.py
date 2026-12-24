"""Windows system artifact provider."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from functools import partial
from pathlib import Path

from ....core.evidence_volumes import windows_root_notes, windows_volumes
from ....core.models import ArtifactRecord
from ..._coverage import isolated_rows
from ..antiforensics import collect_bitlocker_recovery_key_files
from ..system_extras import collect_system_extras
from .app_activity import collect_activity_notification_uwp_artifacts
from .bits import collect_bits_qmgr_artifacts
from .constants import PROVIDER_NAME
from .defender import collect_defender_policy_artifacts, collect_defender_support
from .explorer_cache import collect_explorer_cache_artifacts
from .network import (
    collect_firewall_logs,
    collect_hosts_file,
    collect_wifi_profile_artifacts,
)
from .print_spooler import collect_print_spooler_artifacts
from .recall import collect_windows_recall_artifacts
from .setupapi_usb import collect_setupapi_usb_artifacts
from .tasks import collect_task_scheduler
from .webshell import collect_webshell_and_server_log_artifacts
from .wer import collect_wer_reports
from .wmi import collect_wmi_repository
from .zone_identifier import collect_zone_identifier_ads


class WindowsSystemArtifactsProvider:
    collector_kind = "windows-system"
    name = PROVIDER_NAME
    description = "Windows Task Scheduler, Defender, Firewall, WER, and Zone.Identifier artifacts"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = windows_root_notes(root)
        volumes = [volume.path for volume in windows_volumes(root)]

        def per_volume(collector: Callable[[Path], Iterable[ArtifactRecord]]) -> list[tuple[Path, Callable[[], Iterable[ArtifactRecord]]]]:
            return [(volume, partial(collector, volume)) for volume in volumes]

        # Third-party remote-control rows are owned by the windows-remote-access
        # provider (remote_access.py); emitting them here too duplicated every row.
        for path, collect in (
            *per_volume(collect_task_scheduler),
            (root, partial(collect_defender_policy_artifacts, root)),
            *per_volume(collect_defender_support),
            *per_volume(collect_firewall_logs),
            *per_volume(collect_wer_reports),
            *per_volume(collect_wmi_repository),
            (root, partial(collect_print_spooler_artifacts, root)),
            (root, partial(collect_bits_qmgr_artifacts, root)),
            (root, partial(collect_setupapi_usb_artifacts, root)),
            (root, partial(collect_wifi_profile_artifacts, root)),
            (root, partial(collect_windows_recall_artifacts, root)),
            (root, partial(collect_zone_identifier_ads, root)),
            (root, partial(collect_explorer_cache_artifacts, root)),
            (root, partial(collect_activity_notification_uwp_artifacts, root)),
            (root, partial(collect_webshell_and_server_log_artifacts, root)),
            (root, partial(collect_bitlocker_recovery_key_files, root, self.name)),
            # R5 L2: startup folders, SSH, Office Backstage, VM, wallets, credential stores, McAfee, wallpaper.
            (root, partial(collect_system_extras, root, self.name)),
            # hosts 파일: 이름 해석을 가로채는 가장 단순한 수단이고 디스크에 남는다. 지금까지
            # 어느 수집기도 읽지 않았다.
            *per_volume(collect_hosts_file),
        ):
            yield from isolated_rows(self.name, path, collect, subject_ko="Windows 시스템 흔적을")
