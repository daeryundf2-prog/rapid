"""Windows system artifact provider."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.evidence_volumes import windows_root_notes, windows_volumes
from ....core.models import ArtifactRecord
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
    collection_version = "windows-system-v34"
    name = PROVIDER_NAME
    description = "Windows Task Scheduler, Defender, Firewall, WER, and Zone.Identifier artifacts"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = windows_root_notes(root)
        volumes = [volume.path for volume in windows_volumes(root)]
        for volume in volumes:
            yield from collect_task_scheduler(volume)
        yield from collect_defender_policy_artifacts(root, self.collection_notes)
        for volume in volumes:
            yield from collect_defender_support(volume)
        for volume in volumes:
            yield from collect_firewall_logs(volume)
        for volume in volumes:
            yield from collect_wer_reports(volume)
        for volume in volumes:
            yield from collect_wmi_repository(volume)
        yield from collect_print_spooler_artifacts(root, self.collection_notes)
        yield from collect_bits_qmgr_artifacts(root, self.collection_notes)
        yield from collect_setupapi_usb_artifacts(root)
        yield from collect_wifi_profile_artifacts(root)
        # Third-party remote-control rows are owned by the windows-remote-access
        # provider (remote_access.py); emitting them here too duplicated every row.
        yield from collect_windows_recall_artifacts(root)
        yield from collect_zone_identifier_ads(root)
        yield from collect_explorer_cache_artifacts(root)
        yield from collect_activity_notification_uwp_artifacts(root)
        yield from collect_webshell_and_server_log_artifacts(root, self.collection_notes)
        yield from collect_bitlocker_recovery_key_files(root, self.name)
        # R5 L2: startup folders, SSH, Office Backstage, VM, wallets, credential stores, McAfee, wallpaper.
        yield from collect_system_extras(root, self.name)
        # hosts 파일: 이름 해석을 가로채는 가장 단순한 수단이고 디스크에 남는다. 지금까지
        # 어느 수집기도 읽지 않았다.
        for volume in volumes:
            yield from collect_hosts_file(volume)
