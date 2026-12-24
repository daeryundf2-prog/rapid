"""Decoders of each hive kind, run in isolation under the row and key caps."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence

from .constants import MAX_DEPTH_ROWS_PER_TYPE
from .desktop import default_browser_rows, wallpaper_rows
from .mail_accounts import outlook_express_account_rows
from .network import (
    network_card_rows,
    network_profile_rows,
    network_share_rows,
    wlan_profile_rows,
)
from .office import office_identity_rows, office_mru_rows
from .programs import (
    feature_usage_rows,
    install_state_rows,
    known_dll_rows,
    pca_registry_rows,
    recent_apps_rows,
    taskband_rows,
)
from .rows import DepthRow, DepthStats
from .sources import KeySource
from .ssh_clients import ssh_client_rows
from .startup import logon_banner_rows, startup_approved_rows


def iter_depth_rows(source: KeySource, stats: DepthStats) -> Iterable[DepthRow]:
    """Every depth row of one source; one decoder failing is recorded and isolated."""
    decoders: Sequence[Callable[[KeySource], Iterable[DepthRow]]] = DECODERS_BY_HIVE.get(source.hive_kind, ())
    for decoder in decoders:
        source.reset_budget()
        try:
            for row in decoder(source):
                count = stats.counts.get(row.artifact_type, 0)
                if count >= MAX_DEPTH_ROWS_PER_TYPE:
                    if row.artifact_type not in stats.capped:
                        stats.capped.append(row.artifact_type)
                    break  # stop the decoder: draining a capped generator is the blow-up itself
                stats.counts[row.artifact_type] = count + 1
                yield row
        except Exception as exc:  # one corrupt key family must not stop the rest
            stats.errors.append({"decoder": decoder.__name__, "error": f"{type(exc).__name__}: {exc}"[:300]})
        if source.budget_exhausted:
            stats.key_budget_exhausted.append(f"{source.hive_kind}:{decoder.__name__}")


DECODERS_BY_HIVE: dict[str, tuple[Callable[[KeySource], Iterable[DepthRow]], ...]] = {
    "SOFTWARE": (network_profile_rows, network_card_rows, wlan_profile_rows, install_state_rows, startup_approved_rows, logon_banner_rows),
    "SYSTEM": (known_dll_rows,),
    "NTUSER": (
        network_share_rows,
        office_mru_rows,
        default_browser_rows,
        pca_registry_rows,
        feature_usage_rows,
        recent_apps_rows,
        taskband_rows,
        install_state_rows,
        startup_approved_rows,
        ssh_client_rows,
        office_identity_rows,
        wallpaper_rows,
        outlook_express_account_rows,
    ),
}
