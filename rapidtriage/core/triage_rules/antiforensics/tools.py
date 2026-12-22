"""Rules on anti-forensics tools, crypto wallets and virtual machines being present or run."""

from __future__ import annotations

import datetime as dt

from ..base import (
    FlagContext,
    RowView,
    Rule,
    RuleResult,
    as_list,
    evidence,
    parse_time,
    register,
    select,
)
from .signatures import (
    COMMAND_TYPES,
    FILE_TYPES,
    INSTALL_TYPES,
    SERVICE_TYPES,
    SOURCE_LABELS,
    TRACE_TYPES,
    load_signatures,
    match_signature,
)

TOOL_ROWS = select(
    collections={"artifacts", "files"},
    types=INSTALL_TYPES | SERVICE_TYPES | TRACE_TYPES | COMMAND_TYPES | FILE_TYPES | {"eventlog-event"},
)


@register("antiforensics.tool_present")
class ToolPresent(Rule):
    """A row of an anti-forensics / disk-encryption tool from the catalogue signature list."""

    selector = TOOL_ROWS

    def prepare(self, ctx: FlagContext) -> None:
        self.signatures = load_signatures(self.param("signatures", []))

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        hit = match_signature(row, self.signatures)
        if hit is None:
            return None
        signature, field, value = hit
        return RuleResult(
            evidence(
                tool=signature.name,
                category=signature.category,
                source=SOURCE_LABELS.get(row.type, row.type),
                matched_field=field,
                matched_value=value,
                signature_source=signature.source,
            ),
            note=f"{signature.name} 흔적({SOURCE_LABELS.get(row.type, row.type)})",
        )


def run_times(row: RowView) -> list[dt.datetime]:
    """Execution times a trace row records (install/inventory rows have none)."""
    if row.type == "prefetch-file":
        values = [
            value
            for value in (*as_list(row.get("last_run_times")), *(row.get(f"run_time_{index}") for index in range(1, 9)))
            if value not in (None, "")
        ]
        if not values:  # rows without the run-time list keep the newest run only
            values = [row.get("last_run_at")]
    elif row.type in {"bam-entry", "bam-schema-entry", "userassist-schema-entry"}:
        values = [row.get("timestamp", "last_run_at", "last_executed_at")]
    elif row.type == "execution-pca":
        values = [row.get("last_run_at", "event_at")]
    elif row.type == "eventlog-event":
        # PowerShell history has only the file's modified time: never a per-command run time.
        values = [row.get("timestamp", "time_created", "TimeCreated")]
    else:
        values = []
    moments = {moment for moment in (parse_time(value) for value in values) if moment is not None}
    return sorted(moments)


@register("antiforensics.wiper_run_after_incident")
class WiperRunAfterIncident(Rule):
    """A wiper / cleaner / timestomping tool executed after the incident start (window from the run or params)."""

    selector = select(
        collections={"artifacts"},
        types={"prefetch-file", "bam-entry", "bam-schema-entry", "userassist-schema-entry", "execution-pca", "eventlog-event"},
    )

    def prepare(self, ctx: FlagContext) -> None:
        categories = {str(item) for item in as_list(self.param("categories", ["wiper", "cleaner", "timestomp"]))}
        self.signatures = [item for item in load_signatures(self.param("signatures", [])) if item.category in categories]
        self.start = ctx.incident_start or parse_time(self.param("incident_start"))
        end = ctx.incident_end or parse_time(self.param("incident_end"))
        self.until = end + dt.timedelta(days=float(self.param("grace_days", 30))) if end is not None else None

    def missing_input(self, ctx: FlagContext) -> str:
        return "incident-window" if self.start is None else ""

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if self.start is None:
            return None
        hit = match_signature(row, self.signatures)
        if hit is None:
            return None
        after = [moment for moment in run_times(row) if moment >= self.start and (self.until is None or moment <= self.until)]
        if not after:
            return None
        signature, _field, value = hit
        return RuleResult(
            evidence(
                tool=signature.name,
                category=signature.category,
                source=SOURCE_LABELS.get(row.type, row.type),
                matched_value=value,
                run_after_incident=after,
                incident_start=self.start,
            ),
            note=f"사건 시작 이후 {signature.name} 실행 {len(after)}회",
        )


# --- R5 L2: presence of crypto wallets and virtual machines (grade C leads) -----------------------


@register("antiforensics.crypto_wallet_present")
class CryptoWalletPresent(Rule):
    """A crypto wallet (desktop app, wallet file or browser-extension store) with data in it."""

    selector = select(types={"crypto-wallet-presence"}, kinds={"windows-system"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.text("parse_status") == "error":
            return None
        files = row.number("file_count") or 0
        size = row.number("total_size") or 0
        if files <= 0 and size <= 0:
            return None  # empty leftover folder (extension installed, never set up)
        return RuleResult(
            evidence(
                wallet=row.text("wallet_product_label", "wallet_product"),
                kind=row.text("wallet_kind_label", "wallet_kind"),
                path=row.text("wallet_path", "source_path"),
                public_address_count=row.number("public_address_count"),
                encrypted=row.flag("encrypted"),
            )
        )


@register("antiforensics.vm_present")
class VirtualMachinePresent(Rule):
    """A virtual machine definition (VMware/VirtualBox/Hyper-V), except utility VMs named in params."""

    selector = select(types={"vm-config"}, kinds={"windows-system"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.text("parse_status") == "error":
            return None
        name = row.text("vm_name")
        config = row.text("vm_config_path", "source_path")
        probe = f"{name} {config}".lower()
        if any(str(marker).lower() in probe for marker in as_list(self.param("ignore_name_markers", []))):
            return None
        return RuleResult(
            evidence(
                product=row.text("vm_product_label", "vm_product"),
                vm_name=name,
                guest_os=row.text("guest_os"),
                config=config,
                source=row.text("config_source_label", "config_source"),
            )
        )
