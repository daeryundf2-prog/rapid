"""Summary row accumulated over all event log rows."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import counter_items
from .constants import (
    EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS,
    EVENTLOG_TRIAGE_TEXT_MAX_CHARS,
    EVTX_SEQUENCED_RECORD_STATES,
    NATIVE_EVTX_CAPABILITIES,
    NATIVE_EVTX_REPORT_GRADE_BLOCKERS,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .file_rows import record_sequence_gaps
from .values import (
    event_order_ticks,
    filetime_to_iso_100ns,
    int_text,
    is_active_event_record,
)


class EventlogSummaryAccumulator:
    """Streaming form of the ``eventlog-summary`` builder.

    Rows are added one at a time (the provider no longer keeps every event
    row), and ``build`` produces exactly what the list-based builder did:
    counters keep per-row-group insertion order (events, detections, record
    candidates, chunks) so ``most_common`` tie order is unchanged, first/last
    timestamps are tracked instead of sorting every timestamp, record ids are
    kept per channel as sets (``record_sequence_gaps`` de-duplicates anyway),
    and high-risk rows are pruned to a stable top ``HIGH_RISK_KEEP``.
    """

    GROUPS = ("event", "detection", "candidate", "chunk")
    HIGH_RISK_KEEP = 50
    RECOVERY_CANDIDATE_KEEP = 100

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self.counters: dict[str, dict[str, Counter[str]]] = defaultdict(lambda: {group: Counter() for group in self.GROUPS})
        self.source_paths: set[str] = set()
        # (UTC FILETIME ticks, timestamp text) of the earliest/latest active event.
        self.first_event: tuple[int, str] | None = None
        self.last_event: tuple[int, str] | None = None
        self.recovery_candidates: list[dict[str, object]] = []
        self.record_ids_by_channel: dict[str, set[int]] = defaultdict(set)
        self.high_risk: dict[str, list[dict[str, object]]] = {"event": [], "detection": []}
        self.truncated_files: dict[str, int] = {}
        self.truncated_fields: Counter[str] = Counter()
        self.export_read_errors: list[dict[str, object]] = []

    def _inc(self, counter: str, group: str, value: str) -> None:
        if value:
            self.counters[counter][group][value] += 1

    def _merged(self, counter: str) -> Counter[str]:
        merged: Counter[str] = Counter()
        for group in self.GROUPS:
            merged.update(self.counters[counter][group])
        return merged

    def _timestamp(self, details: Mapping[str, object], timestamp: str) -> None:
        """Track first/last by integer UTC instant; the row's own timestamp text is reported."""
        ticks = event_order_ticks(details)
        if ticks is None:
            self.counts["timestamp_unordered"] += 1
            return
        if self.first_event is None or ticks < self.first_event[0]:
            self.first_event = (ticks, timestamp)
        if self.last_event is None or ticks > self.last_event[0]:
            self.last_event = (ticks, timestamp)

    def _recovery_candidate(self, details: Mapping[str, object], source_path: str, timestamp: str) -> None:
        """Slack/inactive/outside-chunk recoveries: counted and listed, never in the event time range."""
        self.counts["recovery_candidate_event"] += 1
        if len(self.recovery_candidates) < self.RECOVERY_CANDIDATE_KEEP:
            self.recovery_candidates.append(
                {
                    "evtx_record_state": str(details.get("evtx_record_state") or ""),
                    "source_path": source_path,
                    "evtx_record_offset": details.get("evtx_record_offset"),
                    "record_id": str(details.get("record_id") or ""),
                    "event_id": str(details.get("event_id") or ""),
                    "channel": str(details.get("channel") or ""),
                    "timestamp": timestamp,
                    "timestamp_100ns": str(details.get("timestamp_100ns") or ""),
                    "timestamp_status": str(details.get("timestamp_status") or "ok"),
                }
            )

    def _high_risk(self, group: str, row: dict[str, object]) -> None:
        rows = self.high_risk[group]
        rows.append(row)
        if len(rows) >= self.HIGH_RISK_KEEP * 20:
            self.high_risk[group] = _top_risk_events(rows)

    def add(self, record: ArtifactRecord) -> None:
        artifact_type = record.artifact_type
        if artifact_type == "eventlog-file":
            self.counts["inventory"] += 1
            if isinstance(record.details, Mapping):
                truncated_rows = int(record.details.get("text_truncated_rows") or 0)
                self.counts["text_truncated_rows"] += truncated_rows
                self.counts["payload_truncated_rows"] += int(record.details.get("payload_truncated_rows") or 0)
                self.counts["stale_below_first_record_count"] += int(record.details.get("stale_below_first_record_count") or 0)
                if truncated_rows:
                    self.truncated_files[str(record.details.get("source_path") or record.path)] = truncated_rows
                for item in record.details.get("text_truncated_field_counts") or []:
                    if isinstance(item, Mapping):
                        self.truncated_fields[str(item.get("value") or "")] += int(item.get("count") or 0)
                if record.details.get("parser_error") is True:
                    self.export_read_errors.append(
                        {
                            key: record.details.get(key)
                            for key in (
                                "source_path",
                                "export_read_status",
                                "error_type",
                                "error",
                                "export_row_count",
                                "export_failed_row_count",
                                "export_missing_row_count",
                            )
                        }
                    )
            return
        if not isinstance(record.details, Mapping):
            return
        if artifact_type == "eventlog-event":
            self.counts["event"] += 1
            self._add_event(record)
        elif artifact_type == "eventlog-detection":
            self.counts["detection"] += 1
            self._add_detection(record)
        elif artifact_type == "eventlog-record-candidate":
            self.counts["candidate"] += 1
            self._add_candidate(record)
        elif artifact_type == "eventlog-chunk":
            self.counts["chunk"] += 1
            self._add_chunk(record)

    def _add_event(self, record: ArtifactRecord) -> None:
        details = record.details
        event_id = str(details.get("event_id") or "")
        category = str(details.get("event_category") or "")
        family = str(details.get("event_family") or "")
        channel = str(details.get("channel") or "unknown")
        channel_family_value = str(details.get("channel_family") or "unknown")
        user_name = str(details.get("user_name") or details.get("target_user_name") or details.get("subject_user_name") or "")
        source_ip = str(details.get("source_ip") or "")
        process_name = str(details.get("process_name") or details.get("new_process_name") or "")
        source_path = str(details.get("source_path") or record.path)
        timestamp = str(details.get("timestamp") or details.get("event_created_at") or "")
        record_id = int_text(details.get("record_id"))

        # Breakdowns count live (allocated) records only; slack/inactive-chunk
        # recoveries are counted apart so they never read as normal events.
        if is_active_event_record(details):
            self._inc("event_id_counts", "event", event_id)
            self._inc("category_counts", "event", category)
            self._inc("family_counts", "event", family)
            self._inc("channel_counts", "event", channel)
            self._inc("channel_family_counts", "event", channel_family_value)
            self._inc("user_counts", "event", user_name)
            self._inc("source_ip_counts", "event", source_ip)
            self._inc("process_counts", "event", process_name)
        else:
            self._inc("recovery_candidate_event_id_counts", "event", event_id)
        if category == "logon-success":
            # Active logons and recovered (slack/inactive) logon candidates are
            # counted apart so a recovered 4624 never adds to the active total.
            state = "active" if is_active_event_record(details) else "recovery_candidate"
            self.counts[f"logon_success_{state}"] += 1
            self._inc(f"logon_success_{state}_type_counts", "event", str(details.get("logon_type") or "unknown"))
        self._inc("parser_status_counts", "event", str(details.get("coverage_status") or ""))
        self._inc("reportability_counts", "event", str(details.get("reportability") or ""))
        if details.get("parser") == "windows-eventlog-evtx-native":
            integrity = details.get("evtx_record_integrity") if isinstance(details.get("evtx_record_integrity"), Mapping) else {}
            sequence = details.get("evtx_record_sequence") if isinstance(details.get("evtx_record_sequence"), Mapping) else {}
            native_indicators = details.get("native_indicators") if isinstance(details.get("native_indicators"), Mapping) else {}
            # Triage-projected events carry the same labels as short codes.
            self._inc(
                "native_integrity_counts", "event",
                str(
                    details.get("evtx_integrity_status")
                    or ("trailing-size-valid" if integrity.get("trailing_size_valid") else "trailing-size-unverified")
                ),
            )
            self._inc(
                "native_sequence_counts", "event",
                str(details.get("evtx_sequence_status") or sequence.get("status") or "unknown"),
            )
            self._inc(
                "native_channel_hint_counts", "event",
                str(details.get("evtx_channel_hint_source") or native_indicators.get("channel_hint_source") or "unknown"),
            )
            self._inc("native_binxml_status_counts", "event", str(details.get("evtx_binxml_status") or "unknown"))
            self._inc("native_recovery_status_counts", "event", str(details.get("evtx_recovery_status") or "unknown"))
            self._inc("native_allocation_status_counts", "event", str(details.get("evtx_allocation_status") or "unknown"))
            chunk_context = details.get("evtx_chunk_context") if isinstance(details.get("evtx_chunk_context"), Mapping) else {}
            report_grade = (
                details.get("evtx_report_grade_assessment")
                if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
                else {}
            )
            self._inc(
                "native_boundary_status_counts", "event",
                str(details.get("evtx_chunk_boundary_status") or chunk_context.get("chunk_boundary_status") or "unknown"),
            )
            self._inc(
                "native_report_grade_status_counts", "event",
                str(details.get("evtx_report_grade_status") or report_grade.get("status") or "unknown"),
            )
        for flag in details.get("risk_flags") or []:
            text = str(flag)
            if text.startswith("suspicious-term:"):
                self._inc("risk_term_counts", "event", text.removeprefix("suspicious-term:"))
        self.source_paths.add(source_path)
        record_state = str(details.get("evtx_record_state") or "")
        timestamp_status = str(details.get("timestamp_status") or "ok")
        if record_state:
            self._inc("native_record_state_counts", "event", record_state)
        if timestamp_status != "ok":
            self.counts["timestamp_out_of_range"] += 1
            self._inc("timestamp_status_counts", "event", timestamp_status)
        if not is_active_event_record(details):
            self._recovery_candidate(details, source_path, timestamp)
        elif timestamp and timestamp_status == "ok":
            self._timestamp(details, timestamp)
        # Sequence gaps only over live records with plausible timestamps;
        # slack/inactive-chunk recoveries are not part of the live sequence.
        # The classic EVT walk already checks consecutive DWORD numbers per
        # file, including rollover. Sorting these with EVTX IDs invents gaps.
        if (details.get("source_format") != "evt" and record_id is not None
                and (not record_state or record_state in EVTX_SEQUENCED_RECORD_STATES) and timestamp_status == "ok"):
            self.record_ids_by_channel[channel].add(record_id)
        if int(details.get("risk_score") or 0) >= 40 or details.get("risk_flags"):
            self._high_risk(
                "event",
                {
                    "timestamp": timestamp,
                    "event_id": event_id,
                    "event_category": category,
                    "channel": channel,
                    "user_name": user_name,
                    "source_ip": source_ip,
                    "process_name": process_name,
                    "risk_score": details.get("risk_score", 0),
                    "risk_flags": list(details.get("risk_flags") or []),
                    "rule": details.get("rule", {}),
                    "source_path": source_path,
                    "evtx_record_state": record_state,
                }
            )

    def _add_detection(self, record: ArtifactRecord) -> None:
        details = record.details
        channel = str(details.get("channel") or "unknown")
        source_path = str(details.get("source_path") or record.path)
        timestamp = str(details.get("timestamp") or details.get("event_created_at") or "")
        record_id = int_text(details.get("record_id"))
        rule = details.get("rule") if isinstance(details.get("rule"), Mapping) else {}
        rule_id = str(rule.get("id") or rule.get("title") or "")
        rule_level = str(rule.get("level") or "")
        # Live detections and detections on recovery candidates are counted apart.
        if is_active_event_record(details):
            self._inc("detection_rule_counts", "detection", rule_id)
        else:
            self._inc("recovery_candidate_detection_rule_counts", "detection", rule_id)
        self._inc("detection_level_counts", "detection", rule_level)
        self._inc("parser_status_counts", "detection", str(details.get("coverage_status") or ""))
        self._inc("reportability_counts", "detection", str(details.get("reportability") or ""))
        self.source_paths.add(source_path)
        record_state = str(details.get("evtx_record_state") or "")
        timestamp_status = str(details.get("timestamp_status") or "ok")
        if timestamp and timestamp_status == "ok" and is_active_event_record(details):
            self._timestamp(details, timestamp)
        if record_id is not None and (not record_state or record_state in EVTX_SEQUENCED_RECORD_STATES) and timestamp_status == "ok":
            self.record_ids_by_channel[channel].add(record_id)
        if int(details.get("risk_score") or 0) >= 40 or details.get("risk_flags"):
            self._high_risk(
                "detection",
                {
                    "timestamp": timestamp,
                    "event_id": str(details.get("event_id") or ""),
                    "event_category": str(details.get("event_category") or ""),
                    "channel": channel,
                    "user_name": str(details.get("user_name") or details.get("target_user_name") or details.get("subject_user_name") or ""),
                    "source_ip": str(details.get("source_ip") or ""),
                    "process_name": str(details.get("process_name") or details.get("new_process_name") or ""),
                    "risk_score": details.get("risk_score", 0),
                    "risk_flags": list(details.get("risk_flags") or []),
                    "rule": rule,
                    "source_path": source_path,
                }
            )

    def _add_candidate(self, record: ArtifactRecord) -> None:
        # Record candidates (corrupt/slack-duplicate) are not events: they do
        # not move first/last event times.
        details = record.details
        source_path = str(details.get("source_path") or record.path)
        self.source_paths.add(source_path)
        if str(details.get("coverage_status") or "").startswith("slack-duplicate"):
            self.counts["slack_duplicate"] += 1
        self._inc("parser_status_counts", "candidate", str(details.get("coverage_status") or ""))
        self._inc("reportability_counts", "candidate", str(details.get("reportability") or ""))
        self._inc("native_recovery_status_counts", "candidate", str(details.get("evtx_recovery_status") or "unknown"))
        self._inc("native_allocation_status_counts", "candidate", str(details.get("evtx_allocation_status") or "unknown"))
        chunk_context = details.get("evtx_chunk_context") if isinstance(details.get("evtx_chunk_context"), Mapping) else {}
        report_grade = (
            details.get("evtx_report_grade_assessment")
            if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
            else {}
        )
        self._inc("native_boundary_status_counts", "candidate", str(chunk_context.get("chunk_boundary_status") or "unknown"))
        self._inc("native_report_grade_status_counts", "candidate", str(report_grade.get("status") or "unknown"))

    def _add_chunk(self, record: ArtifactRecord) -> None:
        details = record.details
        self.source_paths.add(str(details.get("source_path") or record.path))
        integrity = details.get("evtx_chunk_integrity") if isinstance(details.get("evtx_chunk_integrity"), Mapping) else {}
        self._inc(
            "native_chunk_integrity_counts", "chunk",
            "structure-plausible" if integrity.get("structure_plausible") else "structure-warning",
        )
        self._inc(
            "native_chunk_integrity_counts", "chunk",
            str(integrity.get("checksum_status") or "checksum-unknown"),
        )
        self._inc("parser_status_counts", "chunk", str(details.get("coverage_status") or ""))
        self._inc("reportability_counts", "chunk", str(details.get("reportability") or ""))

    def build(self, root: Path) -> ArtifactRecord | None:
        parsed = self.counts["event"] + self.counts["detection"] + self.counts["candidate"]
        if not parsed and not self.counts["inventory"]:
            return None
        details = {
            "parser": "windows-eventlog-summary",
            "parser_version": PARSER_VERSION,
            "coverage_status": "summarized",
            "reportability": "triage",
            "source_path": str(root.resolve()),
            "source_format": "summary",
            # event_count = live + recovery-candidate rows; the live and
            # candidate parts are always stated separately.
            "event_count": self.counts["event"],
            "event_count_scope": "live-and-recovery-candidate-rows",
            "live_event_count": self.counts["event"] - self.counts["recovery_candidate_event"],
            "detection_count": self.counts["detection"],
            "parsed_row_count": self.counts["event"] + self.counts["detection"] + self.counts["candidate"],
            "inventory_count": self.counts["inventory"],
            "native_chunk_count": self.counts["chunk"],
            "record_candidate_count": self.counts["candidate"],
            "source_files": sorted(self.source_paths),
            "detection_rule_counts": counter_items(self._merged("detection_rule_counts")),
            "recovery_candidate_detection_rule_counts": counter_items(self._merged("recovery_candidate_detection_rule_counts")),
            "logon_success_counts": {
                "active_count": self.counts["logon_success_active"],
                "recovery_candidate_count": self.counts["logon_success_recovery_candidate"],
                "active_logon_type_counts": counter_items(self._merged("logon_success_active_type_counts")),
                "recovery_candidate_logon_type_counts": counter_items(
                    self._merged("logon_success_recovery_candidate_type_counts")
                ),
            },
            "event_id_counts": counter_items(self._merged("event_id_counts")),
            "event_breakdown_scope": "live-records-only",
            "recovery_candidate_event_id_counts": counter_items(self._merged("recovery_candidate_event_id_counts")),
            "event_category_counts": counter_items(self._merged("category_counts")),
            "event_family_counts": counter_items(self._merged("family_counts")),
            "channel_counts": counter_items(self._merged("channel_counts")),
            "channel_family_counts": counter_items(self._merged("channel_family_counts")),
            "user_counts": counter_items(self._merged("user_counts")),
            "source_ip_counts": counter_items(self._merged("source_ip_counts")),
            "process_counts": counter_items(self._merged("process_counts")),
            "parser_status_counts": counter_items(self._merged("parser_status_counts")),
            "reportability_counts": counter_items(self._merged("reportability_counts")),
            "risk_term_counts": counter_items(self._merged("risk_term_counts")),
            "native_integrity_counts": counter_items(self._merged("native_integrity_counts")),
            "native_sequence_counts": counter_items(self._merged("native_sequence_counts")),
            "native_channel_hint_counts": counter_items(self._merged("native_channel_hint_counts")),
            "native_binxml_status_counts": counter_items(self._merged("native_binxml_status_counts")),
            "native_recovery_status_counts": counter_items(self._merged("native_recovery_status_counts")),
            "native_allocation_status_counts": counter_items(self._merged("native_allocation_status_counts")),
            "native_boundary_status_counts": counter_items(self._merged("native_boundary_status_counts")),
            "native_report_grade_status_counts": counter_items(self._merged("native_report_grade_status_counts")),
            "native_chunk_integrity_counts": counter_items(self._merged("native_chunk_integrity_counts")),
            "native_record_state_counts": counter_items(self._merged("native_record_state_counts")),
            "timestamp_status_counts": counter_items(self._merged("timestamp_status_counts")),
            "timestamp_out_of_range_count": self.counts["timestamp_out_of_range"],
            "slack_duplicate_row_count": self.counts["slack_duplicate"],
            "text_truncated_rows": self.counts["text_truncated_rows"],
            "payload_truncated_rows": self.counts["payload_truncated_rows"],
            "text_truncated_files": [
                {"source_path": source, "text_truncated_rows": count} for source, count in sorted(self.truncated_files.items())
            ],
            "text_truncated_field_counts": counter_items(self.truncated_fields),
            "triage_text_limits": {
                "preview_max_chars": EVENTLOG_TRIAGE_TEXT_MAX_CHARS,
                "payload_max_chars": EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS,
            },
            "stale_below_first_record_count": self.counts["stale_below_first_record_count"],
            # Exported XML/JSON/JSONL/CSV inputs that could not be read completely.
            "export_read_error_count": len(self.export_read_errors),
            "export_read_errors": self.export_read_errors[:200],
            "native_capabilities": NATIVE_EVTX_CAPABILITIES,
            "native_report_grade_blockers": NATIVE_EVTX_REPORT_GRADE_BLOCKERS,
            "detection_level_counts": counter_items(self._merged("detection_level_counts")),
            "first_event_at": self.first_event[1] if self.first_event else "",
            "last_event_at": self.last_event[1] if self.last_event else "",
            "first_event_at_100ns": filetime_to_iso_100ns(self.first_event[0]) if self.first_event else "",
            "last_event_at_100ns": filetime_to_iso_100ns(self.last_event[0]) if self.last_event else "",
            "timestamp_unordered_count": self.counts["timestamp_unordered"],
            "active_event_count": self.counts["event"] - self.counts["recovery_candidate_event"],
            "recovery_candidate_event_count": self.counts["recovery_candidate_event"],
            "recovery_candidate_events": list(self.recovery_candidates),
            "recovery_candidate_events_truncated": self.counts["recovery_candidate_event"] > len(self.recovery_candidates),
            "high_risk_events": _top_risk_events([*self.high_risk["event"], *self.high_risk["detection"]]),
            "record_sequence_gaps": record_sequence_gaps(self.record_ids_by_channel),
            "summary_notes": [
                "Review record_sequence_gaps as triage hints only; filtered exports may naturally contain non-contiguous EventRecordID values.",
                "Binary EVTX rows include partial native record scans when recoverable; native_binxml_status_counts shows whether BinXML field decoding is complete.",
                "eventlog-record-candidate rows and evtx_recovery_context mark slack/deleted/corrupt candidates that require independent validation.",
                "eventlog-chunk rows expose native chunk bounds and checksum observations so recovery candidates can be reviewed against chunk slack/structure.",
                "Use message_rendering.validation_required and external parser exports to separate built-in fallback messages from report-grade provider resource rendering.",
                "first_event_at/last_event_at are the earliest/latest active events by UTC instant (100 ns FILETIME ticks; first_event_at_100ns/last_event_at_100ns). They and record_sequence_gaps exclude out-of-range timestamps (before 1980 or later than collection time + 1 day); the time range also excludes slack/inactive-chunk/outside-chunk recoveries, which are counted in recovery_candidate_event_count and listed with source file and offset in recovery_candidate_events.",
                "최초/최종 시각은 활성(live) 이벤트만 UTC 시각(100ns FILETIME 단위)으로 비교해 정했습니다. 시각 범위(1980년 이전 또는 수집 시각+1일 이후)를 벗어난 타임스탬프는 최초/최종 시각과 레코드 ID 간격 통계에서 제외했고, 슬랙·비활성 청크·청크 밖 복구 레코드는 시각 범위에 넣지 않고 복구 후보(recovery_candidate_events: 원본 파일·오프셋)로만 집계했습니다.",
                "event_count counts live and recovery-candidate rows together (live_event_count / recovery_candidate_event_count state each part); event_id/category/family/channel/user/IP/process breakdowns and detection_rule_counts count live records only, and recovery_candidate_event_id_counts / recovery_candidate_detection_rule_counts list the candidates.",
                "logon_success_counts: 활성(live) 로그온 성공과 복원 후보(슬랙·비활성 청크) 로그온 성공을 따로 셉니다. 복원 후보는 활성 로그온 합계에 넣지 않습니다.",
            ],
        }
        return ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="eventlog-summary",
            path=str(root.resolve()),
            supported=True,
            details=details,
        )


def _top_risk_events(rows: Sequence[dict[str, object]]) -> list[dict[str, object]]:
    """Stable top-50 by risk score (ties keep arrival order)."""
    return sorted(rows, key=lambda item: int(item.get("risk_score") or 0), reverse=True)[: EventlogSummaryAccumulator.HIGH_RISK_KEEP]
