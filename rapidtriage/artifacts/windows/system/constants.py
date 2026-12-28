"""Windows system artifact identity, native capabilities and report-grade blockers."""

from __future__ import annotations

PARSER_VERSION = "windows-system-v27"
PROVIDER_NAME = "windows-system-artifacts"
WMI_SCAN_LIMIT = 8 * 1024 * 1024
WER_REPORT_GRADE_BLOCKERS = [
    "wer-dump-file-correlation-not-implemented",
    "wer-reportqueue-state-validation-not-implemented",
    "wer-cab-metadata-validation-not-implemented",
]
SYSTEM_NATIVE_CAPABILITIES = {
    "task_xml_normalization": True,
    "task_action_trigger_principal_pivots": True,
    "defender_mplog_triage": True,
    "firewall_w3c_log_parsing": True,
    "wer_key_value_normalization": True,
    "wmi_repository_string_pivots": True,
    # 클래스 이름 표식을 파일 오프셋과 함께 찾는 것까지만 한다. 레코드
    # 구조를 읽은 것이 아니므로 native_wmi_repository_decode 는 그대로 False.
    "wmi_persistence_class_marker_scan": True,
    "taskcache_registry_correlation": False,
    "task_security_descriptor_validation": False,
    "defender_event_mpcmdrun_correlation": False,
    "firewall_rule_store_correlation": False,
    "wer_dump_cab_reportqueue_correlation": False,
    "native_wmi_repository_decode": False,
    "wmi_filter_consumer_binding_reconstruction": False,
}
SYSTEM_REPORT_GRADE_BLOCKERS = [
    "task-cache-registry-correlation-not-implemented",
    "task-security-descriptor-validation-not-implemented",
    "task-history-event-correlation-not-implemented",
    "defender-event-and-mpcmdrun-correlation-not-implemented",
    "firewall-rule-store-correlation-not-implemented",
    "wer-dump-cab-reportqueue-correlation-not-implemented",
    "native-wmi-repository-decoding-not-implemented",
    "wmi-filter-consumer-binding-reconstruction-not-implemented",
    "known-answer-system-artifact-corpus-required",
    "windows-system-trusted-artifact-diff-required",
]
