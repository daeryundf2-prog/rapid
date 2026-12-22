"""Messenger review payloads, manifests, validation plans and gates for mobile exports."""

from __future__ import annotations

from .accuracy_gates import chat_app_core_accuracy_gates
from .export_framework import (
    build_messenger_export_framework_manifest,
    messenger_participant_count,
    messenger_row_citation,
    messenger_table_citation,
)
from .extended import (
    build_extended_messenger_parser_manifest,
    build_extended_messenger_report_grade_validation_plan,
    extended_messenger_database_review_payload,
    extended_messenger_message_review_profile,
)
from .kakaotalk import (
    build_kakaotalk_parser_manifest,
    build_kakaotalk_report_grade_validation_plan,
    kakaotalk_compatibility_assessment,
    kakaotalk_compatibility_payload,
    kakaotalk_database_review_payload,
    kakaotalk_message_review_profile,
)
from .reportability import (
    chat_app_commercial_uplift_evidence,
    chat_app_reportability_decision,
    chat_app_review_payload,
    messenger_export_functional_profile,
)
from .service_profiles import (
    chat_app_issue_matrix,
    chat_app_native_capabilities,
    chat_app_profile,
    chat_app_qc_prep_contracts,
    chat_app_qc_prep_item_numbers,
    chat_app_report_grade_assessment,
    chat_app_scope_profile,
    chat_app_strategy_profile,
)
from .signal import (
    build_signal_parser_manifest,
    build_signal_report_grade_validation_plan,
    signal_database_review_payload,
    signal_message_review_profile,
)
from .telegram import (
    build_telegram_parser_manifest,
    build_telegram_report_grade_validation_plan,
    telegram_database_review_payload,
    telegram_message_review_profile,
)
from .trusted_diff import build_chat_app_trusted_diff, index_chat_app_trusted_rows
from .whatsapp import (
    build_whatsapp_parser_manifest,
    build_whatsapp_report_grade_validation_plan,
    whatsapp_database_review_payload,
    whatsapp_message_review_profile,
)

__all__ = [
    "build_chat_app_trusted_diff",
    "build_extended_messenger_parser_manifest",
    "build_extended_messenger_report_grade_validation_plan",
    "build_kakaotalk_parser_manifest",
    "build_kakaotalk_report_grade_validation_plan",
    "build_messenger_export_framework_manifest",
    "build_signal_parser_manifest",
    "build_signal_report_grade_validation_plan",
    "build_telegram_parser_manifest",
    "build_telegram_report_grade_validation_plan",
    "build_whatsapp_parser_manifest",
    "build_whatsapp_report_grade_validation_plan",
    "chat_app_commercial_uplift_evidence",
    "chat_app_core_accuracy_gates",
    "chat_app_issue_matrix",
    "chat_app_native_capabilities",
    "chat_app_profile",
    "chat_app_qc_prep_contracts",
    "chat_app_qc_prep_item_numbers",
    "chat_app_report_grade_assessment",
    "chat_app_reportability_decision",
    "chat_app_review_payload",
    "chat_app_scope_profile",
    "chat_app_strategy_profile",
    "extended_messenger_database_review_payload",
    "extended_messenger_message_review_profile",
    "index_chat_app_trusted_rows",
    "kakaotalk_compatibility_assessment",
    "kakaotalk_compatibility_payload",
    "kakaotalk_database_review_payload",
    "kakaotalk_message_review_profile",
    "messenger_export_functional_profile",
    "messenger_participant_count",
    "messenger_row_citation",
    "messenger_table_citation",
    "signal_database_review_payload",
    "signal_message_review_profile",
    "telegram_database_review_payload",
    "telegram_message_review_profile",
    "whatsapp_database_review_payload",
    "whatsapp_message_review_profile",
]
