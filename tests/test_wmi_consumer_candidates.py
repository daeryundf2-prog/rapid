"""A carved WMI string window cannot establish command execution."""

import unittest

from rapidtriage.artifacts.windows.system import (
    wmi_persistence_candidates,
    wmi_repository_string_occurrences,
)
from rapidtriage.core.triage_rules.antiforensics import WmiPersistenceRunsACommand
from rapidtriage.core.triage_rules.base import FlagContext, RowView


def flag(details):
    row = RowView(kind="artifact", collection="artifacts", source_kind="artifact", index=0,
                  row={"artifact_type": "wmi-persistence-candidate", "details": details})
    return WmiPersistenceRunsACommand().apply(row, FlagContext())


class WmiConsumerCandidateTests(unittest.TestCase):
    def test_document_near_filter_is_only_a_nearby_string(self):
        path = r"C:\Demo\notes.txt"
        blob = b"__EventFilter\0" + path.encode() + b"\0"
        candidate, = wmi_persistence_candidates(wmi_repository_string_occurrences(blob))
        self.assertIn(path, candidate["nearby_strings"])
        self.assertIsNone(flag(candidate))
        self.assertEqual(candidate["command_candidates"], [])
        self.assertNotIn("wmi-command-candidate", candidate["risk_flags"])

    def test_executable_property_path_can_contain_spaces(self):
        path = r"C:\Program Files\demo.exe"
        blob = b"CommandLineEventConsumer\0ExecutablePath\0" + path.encode() + b"\0"
        candidate, = wmi_persistence_candidates(wmi_repository_string_occurrences(blob))
        self.assertIn(path, candidate["command_candidates"])
        self.assertIsNotNone(flag(candidate))

    def test_external_script_file_is_a_review_candidate(self):
        script = r"C:\Demo\notice.vbs"
        blob = b"ActiveScriptEventConsumer\0ScriptFileName\0" + script.encode() + b"\0"
        candidate, = wmi_persistence_candidates(wmi_repository_string_occurrences(blob))
        self.assertEqual(candidate["script_candidates"], [script])
        self.assertIsNotNone(flag(candidate))

    def test_executable_substring_in_a_document_name_stays_a_nearby_string(self):
        document = r"C:\Demo files\viewer.exe notes.txt"
        for properties in (["ExecutablePath"], [], ["CommandLineTemplate", "ExecutablePath"]):
            with self.subTest(properties=properties):
                fields = ["CommandLineEventConsumer", *properties, document]
                blob = "\0".join(fields).encode()
                candidate, = wmi_persistence_candidates(wmi_repository_string_occurrences(blob))
                self.assertIn(document, candidate["nearby_strings"])
                self.assertEqual(candidate["command_candidates"], [])
                self.assertNotIn("wmi-command-candidate", candidate["risk_flags"])
                self.assertNotEqual(candidate["parser_confidence"], "high")
                self.assertIsNone(flag(candidate))

    def test_legacy_rule_rechecks_document_with_executable_substring(self):
        self.assertIsNone(flag({
            "marker_class": "CommandLineEventConsumer",
            "property_marker_hits": ["ExecutablePath"],
            "command_candidates": [r"C:\Demo files\viewer.exe notes.txt"],
        }))

    def test_command_template_preserves_a_positional_document_argument(self):
        command = r"C:\Demo files\preview.cmd notes.txt"
        fields = ["CommandLineEventConsumer", "CommandLineTemplate", command]
        blob = "\0".join(fields).encode()
        candidate, = wmi_persistence_candidates(wmi_repository_string_occurrences(blob))
        self.assertEqual(candidate["command_candidates"], [command])
        self.assertIsNotNone(flag(candidate))

    def test_unquoted_command_template_keeps_arguments_after_spaced_path(self):
        command = r"C:\Program Files\Demo\viewer.exe /?"
        blob = ("CommandLineEventConsumer\0CommandLineTemplate\0" + command + "\0").encode("utf-16le")
        candidate, = wmi_persistence_candidates(wmi_repository_string_occurrences(blob))
        self.assertEqual(candidate["command_candidates"], [command])
        self.assertIsNotNone(flag(candidate))

    def test_document_path_is_not_a_script_or_command(self):
        for marker, prop in (("ActiveScriptEventConsumer", "ScriptFileName"),
                             ("CommandLineEventConsumer", "CommandLineTemplate")):
            with self.subTest(marker=marker):
                document = r"C:\Demo\meeting notes.txt"
                blob = "\0".join((marker, prop, document)).encode()
                candidate, = wmi_persistence_candidates(wmi_repository_string_occurrences(blob))
                self.assertIn(document, candidate["nearby_strings"])
                self.assertEqual(candidate["script_candidates"], [])
                self.assertEqual(candidate["command_candidates"], [])
                self.assertIsNone(flag(candidate))

    def test_legacy_candidate_needs_matching_consumer_and_command(self):
        for marker, value in (("__EventFilter", "demo.exe"),
                              ("ActiveScriptEventConsumer", "demo.exe"),
                              ("CommandLineEventConsumer", r"C:\Demo\notes.txt")):
            with self.subTest(marker=marker):
                self.assertIsNone(flag({"marker_class": marker, "command_candidates": [value]}))
