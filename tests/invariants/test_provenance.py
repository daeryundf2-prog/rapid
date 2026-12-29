"""Run actual CLI phases against one evidence tree and an observable native ABI double."""

import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from rapidtriage import artifacts as providers
from rapidtriage.artifacts.windows import filesystem, registry_engine
from rapidtriage.cli import main
from rapidtriage.core import (
    collect_engine,
    indicator_kernel,
    native_engines,
    ntfs_native,
    run,
)
from rapidtriage.core.artifact_profiles import iter_artifact_output_rows
from tests.invariants.build_fixture import installed_test_module
from tests.invariants.engine_stages import (
    ENGINE_STAGES,
    FOLDER_ROWS,
    observe_folder_producers,
    populate_input,
    unavailable_row_engines,
    verify_rows,
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def json_file(path):
    return json.loads(path.read_text(encoding="utf-8"))


@contextmanager
def collection_build(directory, revision):
    """Import two distinguishable builds through the production loader and hash capture.

    Both implement the collection ABI with the Python reference methods. A call log
    proves that the selected module actually walked the input, independently of doctor.
    """
    name = "invariant_collect_" + revision
    source = (
        "from rapidtriage.core.collection_index import _list_dir, _scan_file\n"
        f"ABI_VERSION = {collect_engine.ABI_VERSION}\n"
        f"SOURCE_DIGEST = {native_engines.checkout_source_digest('rapid-collect')!r}\n"
        f"def engine_version(): return {collect_engine.ENGINE_VERSION!r}\n"
        f"REVISION = {revision!r}\n"
        "walks = []\n"
        "def list_entries(paths, workers):\n"
        "    walks.extend(paths)\n"
        "    return list(map(_list_dir, paths))\n"
        "def scan_files(jobs, workers):\n"
        "    return list(map(_scan_file, jobs))\n"
    )
    with (
        installed_test_module(directory, name, source) as build,
        patch.object(collect_engine, "NATIVE_MODULE", name),
    ):
        collect_engine.load_collect_extension.cache_clear()
        try:
            yield build
        finally:
            collect_engine.load_collect_extension.cache_clear()


def run_fixture(source, output, *options):
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
        status = main(["run", str(source), "--output-dir", str(output), *options])
    if status != 0:
        raise AssertionError(f"run exited with {status}: {errors.getvalue()}")
    return errors.getvalue()


ROW_STAGES = tuple(f"artifacts-{kind}" for kind, _, _ in FOLDER_ROWS.values())
ROW_ENGINES = set(FOLDER_ROWS)
OPTIONS = ("--mode", "seizure", "--read-only", "--no-case-db")


@contextmanager
def folder_profile():
    """Limit the fixture to the registered providers whose output this scenario reads."""
    kinds = tuple(kind for kind, _, _ in FOLDER_ROWS.values())
    builtins = providers.artifact_collectors()
    selected = [builtins[kind] for kind in kinds]
    profile = replace(run.RUN_PROFILES["seizure"], artifacts_kinds=kinds)
    with (
        patch.dict(run.RUN_PROFILES, {"seizure": profile}),
        patch.object(providers, "_builtin_providers", side_effect=selected.copy),
        patch.object(providers, "plugin_providers", return_value=[]),
    ):
        yield


class AfterProviders(Exception):
    """Simulated interruption after the provider row files and input fingerprint were flushed."""


class EngineInventoryTests(unittest.TestCase):
    def test_every_engine_reported_by_doctor_has_an_output_adapter(self):
        self.assertEqual({spec.key for spec in native_engines.ENGINES}, ENGINE_STAGES)
        with patch.object(indicator_kernel, "worker_path", return_value=None):
            doctor = native_engines.engine_statuses(diagnostics=True)
        self.assertCountEqual([row["engine"] for row in doctor], [*ENGINE_STAGES, "indicators"])


class RunProvenanceTests(unittest.TestCase):
    def verify_phase(self, output, build_digest, *, reused, current_request, producer_request):
        audit = json_file(output / "rapidtriage-run-audit.json")
        options = audit["provenance"]["options"]
        engines = {row["engine"]: row for row in options["tool_build"]["native_engines"]}
        self.assertCountEqual(
            [row["engine"] for row in options["tool_build"]["native_engines"]],
            [spec.key for spec in native_engines.ENGINES],
        )
        self.assertEqual((engines["collect"]["selected"], engines["collect"]["sha256"]), ("rust", build_digest))
        for key in ROW_ENGINES:
            self.assertEqual((engines[key]["requested"], engines[key]["selected"]), (current_request, "python"), key)

        # The audit's selection describes this run's environment. Link the actual
        # producer (recorded on the row) to this receipt through its JSONL digest.
        verify_rows(self, output, requested=producer_request)
        receipt = {row["label"]: row for row in audit["integrity"]["generated_outputs"]}
        checkpoints = json_file(output / "rapidtriage-run-checkpoints.json")
        by_stage = {row["stage"]: row for row in checkpoints["checkpoints"]}
        observed = {}
        for stage in ROW_STAGES:
            self.assertEqual(stage in options["reused_outputs"], reused, stage)
            self.assertEqual(by_stage[stage]["reused"], reused, stage)
            for label in (stage, stage + "-jsonl"):
                entry = receipt[label]
                path = Path(entry["path"])
                self.assertEqual(entry["sha256"], digest(path), label)
                self.assertEqual(entry["size"], path.stat().st_size, label)
                if label.endswith("-jsonl"):
                    observed[stage] = entry["sha256"]
        return observed

    def test_fresh_interrupt_resume_reuse_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            source, work = base / "source", base / "run"
            populate_input(source)
            environment = {spec.env_var: "python" for spec in native_engines.ENGINES}
            row_env = {spec.env_var: "rust" for spec in native_engines.ENGINES if spec.key in ROW_ENGINES}
            environment.update(row_env)
            environment.update(RAPIDTRIAGE_COLLECTION_INDEX="1", RAPIDTRIAGE_COLLECT_ENGINE="rust",
                               RAPIDTRIAGE_RUST_INDICATORS="0")

            with folder_profile(), patch.dict(os.environ, environment), unavailable_row_engines():
                with collection_build(base, "first") as (build, original_hash):
                    with observe_folder_producers() as ran:
                        run_fixture(source, base / "fresh", *OPTIONS)
                    self.assertLessEqual(ROW_ENGINES, ran)
                    self.assertIn(source, build.walks)
                    fresh = self.verify_phase(
                        base / "fresh", original_hash, reused=False, current_request="rust", producer_request="rust"
                    )

                    with (
                        observe_folder_producers() as ran,
                        patch("rapidtriage.core.run.stages.build_manifest", side_effect=AfterProviders),
                        self.assertRaises(AfterProviders),
                    ):
                        run_fixture(source, work, *OPTIONS)
                    self.assertLessEqual(ROW_ENGINES, ran)
                    self.assertFalse((work / "rapidtriage-run-audit.json").exists())
                    checkpoint_rows = {
                        stage: digest(work / "artifacts" / f"rapidtriage-{stage}.jsonl") for stage in ROW_STAGES
                    }
                    self.assertEqual(fresh, checkpoint_rows)

                    # Change the environment after interruption. On reuse, rows retain
                    # the original request even though this run would now choose Python.
                    python_request = dict.fromkeys(row_env, "python")
                    with patch.dict(os.environ, python_request):
                        for phase in ("resume after interruption", "reuse completed output"):
                            with self.subTest(phase=phase), observe_folder_producers() as ran:
                                build.walks.clear()
                                run_fixture(source, work, *OPTIONS, "--resume")
                                self.assertFalse(ROW_ENGINES.intersection(ran), ran)
                                self.assertIn(source, build.walks)
                                saved = self.verify_phase(work, original_hash, reused=True,
                                                          current_request="python", producer_request="rust")
                                self.assertEqual(saved, checkpoint_rows)

                        replay = ("--replay-audit", str(work / "rapidtriage-run-audit.json"))
                        errors = run_fixture(source, base / "same-build", *replay)
                        self.assertNotIn("다른 네이티브 엔진", errors)
                        self.verify_phase(base / "same-build", original_hash, reused=False,
                                          current_request="python", producer_request="python")

                with patch.dict(os.environ, python_request), collection_build(base, "second") as (build, new_hash):
                    self.assertNotEqual(original_hash, new_hash)
                    with observe_folder_producers() as ran:
                        errors = run_fixture(source, base / "changed-build", *replay)
                    self.assertLessEqual(ROW_ENGINES, ran)
                    self.assertIn(source, build.walks)
                    differences = [line for line in errors.splitlines() if "다른 네이티브 엔진" in line]
                    self.assertEqual(len(differences), 1, errors)
                    label = next(spec.label for spec in native_engines.ENGINES if spec.key == "collect")
                    for expected in (label, original_hash[:12], new_hash[:12]):
                        self.assertIn(expected, differences[0])
                    self.verify_phase(base / "changed-build", new_hash, reused=False,
                                      current_request="python", producer_request="python")


@contextmanager
def registry_build(directory, revision):
    # Reference reads behind the RegistryReader ABI. Count only real hive
    # operations. Loading the module for doctor/audit does not increment reads.
    name = "invariant_registry_" + revision
    source = (
        "from rapidtriage.artifacts.windows.registry import NativeRegistryHive, iter_registry_free_cell_candidates\n"
        f"ABI_VERSION = {registry_engine.REGISTRY_NATIVE_ABI_VERSION}\n"
        f"SOURCE_DIGEST = {native_engines.checkout_source_digest('rapid-registry')!r}\n"
        f"REVISION = {revision!r}\n"
        "reads = []\n"
        "class RegistryReader(NativeRegistryHive):\n"
        "    def __init__(self, data, errors, *geometry):\n"
        "        super().__init__(bytes(data))\n"
        "        self.errors = errors\n"
        "    def open_key(self, path, start=None):\n"
        "        return super().open_key(path, start=start)\n"
        "    def free_cell_candidates(self):\n"
        "        return iter_registry_free_cell_candidates(self)\n"
        "    def value_items(self, key):\n"
        "        return self.values_dict(key).items()\n"
        "    def utf16le_strings(self, end):\n"
        "        reads.append(end)\n"
        "        return super().utf16le_strings(end)\n"
    )
    with (
        installed_test_module(directory, name, source) as build,
        patch.object(registry_engine, "REGISTRY_NATIVE_MODULE", name),
        patch.object(registry_engine, "_extension", None),
    ):
        yield build


def registry_output(folder):
    path = folder / "artifacts/rapidtriage-artifacts-windows-registry.json"
    rows = [row for row in iter_artifact_output_rows(path) if row["artifact_type"] == "registry-hive"]
    if len(rows) != 1 or rows[0]["details"].get("native_registry_engine") != "rust":
        raise AssertionError("expected a registry-hive row from the native ABI")
    audit = json_file(folder / "rapidtriage-run-audit.json")
    options = audit["provenance"]["options"]
    recorded = next(row for row in options["tool_build"]["native_engines"] if row["engine"] == "registry")
    row_hash = digest(path.with_suffix(".jsonl"))
    entry = next(row for row in audit["integrity"]["generated_outputs"] if row["label"] == "artifacts-windows-registry-jsonl")
    if row_hash != entry["sha256"]:
        raise AssertionError("receipt does not cover the registry rows on disk")
    return recorded["sha256"], row_hash, "artifacts-windows-registry" in options["reused_outputs"]


SIGNATURE_SAMPLE = b"AB" * 32


@contextmanager
def signature_build(directory, revision):
    # The tagged module is shared by doctor and the filesystem collector.
    # Neither helper is used by the run's Python-only MFT record parser.
    name = "invariant_ntfs_" + revision
    source = (
        "from collections import Counter\n"
        "from rapidtriage.artifacts.windows.filesystem import _looks_like_text_python\n"
        f"REVISION = {revision!r}\n"
        "histograms, classifications = [], []\n"
        "def byte_histogram(sample):\n"
        "    histograms.append(sample)\n"
        "    counts = Counter(sample)\n"
        "    return [counts[i] for i in range(256)]\n"
        "def looks_like_text(sample):\n"
        "    classifications.append(sample)\n"
        "    return _looks_like_text_python(sample)\n"
    )
    with installed_test_module(directory, name, source) as (module, sha):
        with (
            patch.object(ntfs_native, "load_native_ntfs_parser", return_value=(module, "")),
            patch.object(filesystem.signatures, "load_native_ntfs_parser", return_value=(module, "")),
        ):
            yield module, sha


def signature_output(folder, sample):
    summary = folder / "artifacts/rapidtriage-artifacts-windows-filesystem.json"
    rows = [
        row["details"] for row in iter_artifact_output_rows(summary)
        if row["artifact_type"] == "file-signature-mismatch" and row["path"] == str(sample)
    ]
    if len(rows) != 1:
        raise AssertionError(f"expected one signature row for {sample}, observed {len(rows)}")
    audit = json_file(folder / "rapidtriage-run-audit.json")
    label = "artifacts-windows-filesystem-jsonl"
    integrity = next(item for item in audit["integrity"]["generated_outputs"] if item["label"] == label)
    checksum = digest(summary.with_suffix(".jsonl"))
    if integrity["sha256"] != checksum:
        raise AssertionError("filesystem JSONL does not match the receipt")
    options = audit["provenance"]["options"]
    engine = next(e for e in options["tool_build"]["native_engines"] if e["engine"] == "ntfs")
    return rows[0], checksum, engine["sha256"], "artifacts-windows-filesystem" in options["reused_outputs"]


def signature_calls(module):
    return module.histograms.count(SIGNATURE_SAMPLE), module.classifications.count(SIGNATURE_SAMPLE)


class ReusedProducerBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        source, work = base / "source", base / "output"
        populate_input(source)
        sample = source / "signature.jpg"
        sample.write_bytes(SIGNATURE_SAMPLE)
        env = {spec.env_var: "python" for spec in native_engines.ENGINES}
        env.update(RAPIDTRIAGE_REGISTRY_ENGINE="rust", RAPIDTRIAGE_NTFS_ENGINE="rust",
                   RAPIDTRIAGE_RUST_INDICATORS="0", RAPIDTRIAGE_COLLECTION_INDEX="0")
        replay = ("--replay-audit", str(work / "rapidtriage-run-audit.json"))
        with folder_profile(), patch.dict(os.environ, env):
            with registry_build(base, "producer") as (original, cls.a), signature_build(base, "producer") as (stats, cls.ntfs_a):
                run_fixture(source, base / "fresh", *OPTIONS)
                if not original.reads:
                    raise AssertionError("the producer did not decode the synthetic hive")
                cls.fresh = registry_output(base / "fresh")
                cls.fresh_signature = signature_output(base / "fresh", sample)
                cls.fresh_calls = signature_calls(stats)

                with patch.object(run.stages, "build_manifest", side_effect=AfterProviders):
                    try:
                        run_fixture(source, work, *OPTIONS)
                    except AfterProviders:
                        pass
                    else:
                        raise AssertionError("the filesystem stage was not interrupted")
                cls.interrupted_calls = signature_calls(stats)
                cls.interrupted_stream = digest(work / "artifacts/rapidtriage-artifacts-windows-filesystem.jsonl")

            with registry_build(base, "replacement") as (replacement, cls.b), signature_build(base, "replacement") as (stats, cls.ntfs_b):
                run_fixture(source, work, *OPTIONS, "--resume")
                cls.resumed_signature = signature_output(work, sample)
                cls.statistics_calls_on_resume = signature_calls(stats)
                run_fixture(source, work, *OPTIONS, "--resume")
                cls.reused_signature = signature_output(work, sample)
                cls.statistics_calls_on_reuse = signature_calls(stats)
                cls.replacement_reads_on_reuse = list(replacement.reads)
                cls.reused = registry_output(work)
                cls.replay_b = run_fixture(source, base / "replay-b", *replay)
                cls.replayed_b = registry_output(base / "replay-b")
                cls.signature_b = signature_output(base / "replay-b", sample)
                cls.replay_b_calls = signature_calls(stats)
                cls.replacement_reads_on_replay = list(replacement.reads)

            with registry_build(base, "producer") as (original, digest_a), signature_build(base, "producer") as (stats, sha):
                if (digest_a, sha) != (cls.a, cls.ntfs_a):
                    raise AssertionError("could not restore the producer builds")
                cls.replay_a = run_fixture(source, base / "replay-a", *replay)
                cls.replayed_a = registry_output(base / "replay-a")
                cls.signature_a = signature_output(base / "replay-a", sample)
                cls.replay_a_calls = signature_calls(stats)
                cls.producer_reads_on_replay = list(original.reads)

    def test_signature_bytes_follow_the_observed_histogram_and_text_backends(self):
        self.assertNotEqual(self.ntfs_a, self.ntfs_b)
        # WHY: evidence: the collector and the file list each read the sample: the file list covers what lies beside ``Users`` too.
        self.assertEqual(self.fresh_calls, (2, 2))
        # WHY: provenance: the interrupted run ends before its file list, which the resumed run then makes; the next one reads nothing again.
        self.assertEqual(self.interrupted_calls, (3, 3))
        self.assertEqual(self.statistics_calls_on_resume, (1, 1))
        self.assertEqual(self.statistics_calls_on_reuse, (1, 1))
        self.assertEqual(self.replay_a_calls, (2, 2))
        # WHY: provenance: on top of the one of the resumed run, which had the same build.
        self.assertEqual(self.replay_b_calls, (3, 3))
        for observed, reused in (
            (self.fresh_signature, False), (self.resumed_signature, True), (self.reused_signature, True),
            (self.signature_a, False), (self.signature_b, False),
        ):
            row, checksum, _, was_reused = observed
            self.assertEqual(was_reused, reused)
            self.assertEqual(checksum, self.interrupted_stream)
            self.assertEqual((row["detected_signature_kind"], row["content_entropy"]), ("text", 1.0))
            self.assertEqual(row["source_hashes"]["sha256"], hashlib.sha256(SIGNATURE_SAMPLE).hexdigest())
        self.assertEqual(self.fresh_signature[2], self.ntfs_a)
        self.assertEqual(self.signature_b[2], self.ntfs_b)
        self.assertEqual(self.signature_a[2], self.ntfs_a)
        self.assertNotIn("NTFS:", self.replay_a)

    @unittest.expectedFailure  # #213: the MFT parser and signature stage have different producers.
    def test_signature_replay_warns_when_the_histogram_build_changed(self):
        warnings = [line for line in self.replay_b.splitlines() if "NTFS:" in line]
        self.assertEqual(len(warnings), 1)
        for sha in (self.ntfs_a, self.ntfs_b):
            self.assertIn(sha[:12], warnings[0])

    def test_only_fresh_and_replay_decode_the_hive(self):
        self.assertNotEqual(self.a, self.b)
        self.assertEqual(self.replacement_reads_on_reuse, [])
        self.assertTrue(self.replacement_reads_on_replay)
        self.assertTrue(self.producer_reads_on_replay)
        self.assertEqual((self.fresh[0], self.fresh[2]), (self.a, False))
        self.assertEqual(self.reused[1:], (self.fresh[1], True))
        self.assertEqual(self.replayed_a, (self.a, self.fresh[1], False))
        self.assertEqual(self.replayed_b, (self.b, self.fresh[1], False))

    @unittest.expectedFailure  # #213 / #223: a reused output needs its original producer build.
    def test_replaying_with_the_original_producer_does_not_warn(self):
        label = next(spec.label for spec in native_engines.ENGINES if spec.key == "registry")
        self.assertNotIn(f"{label}:", self.replay_a)

    @unittest.expectedFailure  # #213 / #223: replay must disclose the changed producer build.
    def test_replaying_with_the_replacement_warns_about_both_builds(self):
        for fingerprint in (self.a[:12], self.b[:12]):
            self.assertIn(fingerprint, self.replay_b)
