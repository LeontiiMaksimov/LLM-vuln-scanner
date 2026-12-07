"""
End-to-end tests: the whole pipeline against tests/fixtures/vulnparse.

The model is a scripted fake (tests/fake_llm.py) served over the real
OpenAI-compatible protocol, so everything between "config file" and
"report on disk" runs for real: inventory, extraction, call graph,
prompt assembly, the HTTP client, finding storage, the judge, variant
analysis, reporting - and, in the fuzzing test, clang, libFuzzer,
AddressSanitizer and the sandbox.

Run:
    python -m unittest tests.test_e2e -v

The fuzzing test needs clang with libFuzzer and the sanitizer runtimes.
Where those are missing it is SKIPPED with the reason printed; set
SCANNER_E2E_REQUIRE_FUZZ=1 to make that a failure instead (CI).
SCANNER_E2E_KEEP=1 keeps the scratch directory for inspection.
"""

from __future__ import annotations
import asyncio
import io
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from rich.console import Console                      # noqa: E402

from scanner import main as scanner_main              # noqa: E402
from scanner.config import apply_workdir, load_config  # noqa: E402
from scanner.evidence import TIER_RANK                # noqa: E402
from scanner.fuzz import toolchain                    # noqa: E402
from tests.fake_llm import FakeLLMServer, VulnparseScript, call_kind  # noqa: E402

FIXTURE = PROJECT_ROOT / "tests" / "fixtures" / "vulnparse"


class EndToEndCase(unittest.TestCase):
    """Common setup: a copy of the fixture, a fake model server, a config."""

    def setUp(self) -> None:
        self.base = tempfile.mkdtemp(prefix="vulnscan-e2e-")
        # World-traversable: when the suite runs as root, builds and
        # fuzzers run as an unprivileged user that must reach these.
        os.chmod(self.base, 0o755)
        self.repo = os.path.join(self.base, "repo")
        shutil.copytree(FIXTURE, self.repo)
        for root, dirs, files in os.walk(self.repo):
            os.chmod(root, 0o755)
            for name in files:
                os.chmod(os.path.join(root, name), 0o644)
        self.workdir = os.path.join(self.base, "out")
        os.makedirs(self.workdir)

        self.script = VulnparseScript()
        self.server = FakeLLMServer(self.script, context_window=32768).start()

        # Keep the scan's log next to its output; keep the console quiet.
        self._log_handler = logging.FileHandler(os.path.join(self.base, "scan.log"))
        self._log_handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root_logger = logging.getLogger()
        self._old_level = root_logger.level
        root_logger.addHandler(self._log_handler)
        root_logger.setLevel(logging.INFO)
        self._console = mock.patch.object(
            scanner_main, "console", Console(file=io.StringIO()))
        self._console.start()

    def tearDown(self) -> None:
        self._console.stop()
        root_logger = logging.getLogger()
        root_logger.removeHandler(self._log_handler)
        root_logger.setLevel(self._old_level)
        self._log_handler.close()
        self.server.stop()
        if os.environ.get("SCANNER_E2E_KEEP"):
            print(f"\n[e2e] kept {self.base}", file=sys.stderr)
        else:
            shutil.rmtree(self.base, ignore_errors=True)

    # ── Helpers ──────────────────────────────────────────────

    def make_config(self, base_url: str | None = None, **sections):
        raw = {
            "target": {"repo_root": self.repo, "project_name": "vulnparse",
                       "languages": ["c", "cpp"]},
            "llm": {
                "backend": "strata",                # the OpenAI-compatible path
                "base_url": base_url or self.server.base_url,
                "max_concurrent_requests": 4,
                "retry_backoff_seconds": [0, 0, 0],
                "outage_grace_seconds": 0,
            },
            "passes": {
                "individual_analysis": {
                    "enabled": True,
                    "lenses": ["memory_safety", "input_validation"],
                },
            },
            "sast": {"semgrep": {"enabled": False}, "cflow": {"enabled": False},
                     "bandit": {"enabled": False}},
            "limits": {"parser_threads": 1},
            "output": {"live_report_interval_seconds": 0},
            "fuzzing": {
                "enabled": "auto", "workers": 3,
                "slice_seconds": 6, "plateau_seconds": 4,
                "max_seconds_per_target": 12, "input_timeout_seconds": 5,
                "repro_runs": 3, "minimize_seconds": 2,
                "max_generated_targets": 4,
            },
        }
        for section, values in sections.items():
            raw.setdefault(section, {}).update(values)
        path = os.path.join(self.base, "config.yaml")
        with open(path, "w") as f:
            yaml.safe_dump(raw, f)
        config = load_config(path)
        apply_workdir(config, self.workdir)
        return config

    def scan(self, config, **kwargs) -> int:
        return asyncio.run(scanner_main.run_scan(config, **kwargs))

    def report(self, fmt: str = "json"):
        path = os.path.join(self.workdir, "reports", f"vulnparse_latest.{fmt}")
        self.assertTrue(os.path.isfile(path), f"missing report {path}")
        with open(path) as f:
            return json.load(f) if fmt in ("json", "sarif") else f.read()

    def db(self) -> sqlite3.Connection:
        db = sqlite3.connect(os.path.join(self.workdir, "scan.db"))
        db.row_factory = sqlite3.Row
        self.addCleanup(db.close)
        return db

    def entry_for(self, findings: list[dict], function: str) -> dict:
        matches = [f for f in findings if f.get("function_name") == function]
        self.assertEqual(
            len(matches), 1,
            f"expected exactly one report entry for {function}, got "
            f"{[(m['id'], m['evidence_tier']) for m in matches]}")
        return matches[0]

    def assert_sorted_by_evidence(self, findings: list[dict]) -> None:
        ranks = [TIER_RANK[f["evidence_tier"]] for f in findings]
        self.assertEqual(ranks, sorted(ranks, reverse=True),
                         "report entries are not ordered by evidence tier")


# ═══════════════════════════════════════════════════════════════

class TestLLMOnlyScan(EndToEndCase):
    """The scan without a fuzzer: what the LLM lane alone must get right."""

    def test_unreachable_model_endpoint_exits_2(self):
        """A scan that needs the model, with its endpoint down, exits 2
        (the documented "model endpoint not usable at startup"), not 4,
        so a monitor can tell a dead server from a bad config."""
        config = self.make_config(base_url="http://127.0.0.1:9/v1")  # nothing listens
        self.assertEqual(self.scan(config, no_fuzz=True), 2)

    def test_full_pipeline(self):
        config = self.make_config()
        code = self.scan(config, no_fuzz=True)
        self.assertEqual(code, 0)

        report = self.report()
        findings = report["findings"]
        self.assertEqual(report["report_kind"], "final")
        self.assertEqual(report["scan"]["run_status"], "complete")
        self.assert_sorted_by_evidence(findings)

        # Planted bug 1: found by two lenses, stored once, judge-confirmed.
        name = self.entry_for(findings, "vp_parse_name")
        self.assertEqual(name["evidence_tier"], "judge_confirmed")
        self.assertEqual(name["verification_status"], "CONFIRMED")
        self.assertEqual(name["adjusted_severity"], "CRITICAL")
        self.assertEqual(name["quote_verified"], 1)
        self.assertEqual(name["confirmed_by_multiple_lenses"], 1)
        self.assertIs(findings[0], name, "the confirmed critical bug must rank first")

        # Planted bug 2: nobody reported it directly; variant analysis
        # of the confirmed bug found it in the sibling function.
        tag = self.entry_for(findings, "vp_parse_tag")
        self.assertEqual(tag["origin"], "variant")
        self.assertEqual(tag["parent_finding_id"], name["id"])
        self.assertEqual(tag["evidence_tier"], "judge_confirmed")

        # Planted bug 3: the judge "refuted" it by quoting a guard that
        # is not in the code. The refutation is thrown out and the
        # finding kept, at the lowest tier.
        blob = self.entry_for(findings, "vp_parse_blob")
        self.assertEqual(blob["verification_status"], "UNCERTAIN")
        self.assertEqual(blob["evidence_tier"], "unverified")
        self.assertIn("does not appear in the code", blob["verification_reasoning"])

        # The safe decoy (refuted with a real guard) and the hallucinated
        # finding (quoted code not in the source) are not reported.
        reported = {f["function_name"] for f in findings}
        self.assertNotIn("vp_parse_label", reported)
        self.assertNotIn("vp_copy_bounded", reported)
        db = self.db()
        hallucinated = db.execute(
            "SELECT lf.quote_verified, lf.confidence, lf.verification_status "
            "FROM llm_findings lf JOIN functions f ON lf.function_id = f.id "
            "WHERE f.name = 'vp_copy_bounded'").fetchone()
        self.assertEqual(hallucinated["quote_verified"], 0)
        self.assertLessEqual(hallucinated["confidence"], 30)
        self.assertEqual(hallucinated["verification_status"], "FALSE_POSITIVE")

        # Nothing was executed, and the report says so.
        self.assertEqual(report["summary"]["by_evidence_tier"]["crash_reproduced"], 0)
        html = self.report("html")
        self.assertIn("did not run (LLM-only scan)", html)
        self.assertNotIn("REPRODUCED CRASH", html)

        # SARIF: same order, evidence tier on every result.
        sarif = self.report("sarif")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), len(findings))
        self.assertEqual(results[0]["properties"]["evidence_tier"], "judge_confirmed")
        self.assertEqual(
            results[0]["locations"][0]["logicalLocations"][0]["name"], "vp_parse_name")
        self.assertGreater(results[0]["rank"], results[-1]["rank"])

        # Every eligible function was analysed; none left mid-flight.
        states = dict(db.execute(
            "SELECT scan_status, COUNT(*) FROM functions GROUP BY scan_status"))
        self.assertNotIn("analyzing", states)
        self.assertNotIn("pending", states)
        self.assertNotIn("error", states)

        # The model was discovered from /v1/models, JSON mode was used,
        # and lens gating kept unrelated lenses away.
        self.assertIn("/v1/models", self.server.paths)
        analysis = [r for r in self.server.requests if call_kind(r) == "analysis"]
        self.assertTrue(all(r["model"] == "fake-model" for r in analysis))
        self.assertTrue(all("response_format" in r for r in analysis))
        self.assertGreater(self.script.kinds["judge"], 0)
        self.assertGreater(self.script.kinds["variant"], 0)

    def test_context_reaches_the_model(self):
        """With a large window the prompt carries the header and the caller."""
        config = self.make_config()
        self.assertEqual(self.scan(config, no_fuzz=True), 0)
        prompts = [
            r["messages"][-1]["content"] for r in self.server.requests
            if call_kind(r) == "analysis"
            and "Function: `vp_parse_name" in r["messages"][-1]["content"]]
        self.assertTrue(prompts)
        prompt = prompts[0]
        self.assertIn("#define VP_NAME_MAX", prompt)       # from include/vp.h
        self.assertIn("case VP_T_NAME:", prompt)           # the caller's body
        # Cache-friendly layout: the code comes before the lens instructions.
        self.assertLess(prompt.index("## Function Body"), prompt.index("## Your Task"))

    def test_small_context_window_falls_back_to_compact_prompts(self):
        self.server.context_window = 8192
        config = self.make_config()
        self.assertEqual(self.scan(config, no_fuzz=True), 0)
        findings = self.report()["findings"]
        self.entry_for(findings, "vp_parse_name")
        analysis = [r for r in self.server.requests if call_kind(r) == "analysis"]
        # Compact layout: the lens prompt is the system prompt.
        self.assertTrue(any("memory safety" in r["messages"][0]["content"]
                            for r in analysis))

    def test_server_without_json_mode(self):
        """response_format rejected: degrade once, keep going."""
        self.server.supports_response_format = False
        config = self.make_config()
        self.assertEqual(self.scan(config, no_fuzz=True), 0)
        self.entry_for(self.report()["findings"], "vp_parse_name")
        with_format = [r for r in self.server.requests if "response_format" in r]
        self.assertEqual(with_format, [], "rejected requests must not reach the script")

    def test_findings_confirmed_only_in_the_final_judge_pass_still_seed_variants(self):
        """inline_judge off: Pass 7 confirms, then variant analysis runs."""
        config = self.make_config(analysis={"inline_judge": False})
        self.assertEqual(self.scan(config, no_fuzz=True), 0)
        findings = self.report()["findings"]
        self.entry_for(findings, "vp_parse_name")
        variant = self.entry_for(findings, "vp_parse_tag")
        self.assertEqual(variant["origin"], "variant")
        # ...and the variant finding was itself judged.
        self.assertIn(variant["verification_status"], ("CONFIRMED", "LIKELY_TRUE"))

    def test_missing_fuzzing_toolchain_degrades_to_llm_only_and_says_so(self):
        no_compiler = {"build": {"cc": "no-such-clang", "cxx": "no-such-clang++"}}
        config = self.make_config(fuzzing=dict(no_compiler, enabled="auto"))
        self.assertEqual(self.scan(config), 0)
        self.entry_for(self.report()["findings"], "vp_parse_name")
        log = Path(self.base, "scan.log").read_text()
        self.assertIn("FUZZING IS OFF", log)
        self.assertIn("no-such-clang", log)
        self.assertIn("LLM-only", log)

        # Asked for explicitly, a missing toolchain is an error, not a surprise.
        config = self.make_config(fuzzing=dict(no_compiler, enabled=True))
        self.assertEqual(self.scan(config), 4)

    def test_time_budget_stops_early_and_resume_finishes(self):
        config = self.make_config(analysis={"time_budget_hours": 1e-9})
        self.assertEqual(self.scan(config, no_fuzz=True), 0)
        report = self.report()
        self.assertEqual(report["scan"]["run_status"], "partial")
        self.assertGreater(report["scan"]["functions_pending"], 0)

        config = self.make_config()
        self.assertEqual(self.scan(config, no_fuzz=True, resume=True), 0)
        report = self.report()
        self.assertEqual(report["scan"]["run_status"], "complete")
        self.assertEqual(report["scan"]["functions_pending"], 0)
        self.entry_for(report["findings"], "vp_parse_name")

    def test_a_lens_that_keeps_failing_leaves_the_scan_partial_until_resumed(self):
        from tests.fake_llm import lens_of, user_of
        inner = self.script
        broken = {"on": True}

        def garbage_for_one_lens(request):
            # Every attempt at vp_parse_tag's memory_safety lens, the
            # retry ladder's trimmed "minimal" prompt included (identified
            # by the function's definition in the code shown).
            user = user_of(request).split("## Function Body", 1)[-1]
            if broken["on"] and call_kind(request) == "analysis" \
                    and "int vp_parse_tag(" in user.split("\n## ", 1)[0] \
                    and lens_of(request) != "input_validation":
                return "I would rather not answer in JSON."
            return inner(request)

        self.server.script = garbage_for_one_lens
        self.assertEqual(self.scan(self.make_config(), no_fuzz=True), 0)
        report = self.report()
        self.assertEqual(report["scan"]["run_status"], "partial")
        self.assertEqual(report["scan"]["functions_failed"], 1)

        broken["on"] = False
        self.assertEqual(self.scan(self.make_config(), no_fuzz=True, resume=True), 0)
        report = self.report()
        self.assertEqual(report["scan"]["run_status"], "complete")
        self.assertEqual(report["scan"]["functions_failed"], 0)
        self.entry_for(report["findings"], "vp_parse_tag")

    def test_model_outage_keeps_results_and_resume_completes(self):
        """The endpoint dies mid-scan: exit 7, interim report, clean resume."""
        calls = {"n": 0}
        inner = self.script

        def dies_after_a_while(request):
            if call_kind(request) == "analysis":
                calls["n"] += 1
                if calls["n"] == 6:
                    # Close the listening socket: later calls are refused.
                    import threading
                    threading.Thread(target=self.server.stop, daemon=True).start()
            return inner(request)

        self.server.script = dies_after_a_while
        config = self.make_config()
        code = self.scan(config, no_fuzz=True)
        self.assertEqual(code, 7)
        interim = self.report()
        self.assertEqual(interim["report_kind"], "interim")
        db = self.db()
        self.assertEqual(db.execute(
            "SELECT status FROM scan_runs ORDER BY id DESC LIMIT 1").fetchone()[0],
            "failed")

        # Bring a server back (new port) and resume in the same workdir.
        revived = FakeLLMServer(inner, context_window=32768).start()
        try:
            config = self.make_config(base_url=revived.base_url)
            self.assertEqual(self.scan(config, no_fuzz=True, resume=True), 0)
        finally:
            revived.stop()
        report = self.report()
        self.assertEqual(report["scan"]["run_status"], "complete")
        self.assertEqual(report["scan"]["functions_pending"], 0)
        findings = report["findings"]
        self.entry_for(findings, "vp_parse_name")
        self.entry_for(findings, "vp_parse_tag")
        # No duplicates from the interrupted function being redone.
        db = self.db()
        per_function = db.execute(
            "SELECT f.name, COUNT(*) FROM llm_findings lf "
            "JOIN functions f ON lf.function_id = f.id "
            "WHERE lf.origin = 'llm' GROUP BY f.name").fetchall()
        self.assertTrue(all(count == 1 for _, count in per_function), per_function)

    def test_dry_run_needs_no_model(self):
        self.server.stop()
        self.server = FakeLLMServer(self.script).start()   # tearDown stops this one
        config = self.make_config(base_url="http://127.0.0.1:9/v1")  # nothing listens
        self.assertEqual(self.scan(config, dry_run=True), 0)
        self.assertEqual(self.report()["findings"], [])

    def test_ollama_backend_still_works(self):
        """A v1-style config (no llm.backend) drives the Ollama protocol."""
        config = self.make_config()
        config.llm.backend = "ollama"
        config.llm.host = self.server.ollama_host
        config.llm.base_url = ""
        config.llm.model = "fake-model"
        self.assertEqual(self.scan(config, no_fuzz=True), 0)
        self.entry_for(self.report()["findings"], "vp_parse_name")
        self.assertIn("/api/chat", self.server.paths)
        self.assertNotIn("/v1/chat/completions", self.server.paths)


# ═══════════════════════════════════════════════════════════════

class TestFuzzingScan(EndToEndCase):
    """The scan with both lanes: must find and reproduce a planted crash."""

    def require_toolchain(self, config):
        caps = asyncio.run(toolchain.detect(
            config.fuzzing, config.target.repo_root, config.target.languages))
        if not caps.enabled:
            message = f"fuzzing toolchain unavailable: {caps.reason}"
            if os.environ.get("SCANNER_E2E_REQUIRE_FUZZ"):
                self.fail(message)
            self.skipTest(message)
        return caps

    def run_reproducer(self, command: str) -> subprocess.CompletedProcess:
        """Run the report's reproduce command exactly as printed."""
        if os.geteuid() == 0:
            # The suite may run as root; a crash reproducer never should.
            command = f"setpriv --reuid=65534 --regid=65534 --clear-groups sh -c {json.dumps(command)}"
        return subprocess.run(
            command, shell=True, capture_output=True, text=True, timeout=120)

    def test_finds_and_reproduces_planted_crashes(self):
        config = self.make_config(fuzzing={"enabled": True})
        caps = self.require_toolchain(config)

        code = self.scan(config)
        self.assertEqual(code, 0)

        report = self.report()
        findings = report["findings"]
        self.assertTrue(findings)
        self.assert_sorted_by_evidence(findings)

        # ── The headline: a reproduced crash, ranked first ──────
        top = findings[0]
        self.assertEqual(top["evidence_tier"], "crash_reproduced")
        self.assertIsNotNone(top["crash"])

        # Planted bug 1 is confirmed deterministically: the model's
        # finding became a fuzz hypothesis whose seed input crashes.
        name = self.entry_for(findings, "vp_parse_name")
        self.assertEqual(name["evidence_tier"], "crash_reproduced")
        self.assertEqual(name["origin"], "fuzz")
        crash = name["crash"]
        self.assertEqual(crash["bug_type"], "heap-buffer-overflow")
        self.assertEqual(crash["repro_successes"], crash["repro_runs"])
        self.assertEqual(crash["triage_verdict"], "target_bug")
        self.assertEqual(crash["top_function"], "vp_parse_name")
        # The LLM finding that predicted it is merged in, not listed twice.
        merged_origins = {m["origin"] for m in name["members"]}
        self.assertIn("llm", merged_origins)
        self.assertIn("fuzz", merged_origins)

        # The reproduce command from the report really reproduces it.
        self.assertTrue(os.path.isfile(crash["reproducer_path"]))
        rerun = self.run_reproducer(crash["repro_command"])
        self.assertNotEqual(rerun.returncode, 0, rerun.stderr[-2000:])
        self.assertIn("AddressSanitizer: heap-buffer-overflow", rerun.stderr)
        self.assertIn("vp_parse_name", rerun.stderr)

        # Artefacts were exported next to the report.
        artifacts = crash["artifacts"]
        for key in ("input", "sanitizer.log", "REPRODUCE.txt", "build.sh"):
            self.assertTrue(os.path.isfile(artifacts[key]), key)
        with open(artifacts["input"], "rb") as f:
            self.assertGreater(len(f.read()), 32)      # > VP_NAME_MAX bytes

        # ... and are enough to rebuild the target elsewhere and crash it
        # again, as REPRODUCE.txt says.
        rebuild = os.path.join(self.base, "rebuild")
        shutil.copytree(os.path.dirname(artifacts["input"]), rebuild)
        if os.geteuid() == 0:
            shutil.chown(rebuild, 65534, 65534)
        os.chmod(rebuild, 0o777)
        rebuilt = self.run_reproducer(
            f"cd {rebuild} && sh build.sh && ./fuzzer input")
        self.assertNotEqual(rebuilt.returncode, 0)
        self.assertIn("AddressSanitizer: heap-buffer-overflow", rebuilt.stderr)

        # ── The other planted bugs, found by the fuzzer itself ──
        crashed_functions = {
            f["crash"]["top_function"] for f in findings
            if f["evidence_tier"] == "crash_reproduced" and f.get("crash")}
        self.assertIn("vp_parse_tag", crashed_functions,
                      "the off-by-one in vp_parse_tag was not reproduced")
        self.assertIn("vp_checksum", crashed_functions,
                      "the underflow in vp_parse_blob was not reproduced")
        # Bug 3: the judge had called it a false positive on the strength
        # of an invented guard. Execution overrides opinion.
        db = self.db()
        blob = db.execute(
            "SELECT lf.evidence_tier, lf.crash_id FROM llm_findings lf "
            "JOIN functions f ON lf.function_id = f.id "
            "WHERE f.name = 'vp_parse_blob' AND lf.origin = 'llm'").fetchone()
        self.assertEqual(blob["evidence_tier"], "crash_reproduced")
        self.assertIsNotNone(blob["crash_id"])

        # ── What must NOT be in the report ──────────────────────
        reported = {f["function_name"] for f in findings}
        self.assertNotIn("vp_parse_label", reported)       # safe decoy
        self.assertNotIn("vp_copy_bounded", reported)      # safe decoy
        # ... although harnesses for both crashed. Those crashes were
        # recognised as harness faults and discarded:
        discarded = {(c["target_name"], c["status"], c["triaged_by"])
                     for c in report["discarded_crashes"]}
        by_rule = [d for d in discarded
                   if "vp_parse_label" in d[0] and d[1] == "harness_fault"
                   and d[2].startswith("rule:")]
        by_model = [d for d in discarded
                    if "vp_copy_bounded" in d[0] and d[1] == "harness_fault"
                    and d[2].startswith("model:")]
        self.assertTrue(by_rule, f"no rule-triaged harness fault in {discarded}")
        self.assertTrue(by_model, f"no model-triaged harness fault in {discarded}")

        # ── The loops that had to run ───────────────────────────
        self.assertGreaterEqual(self.script.compile_fix_requests, 1,
                                "the compile-fix loop was not exercised")
        self.assertGreaterEqual(self.script.harness_repair_requests, 1,
                                "the harness repair path was not exercised")
        targets = {r["name"]: dict(r) for r in db.execute("SELECT * FROM fuzz_targets")}
        existing = [t for t in targets.values() if t["kind"] == "existing"]
        self.assertEqual(len(existing), 1, "the repository's own harness was not found")
        self.assertGreater(existing[0]["executions"], 0)
        name_target = [t for t in targets.values()
                       if t["function_id"] and "vp_parse_name" in t["name"]]
        self.assertTrue(name_target)
        self.assertGreaterEqual(name_target[0]["build_attempts"], 2)

        # ── HTML and SARIF make the crash impossible to miss ────
        html = self.report("html")
        self.assertIn("REPRODUCED CRASH", html)
        self.assertIn("reproduced crash", html.split("<h2>")[0].lower())   # top banner
        banner = html.split('class="stats"')[0]
        self.assertIn("./fuzzer", banner)                  # the command, up top
        sarif = self.report("sarif")
        first = sarif["runs"][0]["results"][0]
        self.assertEqual(first["properties"]["evidence_tier"], "crash_reproduced")
        self.assertIn("reproduce_command", first["properties"])
        self.assertTrue(first["stacks"][0]["frames"])
        self.assertTrue(first["message"]["text"].startswith("[REPRODUCED CRASH]"))

        # ── Sandbox: fuzzers did not run as root ────────────────
        if os.geteuid() == 0:
            self.assertTrue(caps.sandbox.drop_user)
            work_dir = existing[0]["work_dir"]
            owner = os.stat(os.path.join(work_dir, "fuzzer")).st_uid
            self.assertNotEqual(owner, 0, "the fuzz binary was built as root")

    def test_fuzz_only_with_existing_harness_needs_no_model(self):
        """--fuzz-only with no model endpoint: the repo's own harness runs."""
        self.server.stop()
        self.server = FakeLLMServer(self.script).start()
        config = self.make_config(
            base_url="http://127.0.0.1:9/v1",
            fuzzing={"enabled": True, "generate_harnesses": False})
        self.require_toolchain(self.make_config(fuzzing={"enabled": True}))

        self.assertEqual(self.scan(config, dry_run=False, pass_filter="0,1,2,3"), 0)
        self.assertEqual(self.scan(config, fuzz_only=True, resume=True), 0)

        findings = self.report()["findings"]
        self.assertTrue(findings)
        for finding in findings:
            # A project harness plus a symbolized stack needs no model
            # to be believed.
            self.assertEqual(finding["evidence_tier"], "crash_reproduced")
            self.assertEqual(finding["crash"]["target_kind"], "existing")
            self.assertEqual(finding["crash"]["triaged_by"], "rule:project_harness")
        self.assertEqual(self.server.requests, [])

    RECIPE = {
        "mode": "recipe",
        "setup_commands": ['make libvp.a CC="$CC" CFLAGS="$CFLAGS"'],
        "link_args": ["libvp.a"],
        "include_dirs": ["include"],
    }

    def test_test_build_reports_what_builds_and_what_does_not(self):
        """--test-build: recipe plus repository harnesses, no model, no scan."""
        config = self.make_config(fuzzing={"build": dict(self.RECIPE)})
        self.require_toolchain(config)
        self.assertEqual(asyncio.run(scanner_main.run_test_build(config)), 0)
        console = scanner_main.console.file.getvalue()
        self.assertIn("Recipe OK", console)
        self.assertIn("OK   fuzz/vp_fuzz_message.c", console)
        # Without the library on the link line the harness cannot link,
        # and the failure names the missing symbol.
        config = self.make_config(fuzzing={"build": dict(self.RECIPE, link_args=[])})
        self.assertEqual(asyncio.run(scanner_main.run_test_build(config)), 4)
        console = scanner_main.console.file.getvalue()
        self.assertIn("FAIL", console)
        self.assertIn("undefined reference", console)
        self.assertEqual(self.server.requests, [])

    def test_recipe_can_run_sanitized_programs_and_build_fuzzers_itself(self):
        """
        A real project's recipe (openssh-portable's) runs ./configure,
        whose test programs are built with the sanitizer flags, and
        builds each fuzzer with its own link line into $OUT, OSS-Fuzz
        style. The first failed under the build address-space cap; the
        second had no way in (one link_args for every harness).
        """
        recipe = {
            "mode": "recipe",
            "setup_commands": [
                # What every autoconf check does: compile, then run.
                "printf 'int main(void){return 0;}' > conftest.c && "
                '$CC $CFLAGS conftest.c -o conftest && ./conftest',
                # A test program that leaks must still succeed (with
                # LeakSanitizer on it exited 23 and configure would turn
                # the feature off).
                "printf '#include <stdlib.h>\\n#include <stdio.h>\\nchar *p; "
                "int main(void){p = malloc(9); p[0] = 0; puts(p); p = 0; return 0;}'"
                " > leak.c && "
                '$CC $CFLAGS leak.c -o leak && ./leak',
                'make libvp.a CC="$CC" CFLAGS="$CFLAGS"',
                '$CC $CFLAGS -Iinclude fuzz/vp_fuzz_message.c libvp.a '
                '$LIB_FUZZING_ENGINE -o "$OUT/vp_fuzz_message"',
            ],
            # Nothing to link against: only the recipe's own fuzzer can work.
            "link_args": [],
        }
        config = self.make_config(fuzzing={"build": recipe})
        self.require_toolchain(config)
        self.assertEqual(asyncio.run(scanner_main.run_test_build(config)), 0,
                         scanner_main.console.file.getvalue()[-3000:])
        console = scanner_main.console.file.getvalue()
        self.assertIn("Recipe OK", console)
        self.assertIn("OK   fuzz/vp_fuzz_message.c", console)
        work = os.path.join(self.workdir, "fuzz", "build-test", "fuzz_vp_fuzz_message.c")
        script = Path(work, "build.sh").read_text()
        self.assertIn("vp_fuzz_message", script)
        self.assertIn('"$OUT"', script)
        result = subprocess.run([os.path.join(work, "fuzzer"), "-runs=10"],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])

    def test_auto_mode_closure_on_a_configured_tree(self):
        """
        What auto mode met in openssh-portable: sources that need a
        generated config.h (setup_commands run the configure step in auto
        mode too), a function defined in two files of which one is
        compiled empty by an #ifdef (digest-libc.c / digest-openssl.c),
        a global variable rather than a function (sshkey_*_impl tables),
        and an added source whose header sits next to it.
        """
        shutil.rmtree(self.repo)
        files = {
            "configure.sh": "echo '#define WITH_FAST 1' > config.h\n",
            "include/api.h": "int api(unsigned long n);\n",
            "fuzz/api_fuzz.c": (
                "#include <stdint.h>\n#include <stddef.h>\n#include \"api.h\"\n"
                "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)\n"
                "{ return api(n) < 0; }\n"),
            "src/api.c": (
                "#include \"config.h\"\n#include \"api.h\"\n"
                "int pick(int); int util(int); extern const int table[4];\n"
                "int api(unsigned long n) { return pick((int)n) + table[n % 4] + util(1); }\n"),
            "src/impl_a.c": "#include \"config.h\"\n#ifndef WITH_FAST\n"
                            "int pick(int x) { return x; }\n#endif\n",
            "src/impl_b.c": "#include \"config.h\"\n#ifdef WITH_FAST\n"
                            "int pick(int x) { return x + 1; }\n#endif\n",
            "src/table.c": "const int table[4] = {1, 2, 3, 4};\n",
            "src/lib/util.c": "#include \"util_internal.h\"\n"
                              "int util(int x) { return x + UTIL_BIAS; }\n",
            "src/lib/util_internal.h": "#define UTIL_BIAS 3\n",
        }
        for name, text in files.items():
            path = os.path.join(self.repo, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        for root, dirs, names in os.walk(self.repo):
            os.chmod(root, 0o755)
        config = self.make_config(fuzzing={"build": {
            "mode": "auto", "setup_commands": ["sh configure.sh"]}})
        self.require_toolchain(config)
        code = asyncio.run(scanner_main.run_test_build(config))
        console = scanner_main.console.file.getvalue()
        self.assertEqual(code, 0, console[-3000:])
        self.assertIn("OK   fuzz/api_fuzz.c", console)
        self.assertFalse(os.path.exists(os.path.join(self.repo, "config.h")),
                         "the configure step ran in a copy")

    def test_auto_mode_compiles_each_project_file_once_per_scan(self):
        """
        Every i2pd harness needs the same few dozen C++ files at 20-40 s
        each; compiled one after another, per target, one closure round
        outran the 300 s build timeout. Project objects are compiled in
        parallel into a cache that all targets share.
        """
        shutil.rmtree(self.repo)
        files = {
            "include/lib.h": "int one(int);\nint two(int);\nint three(int);\n",
            "src/one.c": "#include \"lib.h\"\nint one(int x) { return two(x) + 1; }\n",
            "src/two.c": "#include \"lib.h\"\nint two(int x) { return three(x) * 2; }\n",
            "src/three.c": "int three(int x) { return x - 3; }\n",
        }
        for name, call in (("a", "one"), ("b", "two")):
            files[f"fuzz/{name}_fuzz.c"] = (
                "#include <stdint.h>\n#include <stddef.h>\n#include \"lib.h\"\n"
                "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)\n"
                f"{{ return {call}((int)n) == 7; }}\n")
        for name, text in files.items():
            path = os.path.join(self.repo, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        for root, dirs, names in os.walk(self.repo):
            os.chmod(root, 0o755)
        config = self.make_config(fuzzing={"build": {"mode": "auto"}})
        self.require_toolchain(config)
        code = asyncio.run(scanner_main.run_test_build(config))
        console = scanner_main.console.file.getvalue()
        self.assertEqual(code, 0, console[-3000:])
        self.assertIn("OK   fuzz/a_fuzz.c", console)
        self.assertIn("OK   fuzz/b_fuzz.c", console)
        cache = os.path.join(config.fuzzing.scratch_dir, "objcache")
        objects = sorted(os.listdir(cache))
        # one.c, two.c, three.c: once each, though b needs two of them too.
        self.assertEqual(sorted(o.split("_", 1)[1] for o in objects),
                         ["one.c.o", "three.c.o", "two.c.o"], objects)
        scripts = []
        for root, dirs, names in os.walk(config.fuzzing.scratch_dir):
            scripts += [os.path.join(root, n) for n in names if n == "build.sh"]
        self.assertEqual(len(scripts), 2)
        with open(scripts[0]) as f:
            script = f.read()
        self.assertIn("wait", script)
        self.assertIn(cache, script)

    def test_auto_mode_closure_drops_an_added_file_that_does_not_compile(self):
        """i2pd: a symbol also defined in Win32/Win32Service.cpp, which
        needs windows.h. The closure takes that file out again and uses
        the other definition."""
        shutil.rmtree(self.repo)
        files = {
            "fuzz/pick_fuzz.c": (
                "#include <stdint.h>\n#include <stddef.h>\nint pick(int);\n"
                "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)\n"
                "{ return pick((int)n) == 3; }\n"),
            # Nearer to the harness, so tried first.
            "fuzz/win/pick_win.c": "#include <windows.h>\nint pick(int x) { return x; }\n",
            "src/pick.c": "int pick(int x) { return x + 1; }\n",
        }
        for name, text in files.items():
            path = os.path.join(self.repo, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        for root, dirs, names_ in os.walk(self.repo):
            os.chmod(root, 0o755)
        config = self.make_config(fuzzing={"build": {"mode": "auto"}})
        self.require_toolchain(config)
        code = asyncio.run(scanner_main.run_test_build(config))
        console = scanner_main.console.file.getvalue()
        self.assertEqual(code, 0, console[-3000:])
        self.assertIn("OK   fuzz/pick_fuzz.c", console)

    def test_auto_mode_closure_reaches_ninety_files(self):
        """Each i2pd harness needs about 90 project files; the closure
        stopped at 60."""
        shutil.rmtree(self.repo)
        names = [f"f{i}" for i in range(90)]
        files = {"include/lib.h": "".join(f"int {n}(int);\n" for n in names)}
        for n in names:
            files[f"src/{n}.c"] = f"int {n}(int x) {{ return x + 1; }}\n"
        files["fuzz/many_fuzz.c"] = (
            "#include <stdint.h>\n#include <stddef.h>\n#include \"lib.h\"\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)\n"
            "{ int x = (int)n;\n" + "".join(f"  x = {n}(x);\n" for n in names)
            + "  return x == 1; }\n")
        for name, text in files.items():
            path = os.path.join(self.repo, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        for root, dirs, names_ in os.walk(self.repo):
            os.chmod(root, 0o755)
        config = self.make_config(fuzzing={"build": {"mode": "auto"}})
        self.require_toolchain(config)
        code = asyncio.run(scanner_main.run_test_build(config))
        console = scanner_main.console.file.getvalue()
        self.assertEqual(code, 0, console[-3000:])
        self.assertIn("OK   fuzz/many_fuzz.c", console)

    def test_auto_mode_closure_survives_rounds_that_time_out(self):
        """
        A closure round that compiles more than fits in the build timeout
        (i2pd: dozens of C++ files) keeps what it finished in the object
        cache and is run again, instead of failing the target.
        """
        shutil.rmtree(self.repo)
        names = ["f1", "f2", "f3", "f4", "f5", "f6"]
        files = {"include/lib.h": "".join(f"int {n}(int);\n" for n in names)}
        for n in names:
            files[f"src/{n}.c"] = f"int {n}(int x) {{ return x + 1; }}\n"
        files["fuzz/all_fuzz.c"] = (
            "#include <stdint.h>\n#include <stddef.h>\n#include \"lib.h\"\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)\n"
            "{ return " + " + ".join(f"{n}((int)n)" for n in names) + " == 1; }\n")
        for name, text in files.items():
            path = os.path.join(self.repo, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        for root, dirs, names_ in os.walk(self.repo):
            os.chmod(root, 0o755)
        # A compiler that takes 2 s for each project file: six of them do
        # not fit in a 3 s build timeout, whatever the parallelism.
        slow_cc = os.path.join(self.base, "slow-cc")
        with open(slow_cc, "w") as f:
            f.write('#!/bin/sh\ncase "$*" in *"/src/"*) sleep 2;; esac\n'
                    'exec clang "$@"\n')
        os.chmod(slow_cc, 0o755)
        os.chmod(self.base, 0o755)
        config = self.make_config(fuzzing={"build": {
            "mode": "auto", "cc": slow_cc, "compile_timeout_seconds": 3}})
        self.require_toolchain(config)
        code = asyncio.run(scanner_main.run_test_build(config))
        console = scanner_main.console.file.getvalue()
        self.assertEqual(code, 0, console[-3000:])
        self.assertIn("OK   fuzz/all_fuzz.c", console)

    def test_recipe_build_links_harnesses_against_the_projects_own_build(self):
        """build.mode recipe: `make` in a copy of the repo, then link."""
        self.server.stop()
        config = self.make_config(
            base_url="http://127.0.0.1:9/v1",
            fuzzing={"enabled": True, "generate_harnesses": False,
                     "build": self.RECIPE})
        self.require_toolchain(self.make_config(fuzzing={"enabled": True}))

        self.assertEqual(self.scan(config, fuzz_only=True), 0)

        # The scanned tree is untouched: the library was built in a copy.
        self.assertFalse(os.path.exists(os.path.join(self.repo, "libvp.a")))
        tree = os.path.join(self.workdir, "fuzz", "build-tree")
        self.assertTrue(os.path.isfile(os.path.join(tree, "libvp.a")))

        # Which planted bug a few seconds of fuzzing reaches first varies;
        # that it reaches one, in code built by the recipe, must not.
        findings = self.report()["findings"]
        self.assertTrue(findings)
        planted = {"vp_parse_name": "src/vp_parse.c", "vp_parse_tag": "src/vp_parse.c",
                   "vp_checksum": "src/vp_util.c"}
        for entry in findings:
            self.assertEqual(entry["evidence_tier"], "crash_reproduced")
            # Frames from the build copy are mapped back to repository paths.
            self.assertEqual(entry["file_path"], planted.get(entry["function_name"]), entry)
        entry = findings[0]
        build_script = Path(
            self.workdir, "fuzz", "targets", entry["crash"]["target_name"],
            "build.sh").read_text()
        self.assertIn("libvp.a", build_script)
        self.assertNotIn("vp_parse.c", build_script)     # not compiled a second time
        result = self.run_reproducer(entry["crash"]["repro_command"])
        self.assertRegex(result.stdout + result.stderr,
                         "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error")

    def test_sigterm_stops_the_scan_and_every_fuzzer_promptly(self):
        """
        systemd stop (SIGTERM) in the middle of Phase B, with a fuzzer
        running and a model request in flight: the scanner must exit with
        130 without waiting for the request to time out, and leave no
        sandboxed process behind.
        """
        import signal
        import threading
        import time

        release = threading.Event()
        self.addCleanup(release.set)
        script = self.script

        def slow_analysis(request):
            if call_kind(request) == "analysis":
                release.wait(120)          # a model that takes its time
            return script(request)

        self.server.stop()
        self.server = FakeLLMServer(slow_analysis, context_window=32768).start()
        config_path = os.path.join(self.base, "config.yaml")
        self.require_toolchain(self.make_config(fuzzing={"enabled": True}))
        self.make_config(fuzzing={
            "enabled": True, "generate_harnesses": False, "hypotheses": False,
            "slice_seconds": 120, "plateau_seconds": 0,
            "max_seconds_per_target": 600})
        scratch = os.path.join(self.workdir, "fuzz")

        def sandboxed_processes() -> list[str]:
            found = []
            for pid in os.listdir("/proc"):
                if not pid.isdigit():
                    continue
                try:
                    with open(f"/proc/{pid}/cmdline", "rb") as f:
                        cmdline = f.read().replace(b"\0", b" ").decode(errors="replace")
                    cwd = os.readlink(f"/proc/{pid}/cwd")
                except OSError:
                    continue
                if (scratch in cmdline or cwd.startswith(scratch)) \
                        and "scanner.main" not in cmdline:
                    found.append(f"{pid}: {cmdline[:200]}")
            return found

        with open(os.path.join(self.base, "subprocess.log"), "wb") as log:
            proc = subprocess.Popen(
                [sys.executable, "-m", "scanner.main", "--config", config_path,
                 "--workdir", self.workdir],
                cwd=str(PROJECT_ROOT), stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline and proc.poll() is None:
                if any("-fork=1" in p for p in sandboxed_processes()):
                    break
                time.sleep(0.5)
            self.assertIsNone(proc.poll(), "the scan ended before the test could stop it")
            self.assertTrue(any("-fork=1" in p for p in sandboxed_processes()),
                            "no fuzzer started within two minutes")
            sent = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            code = proc.wait(timeout=60)
            elapsed = time.monotonic() - sent
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        self.assertEqual(code, 130)
        # The model request is still "running" on the server: the exit
        # must not have waited for it.
        self.assertLess(elapsed, 30)
        time.sleep(1)
        self.assertEqual(sandboxed_processes(), [])
        # The interrupted run is recorded and resumable.
        self.assertEqual(self.db().execute(
            "SELECT status FROM scan_runs ORDER BY id DESC LIMIT 1").fetchone()[0],
            "aborted")

    def test_failing_build_recipe_is_an_error_in_fuzz_only_mode(self):
        self.server.stop()
        recipe = dict(self.RECIPE, setup_commands=["echo configure: error: no libfoo; exit 3"])
        config = self.make_config(
            base_url="http://127.0.0.1:9/v1",
            fuzzing={"enabled": True, "generate_harnesses": False, "build": recipe})
        self.require_toolchain(self.make_config(fuzzing={"enabled": True}))

        self.assertEqual(self.scan(config, fuzz_only=True), 4)
        self.assertIn("configure: error: no libfoo",
                      Path(self.base, "scan.log").read_text())
        self.assertEqual(self.db().execute(
            "SELECT status FROM scan_runs ORDER BY id DESC LIMIT 1").fetchone()[0],
            "failed")



class TestInterruptDuringPhaseA(unittest.TestCase):
    """Phase A is synchronous; a stop request must not wait for it."""

    def test_sigterm_during_phase_a_stops_the_scan(self):
        import signal
        import time
        base = tempfile.mkdtemp(prefix="vulnscan-phase-a-")
        self.addCleanup(shutil.rmtree, base, True)
        repo = os.path.join(base, "repo")
        os.makedirs(repo)
        # Big enough that Pass 3 (call graph) takes several seconds.
        for i in range(800):
            with open(os.path.join(repo, f"f{i}.c"), "w") as f:
                for j in range(40):
                    f.write(f"int fn_{i}_{j}(const char *b, int n) {{\n"
                            f"  char t[16]; if (n > 0) memcpy(t, b, n);\n"
                            f"  return fn_{i}_{(j + 1) % 40}(b, n - 1)"
                            f" + fn_{(i + 1) % 800}_{j}(b, n - 2);\n}}\n")
        config = os.path.join(base, "config.yaml")
        with open(config, "w") as f:
            yaml.safe_dump({
                "target": {"repo_root": repo, "languages": ["c"]},
                "sast": {"semgrep": {"enabled": False}, "cflow": {"enabled": False},
                         "bandit": {"enabled": False}},
                "output": {"live_report_interval_seconds": 0}}, f)
        log_path = os.path.join(base, "scan.log")
        with open(log_path, "wb") as log:
            proc = subprocess.Popen(
                [sys.executable, "-m", "scanner.main", "--config", config,
                 "--workdir", os.path.join(base, "out"), "--dry-run"],
                cwd=str(PROJECT_ROOT), stdout=log, stderr=subprocess.STDOUT,
                env=dict(os.environ, COLUMNS="200"))
        try:
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline and proc.poll() is None:
                if "Pass 3: Call graph" in Path(log_path).read_text(errors="replace"):
                    break
                time.sleep(0.05)
            self.assertIsNone(proc.poll(), "Phase A ended before the test could stop it")
            sent = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            code = proc.wait(timeout=120)
            elapsed = time.monotonic() - sent
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        log = Path(log_path).read_text(errors="replace")
        self.assertEqual(code, 130, log[-2000:])
        self.assertIn("Scan interrupted", log)
        self.assertNotIn("Pass 3 done", log)
        self.assertLess(elapsed, 5)


if __name__ == "__main__":
    unittest.main()
