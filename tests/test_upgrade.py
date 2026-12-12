"""
Unit tests for what the v2 upgrade added: pluggable LLM backends, the
evidence model, context assembly, prioritisation, the judge's refutation
rule, clustering in reports, and the model-free parts of the fuzzing
lane (sanitizer parsing, harness parsing, sandbox, toolchain detection).

Everything LLM-facing runs against tests/fake_llm.py over real HTTP.
No GPU, no network, no model.

Run:
    python -m unittest tests.test_upgrade -v
"""

from __future__ import annotations
import asyncio
import json
import logging
import os
import shutil
import socket
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from tests.fake_llm import FakeLLMServer, HTTPFailure   # noqa: E402

FIXTURE = PROJECT_ROOT / "tests" / "fixtures" / "vulnparse"
SCHEMA = PROJECT_ROOT / "sql" / "schema.sql"


_OPEN_DBS: list[sqlite3.Connection] = []


def make_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA.read_text())
    _OPEN_DBS.append(db)
    return db


def tearDownModule():
    while _OPEN_DBS:
        _OPEN_DBS.pop().close()


def load_fixture_db(db: sqlite3.Connection, repo: str = str(FIXTURE)):
    """Run the real Passes 0, 2 and 3 on the fixture. Returns the call graph."""
    from scanner.callgraph import build_call_graph, compute_risk_scores
    from scanner.config import FilteringConfig, RiskScoringConfig
    from scanner.extractor import run_extraction
    from scanner.inventory import run_inventory
    run_inventory(repo, db, FilteringConfig(), ["c", "cpp"])
    run_extraction(repo, db, parallel=1)
    G = build_call_graph(db)
    compute_risk_scores(db, G, RiskScoringConfig())
    return G


def function_id(db: sqlite3.Connection, name: str) -> int:
    return db.execute("SELECT id FROM functions WHERE name = ?", (name,)).fetchone()[0]


def llm_config(server: FakeLLMServer, **overrides):
    from scanner.config import LLMConfig
    settings = dict(backend="openai", base_url=server.base_url, model="",
                    retry_backoff_seconds=[0, 0, 0], outage_grace_seconds=0)
    settings.update(overrides)
    return LLMConfig(**settings)


# ═══════════════════════════════════════════════════════════════
# Configuration
# ═══════════════════════════════════════════════════════════════

class TestConfigCompatibility(unittest.TestCase):

    def write(self, raw: dict) -> str:
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".yaml", delete=False)
        yaml.safe_dump(raw, handle)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_v1_config_loads_with_ollama_defaults(self):
        """A config written before backends existed means Ollama."""
        from scanner.config import load_config
        cfg = load_config(self.write({
            "target": {"repo_root": "/tmp", "project_name": "x"},
            "llm": {"model": "qwen4:35b-a3b", "host": "http://127.0.0.1:11434",
                    "sampling": {"judge": {"temperature": 0.05}}},
            "passes": {"individual_analysis": {"enabled": True,
                                               "lenses": ["memory_safety"]},
                       "grouped_analysis": {"enabled": True, "max_group_tokens": 9000}},
        }))
        self.assertEqual(cfg.llm.backend, "ollama")
        self.assertEqual(cfg.llm.model, "qwen4:35b-a3b")
        self.assertEqual(cfg.llm.get_sampling("judge").temperature, 0.05)
        self.assertEqual(cfg.passes.grouped_analysis.max_group_tokens, 9000)
        # New sections exist with defaults.
        self.assertEqual(cfg.fuzzing.enabled, "auto")
        self.assertTrue(cfg.analysis.inline_judge)

    def test_shipped_configs_load(self):
        from scanner.config import load_config
        for name in ("config.example.yaml", "config.i2pd.yaml"):
            raw = yaml.safe_load((PROJECT_ROOT / name).read_text())
            raw["target"]["repo_root"] = "/tmp"
            # No warnings: every key in a shipped config must be one the
            # scanner actually reads.
            with self.assertNoLogs("scanner.config", level="WARNING"):
                cfg = load_config(self.write(raw))
            self.assertIn(cfg.llm.backend, ("ollama", "openai", "strata"), name)

    def test_unknown_keys_are_reported_not_silently_ignored(self):
        from scanner.config import load_config
        with self.assertLogs("scanner.config", level="WARNING") as logs:
            load_config(self.write({
                "target": {"repo_root": "/tmp"},
                "fuzzing": {"slice_secs": 60}}))
        self.assertIn("fuzzing.slice_secs", "\n".join(logs.output))
        self.assertIn("did you mean 'fuzzing.slice_seconds'", "\n".join(logs.output))

    def test_target_flag_replaces_repo_root_and_names_the_project(self):
        from scanner.config import load_config
        # The file's repo_root need not exist when --target is given.
        cfg = load_config(self.write({"target": {"repo_root": "/no/such/dir"}}),
                          target=str(FIXTURE))
        self.assertEqual(cfg.target.repo_root, str(FIXTURE))
        self.assertEqual(cfg.target.project_name, "vulnparse")
        # No config file at all: built-in defaults plus the target.
        cfg = load_config(None, target=str(FIXTURE),
                          overrides={"llm": {"backend": "strata"}})
        self.assertEqual((cfg.llm.backend, cfg.llm.model), ("strata", ""))
        with self.assertRaisesRegex(ValueError, "--target"):
            load_config(self.write({"llm": {"backend": "strata"}}))

    def test_backend_flag_drops_the_files_endpoint_for_another_backend(self):
        from scanner.config import load_config
        path = self.write({"target": {"repo_root": "/tmp"},
                           "llm": {"backend": "ollama", "model": "qwen4:35b"}})
        cfg = load_config(path, overrides={"llm": {"backend": "strata"}})
        self.assertEqual((cfg.llm.backend, cfg.llm.model, cfg.llm.endpoint),
                         ("strata", "", "http://127.0.0.1:8080/v1"))

    def test_workdir_key_relocates_every_output_path(self):
        from scanner.config import load_config
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, True)
        cfg = load_config(self.write({"target": {"repo_root": "/tmp"}, "workdir": out}))
        for path in (cfg.database.path, cfg.output.reports_dir,
                     cfg.fuzzing.scratch_dir, cfg.logging.log_file):
            self.assertTrue(path.startswith(out), path)

    def test_strata_preset(self):
        from scanner.config import load_config
        cfg = load_config(self.write({
            "target": {"repo_root": "/tmp"}, "llm": {"backend": "strata"}}))
        self.assertEqual(cfg.llm.endpoint, "http://127.0.0.1:8080/v1")
        self.assertEqual(cfg.llm.model, "")          # discovered from the server

    def test_role_override_inherits_and_overrides(self):
        from scanner.config import load_config
        cfg = load_config(self.write({
            "target": {"repo_root": "/tmp"},
            "llm": {"backend": "strata", "context_window": 131072,
                    "roles": {"judge": {"backend": "ollama", "model": "judge:latest"}}},
        }))
        analysis, judge = cfg.llm.for_role("analysis"), cfg.llm.for_role("judge")
        self.assertEqual(analysis.backend, "strata")
        self.assertEqual(judge.backend, "ollama")
        self.assertEqual(judge.model, "judge:latest")
        self.assertEqual(judge.endpoint, "http://127.0.0.1:11434")

    def test_bad_values_are_rejected_with_a_message(self):
        from scanner.config import load_config
        for llm in ({"backend": "claude"}, {"json_mode": "maybe"},
                    {"roles": {"oracle": {"model": "x"}}}):
            with self.assertRaises(ValueError):
                load_config(self.write({"target": {"repo_root": "/tmp"}, "llm": llm}))
        with self.assertRaises(ValueError):
            load_config(self.write({"target": {"repo_root": "/tmp"},
                                    "fuzzing": {"enabled": "sometimes"}}))
        # Wrong types and impossible values name the key, up front.
        for section, values, key in (
                ("fuzzing", {"slice_seconds": "600"}, "fuzzing.slice_seconds"),
                ("fuzzing", {"slice_seconds": 0}, "fuzzing.slice_seconds"),
                ("fuzzing", {"repro_runs": 0}, "fuzzing.repro_runs"),
                ("fuzzing", {"build": {"cflags": "-O2"}}, "fuzzing.build.cflags"),
                ("fuzzing", {"scratch_dir": None}, "fuzzing.scratch_dir"),
                ("fuzzing", {"detect_leaks": "yes please"}, "fuzzing.detect_leaks"),
                ("llm", {"retry_backoff_seconds": []}, "llm.retry_backoff_seconds"),
                ("llm", {"max_concurrent_requests": 0}, "llm.max_concurrent_requests"),
                ("llm", {"sampling": {"judge": {"temperature": "low"}}},
                 "llm.sampling.judge.temperature")):
            with self.subTest(key=key, values=values):
                with self.assertRaises(ValueError) as caught:
                    load_config(self.write({"target": {"repo_root": "/tmp"},
                                            section: values}))
                self.assertIn(key, str(caught.exception))
        # Harmless spellings still load.
        cfg = load_config(self.write({
            "target": {"repo_root": "/tmp"},
            "llm": {"json_mode": True, "keep_alive": 300,
                    "retry_backoff_seconds": [0.5, 2]},
            "fuzzing": {"slice_seconds": 600.0}}))
        self.assertEqual(cfg.llm.json_mode, "on")
        self.assertEqual(cfg.fuzzing.slice_seconds, 600)

    def test_legacy_keys_still_load_without_a_typo_warning(self):
        from scanner.config import load_config
        with self.assertNoLogs("scanner.config", level="WARNING"):
            cfg = load_config(self.write({
                "target": {"repo_root": "/tmp", "project_type": "generic_c"},
                "limits": {"ast_cache_mb": 1, "parser_threads": 3},
                "passes": {"callgraph": True}}))
        self.assertEqual(cfg.limits.parser_threads, 3)

    def test_workdir_relocates_every_output(self):
        from scanner.config import apply_workdir, load_config
        cfg = load_config(self.write({"target": {"repo_root": "/tmp"}}))
        apply_workdir(cfg, "/tmp/some-scan")
        for path in (cfg.database.path, cfg.database.snapshot_dir,
                     cfg.output.reports_dir, cfg.logging.log_file,
                     cfg.debug.debug_dir, cfg.fuzzing.scratch_dir):
            self.assertTrue(path.startswith("/tmp/some-scan/"), path)


# ═══════════════════════════════════════════════════════════════
# LLM backends and client
# ═══════════════════════════════════════════════════════════════

class TestOpenAICompatBackend(unittest.TestCase):

    def test_a_blank_model_is_never_a_guess(self):
        """Several served models: refuse rather than scan with the first
        (it may be a draft, a reranker or an embedding model)."""
        from scanner.llm_backends import BackendError, create_backend
        with FakeLLMServer(models=("qwen-a", "qwen-b")) as server:
            with self.assertRaises(BackendError) as ctx:
                create_backend(llm_config(server)).resolve_model()
            self.assertIn("qwen-a", str(ctx.exception))
            self.assertIn("llm.model", str(ctx.exception))

    def test_model_discovery_and_chat(self):
        from scanner.llm_backends import create_backend
        with FakeLLMServer(lambda r: "hello", models=("nomic-embed-text", "qwen-test")) as server:
            backend = create_backend(llm_config(server))
            with self.assertLogs("scanner.llm_backends", level="WARNING"):
                self.assertEqual(backend.resolve_model(), "qwen-test")
            result = backend.chat([{"role": "user", "content": "hi"}],
                                  temperature=0.1, top_p=0.9, max_tokens=50,
                                  want_json=False)
            self.assertEqual(result.content, "hello")
            self.assertEqual(server.requests[0]["model"], "qwen-test")
            self.assertEqual(server.requests[0]["max_tokens"], 50)
            self.assertNotIn("response_format", server.requests[0])

    def test_configured_model_must_be_served(self):
        from scanner.llm_backends import BackendError, create_backend
        with FakeLLMServer(models=("a",)) as server:
            backend = create_backend(llm_config(server, model="b"))
            with self.assertRaises(BackendError) as ctx:
                backend.resolve_model()
            self.assertIn("'a'", str(ctx.exception))

    def test_ollama_untagged_model_name_means_latest(self):
        # `ollama run qwen3` works; preflight said "not pulled" because
        # /api/tags lists it as qwen3:latest.
        from scanner.llm_backends import check_endpoint
        with FakeLLMServer(models=("qwen3:latest", "llama3:8b")) as server:
            base = dict(backend="ollama", host=f"http://127.0.0.1:{server.port}")
            errors, _ = check_endpoint(llm_config(server, model="qwen3", **base))
            self.assertEqual(errors, [])
            errors, _ = check_endpoint(llm_config(server, model="llama3", **base))
            self.assertEqual(len(errors), 1)
            self.assertIn("not pulled", errors[0])

    def test_json_mode_degrades_once_and_is_remembered(self):
        from scanner.llm_backends import create_backend
        with FakeLLMServer(lambda r: '{"findings": []}',
                           supports_response_format=False) as server:
            backend = create_backend(llm_config(server))
            backend.resolve_model()
            kwargs = dict(temperature=0.1, top_p=0.9, max_tokens=50, want_json=True)
            with self.assertLogs("scanner.llm_backends", level="WARNING"):
                first = backend.chat([{"role": "user", "content": "x"}], **kwargs)
            self.assertEqual(first.content, '{"findings": []}')
            chat_calls = server.paths.count("/v1/chat/completions")
            self.assertEqual(chat_calls, 2)             # rejected, then accepted
            backend.chat([{"role": "user", "content": "x"}], **kwargs)
            self.assertEqual(server.paths.count("/v1/chat/completions"), 3)  # no re-probe

    def test_json_mode_on_does_not_degrade(self):
        from scanner.llm_backends import BackendError, create_backend
        with FakeLLMServer(supports_response_format=False) as server:
            backend = create_backend(llm_config(server, json_mode="on"))
            backend.resolve_model()
            with self.assertRaises(BackendError):
                backend.chat([{"role": "user", "content": "x"}], temperature=0.1,
                             top_p=0.9, max_tokens=50, want_json=True)

    def test_max_completion_tokens_fallback(self):
        from scanner.llm_backends import create_backend
        with FakeLLMServer(lambda r: "ok", require_max_completion_tokens=True) as server:
            backend = create_backend(llm_config(server))
            backend.resolve_model()
            result = backend.chat([{"role": "user", "content": "x"}], temperature=0.1,
                                  top_p=0.9, max_tokens=77, want_json=False)
            self.assertEqual(result.content, "ok")
            self.assertEqual(server.requests[-1]["max_completion_tokens"], 77)

    def test_reasoning_is_separated_from_content(self):
        from scanner.llm_backends import create_backend
        with FakeLLMServer(lambda r: '{"a": 1}', reasoning="let me think") as server:
            backend = create_backend(llm_config(server))
            backend.resolve_model()
            result = backend.chat([{"role": "user", "content": "x"}], temperature=0.1,
                                  top_p=0.9, max_tokens=50, want_json=False)
            self.assertEqual(result.content, '{"a": 1}')
            self.assertEqual(result.thinking, "let me think")
        with FakeLLMServer(lambda r: '<think>hmm</think>{"a": 2}') as server:
            backend = create_backend(llm_config(server))
            backend.resolve_model()
            result = backend.chat([{"role": "user", "content": "x"}], temperature=0.1,
                                  top_p=0.9, max_tokens=50, want_json=False)
            self.assertEqual(result.content, '{"a": 2}')
            self.assertEqual(result.thinking, "hmm")

    def test_context_window_probe_config_and_fallback(self):
        from scanner.llm_backends import FALLBACK_CONTEXT_WINDOW, create_backend
        with FakeLLMServer(context_window=131072) as server:
            self.assertEqual(create_backend(llm_config(server)).context_window(), 131072)
            self.assertEqual(create_backend(
                llm_config(server, context_window=65536)).context_window(), 65536)
        with FakeLLMServer(context_window=None) as server:
            self.assertEqual(create_backend(llm_config(server)).context_window(),
                             FALLBACK_CONTEXT_WINDOW)
            self.assertEqual(create_backend(
                llm_config(server, context_window=131072)).context_window(), 131072)

    def test_server_reporting_a_smaller_window_than_configured_wins(self):
        # `--context 128k --parallel 4` can mean 32k per request slot.
        from scanner.llm_backends import check_endpoint, create_backend
        with FakeLLMServer(context_window=32768) as server:
            config = llm_config(server, context_window=131072)
            with self.assertLogs("scanner.llm_backends", level="INFO"):
                self.assertEqual(create_backend(config).context_window(), 32768)
            errors, warnings = check_endpoint(config)
            self.assertEqual(errors, [])
            self.assertTrue(any("32768 tokens per request" in w for w in warnings), warnings)

    def test_more_concurrent_requests_than_server_slots_is_flagged(self):
        """Requests beyond the server's slots queue there with their
        timeout running: a cause of spurious timeouts on long prompts."""
        from scanner.llm_backends import check_endpoint
        with FakeLLMServer(parallel_slots=2) as server:
            errors, warnings = check_endpoint(llm_config(server, max_concurrent_requests=4))
            self.assertEqual(errors, [])
            self.assertTrue(any("processes 2 request(s) at a time" in w
                                for w in warnings), warnings)
            _, warnings = check_endpoint(llm_config(server, max_concurrent_requests=2))
            self.assertFalse(any("slot" in w for w in warnings), warnings)

    def test_api_key_from_environment(self):
        from scanner.llm_backends import BackendError, create_backend
        with FakeLLMServer(api_key="s3cret") as server:
            with self.assertRaises(BackendError) as ctx:
                create_backend(llm_config(server)).resolve_model()
            self.assertIn("api_key_env", str(ctx.exception))
            os.environ["SCANNER_TEST_KEY"] = "s3cret"
            self.addCleanup(os.environ.pop, "SCANNER_TEST_KEY", None)
            backend = create_backend(llm_config(server, api_key_env="SCANNER_TEST_KEY"))
            self.assertEqual(backend.resolve_model(), "fake-model")

    def test_unreachable_endpoint_is_reported_with_a_start_hint(self):
        from scanner.config import LLMConfig
        from scanner.llm_backends import check_endpoint
        errors, _ = check_endpoint(LLMConfig(
            backend="strata", base_url="http://127.0.0.1:9", model=""))
        self.assertEqual(len(errors), 1)
        self.assertIn("strata launch", errors[0])
        # The hint names the port the config points at.
        self.assertIn("--port 9 ", errors[0])

    def test_loopback_bypasses_environment_proxies(self):
        from scanner.llm_backends import create_backend
        old = os.environ.get("HTTP_PROXY")
        os.environ["HTTP_PROXY"] = "http://127.0.0.1:9"      # a dead proxy
        try:
            with FakeLLMServer(models=("m",)) as server:
                self.assertEqual(create_backend(llm_config(server)).resolve_model(), "m")
        finally:
            if old is None:
                os.environ.pop("HTTP_PROXY", None)
            else:
                os.environ["HTTP_PROXY"] = old


class TestLLMClient(unittest.TestCase):

    def client(self, server, **overrides):
        from scanner.config import DebugConfig
        from scanner.llm_client import LLMClient
        debug = DebugConfig(dump_failures_only=False)
        client = LLMClient(llm_config(server, **overrides), debug=debug)
        client.backend.resolve_model()
        return client

    def analyze(self, client, **kwargs):
        kwargs.setdefault("system_prompt", "sys")
        kwargs.setdefault("user_prompt", "user")
        return asyncio.run(client.analyze(**kwargs))

    def test_bad_json_is_recovered_by_a_nudge(self):
        replies = iter(["I think there is a bug.", '{"findings": [{"cwe_id": "CWE-1"}]}'])
        with FakeLLMServer(lambda r: next(replies)) as server:
            result = self.analyze(self.client(server))
            self.assertEqual(result["findings"][0]["cwe_id"], "CWE-1")
            # The retry carried the bad answer back with a fix-it instruction.
            self.assertEqual(len(server.requests[1]["messages"]), 4)

    def test_json_cut_off_at_the_output_limit_gets_more_room_not_a_nudge(self):
        replies = iter([{"content": '{"findings": [{"cwe_id": "CW',
                         "finish_reason": "length"},
                        '{"findings": [{"cwe_id": "CWE-1"}]}'])
        with FakeLLMServer(lambda r: next(replies)) as server:
            client = self.client(server, context_window=32768)
            from scanner.config import SamplingConfig
            result = self.analyze(client, sampling=SamplingConfig(num_predict=1024))
            self.assertEqual(result["findings"][0]["cwe_id"], "CWE-1")
            self.assertEqual(len(server.requests[1]["messages"]), 2)
            self.assertEqual(server.requests[1]["max_tokens"], 2048)

    def test_an_output_budget_the_window_cannot_grow_is_not_resent(self):
        replies = iter(["", '{"findings": []}'])
        with FakeLLMServer(lambda r: next(replies)) as server:
            # 4096-token window: the prompt leaves no room beyond the
            # (already clamped) first budget.
            client = self.client(server, context_window=4096)
            from scanner.config import SamplingConfig
            self.analyze(client, user_prompt="x" * 12000,
                         sampling=SamplingConfig(num_predict=4096))
            first, second = server.requests[:2]
            self.assertNotEqual(first["messages"], second["messages"])
            self.assertLess(len(second["messages"][1]["content"]),
                            len(first["messages"][1]["content"]))

    def test_nudges_do_not_ask_a_judge_for_findings(self):
        replies = iter(["no", "still no", '{"verdict": "CONFIRMED"}'])
        with FakeLLMServer(lambda r: next(replies)) as server:
            self.analyze(self.client(server), minimal_system_prompt="judge schema")
            self.assertNotIn("findings", server.requests[2]["messages"][-1]["content"])

    def test_fenced_json_is_accepted(self):
        with FakeLLMServer(lambda r: 'Sure:\n```json\n{"findings": []}\n```') as server:
            from scanner.llm_client import call_failed
            result = self.analyze(self.client(server))
            self.assertFalse(call_failed(result))
            self.assertEqual(result["findings"], [])

    def test_json_that_is_not_an_object_is_never_returned(self):
        """Callers do result.get(...): a list or a bare string must not
        come back as the parsed answer."""
        from scanner.llm_client import LLMClient, call_failed
        extract = LLMClient._extract_json
        self.assertEqual(extract('[{"cwe_id": "CWE-1"}]'), {"findings": [{"cwe_id": "CWE-1"}]})
        self.assertEqual(extract("[]"), {"findings": []})
        for text in ('"no findings"', "42", "null", "[1, 2]"):
            self.assertIsNone(extract(text), text)
        replies = iter(['"none"', '{"verdict": "CONFIRMED"}'])
        with FakeLLMServer(lambda r: next(replies)) as server:
            result = self.analyze(self.client(server))
            self.assertFalse(call_failed(result))
            self.assertEqual(result["verdict"], "CONFIRMED")

    def test_malformed_server_responses_are_errors_not_crashes(self):
        from scanner.llm_backends import BackendError, OpenAICompatBackend
        for data in ({"choices": "x"}, {"choices": [None]},
                     {"choices": [{"message": "text"}]}):
            with self.assertRaises(BackendError):
                OpenAICompatBackend._parse_chat_response(data)

    def test_total_failure_is_flagged_not_reported_as_clean(self):
        from scanner.llm_client import call_failed
        with FakeLLMServer(lambda r: "never json") as server:
            with self.assertLogs("scanner.llm_client", level="WARNING"):
                result = self.analyze(self.client(server))
            self.assertTrue(call_failed(result))
            self.assertEqual(result["findings"], [])

    def test_circuit_breaker_raises_when_endpoint_is_gone(self):
        from scanner.llm_client import LLMUnavailableError, call_failed
        server = FakeLLMServer().start()
        client = self.client(server)
        server.stop()

        async def hammer():
            outcomes = []
            for _ in range(client.UNAVAILABLE_THRESHOLD):
                try:
                    outcomes.append(call_failed(await client.analyze("s", "u")))
                except LLMUnavailableError:
                    outcomes.append("raised")
            return outcomes

        with self.assertLogs("scanner.llm_client", level="WARNING"):
            outcomes = asyncio.run(hammer())
        self.assertEqual(outcomes[-1], "raised")
        self.assertTrue(all(o is True for o in outcomes[:-1]))

    def test_http_errors_do_not_trip_the_breaker(self):
        """A server that answers 500 is up; only silence counts as down."""
        from scanner.llm_client import call_failed

        def always_500(request):
            raise HTTPFailure(500, "boom")

        with FakeLLMServer(always_500) as server:
            client = self.client(server)

            async def run():
                return [call_failed(await client.analyze("s", "u")) for _ in range(6)]

            with self.assertLogs("scanner.llm_client", level="WARNING"):
                self.assertEqual(asyncio.run(run()), [True] * 6)

    def test_a_dead_backend_behind_a_proxy_stops_the_scan(self):
        """502/503 from a gateway is a dead server, not a model error: it
        must stop the scan, not mark every function 'error' for hours."""
        from scanner.llm_backends import BackendUnavailable
        from scanner.llm_client import LLMUnavailableError

        def bad_gateway(request):
            raise HTTPFailure(502, "Bad Gateway")

        with FakeLLMServer(bad_gateway) as server:
            client = self.client(server)

            def probe_fails():
                raise BackendUnavailable("502 Bad Gateway", status=502)
            client.backend.list_models = probe_fails

            async def run():
                for call in range(1, 10):
                    try:
                        await client.analyze("s", "u")
                    except LLMUnavailableError:
                        return call
            with self.assertLogs("scanner.llm_client", level="WARNING"):
                self.assertEqual(asyncio.run(run()), client.UNAVAILABLE_THRESHOLD)

    def test_slow_calls_on_a_live_server_do_not_stop_the_scan(self):
        """Timeouts while the server answers health checks are failed
        items (retried by --resume), not an outage - up to a limit."""
        from scanner.llm_backends import BackendTimeout
        from scanner.llm_client import LLMUnavailableError, call_failed
        with FakeLLMServer() as server:
            client = self.client(server)
            client.SYSTEMIC_FAILURE_LIMIT = 10

            def too_slow(*args, **kwargs):
                raise BackendTimeout("did not answer within 300s")
            client.backend.chat = too_slow

            async def run():
                outcomes = []
                for _ in range(12):
                    try:
                        outcomes.append(call_failed(await client.analyze("s", "u")))
                    except LLMUnavailableError:
                        outcomes.append("stopped")
                        break
                return outcomes
            with self.assertLogs("scanner.llm_client", level="WARNING"):
                outcomes = asyncio.run(run())
        # Four timeouts no longer end the scan; a run of them does.
        self.assertTrue(all(o is True for o in outcomes[:-1]), outcomes)
        self.assertGreater(len(outcomes), client.UNAVAILABLE_THRESHOLD)
        self.assertEqual(outcomes[-1], "stopped")

    def test_an_outage_shorter_than_the_grace_period_is_survived(self):
        from scanner.llm_client import call_failed
        state = {"down": True, "probes": 0}

        def script(request):
            if state["down"]:
                raise HTTPFailure(503, "Service Unavailable")
            return '{"findings": []}'

        with FakeLLMServer(script) as server:
            client = self.client(server, outage_grace_seconds=30)
            client.PROBE_INTERVAL_SECONDS = 0.01
            real_list = client.backend.list_models

            def probe():
                state["probes"] += 1
                if state["probes"] < 3:
                    raise OSError("connection refused")
                state["down"] = False         # the server is back
                return real_list()
            client.backend.list_models = probe

            async def run():
                return [call_failed(await client.analyze("s", "u")) for _ in range(5)]
            with self.assertLogs("scanner.llm_client", level="WARNING"):
                outcomes = asyncio.run(run())
        # Three items failed during the outage; the fourth, which found
        # the server down, was retried once it came back.
        self.assertEqual(outcomes, [True, True, True, False, False])

    def test_a_prompt_the_server_rejects_as_too_long_is_shrunk(self):
        from scanner.llm_client import call_failed

        def script(request):
            if len(request["messages"][-1]["content"]) > 20000:
                raise HTTPFailure(400, "the request exceeds the available context size, "
                                       "try increasing it")
            return '{"findings": []}'

        prompt = ("## Surrounding Context\n```c\n" + "int ctx_line;\n" * 3000 + "```\n"
                  "\n## Target Function\nFile: `a.c`\n"
                  "## Function Body\n```c\nint target(void) { return 1; }\n```\n"
                  "## Your Task\nFind bugs.")
        with FakeLLMServer(script) as server:
            client = self.client(server)
            result = self.analyze(client, user_prompt=prompt)
            self.assertFalse(call_failed(result))
            # Every retry is shorter than the one before (no JSON-mode
            # fallback resending the same prompt), and it took few.
            sizes = [len(r["messages"][-1]["content"]) for r in server.requests]
            self.assertLessEqual(len(sizes), 3, sizes)
            self.assertEqual(sizes, sorted(sizes, reverse=True))
            self.assertEqual(len(set(sizes)), len(sizes), sizes)
            shrunk = server.requests[-1]["messages"][-1]["content"]
            self.assertLess(len(shrunk), 20000)
            self.assertIn("int target(void)", shrunk)
            self.assertIn("ctx_line", shrunk)          # context cut, not dropped
            self.assertIn("## Your Task", shrunk)

    def test_raw_mode_returns_text(self):
        with FakeLLMServer(lambda r: "```c\nint x;\n```") as server:
            result = self.analyze(self.client(server), force_json=False)
            self.assertIn("int x;", result["raw"])
            self.assertNotIn("response_format", server.requests[0])

    def test_trim_keeps_the_code_under_analysis(self):
        from scanner.llm_client import LLMClient
        prompt = ("## Surrounding File\n" + "ctx\n" * 4000 +
                  "## Function Body\n```c\nint target(void) { return 1; }\n```\n" +
                  "## Your Task\n" + "instructions " * 3000)
        trimmed = LLMClient._trim_user_prompt(prompt, 2000)
        self.assertLessEqual(len(trimmed), 2100)
        self.assertIn("int target(void)", trimmed)
        self.assertNotIn("ctx\nctx", trimmed)

    def test_trim_keeps_the_finding_a_judge_is_asked_about(self):
        from scanner.llm_client import LLMClient
        from scanner.prompts.user_prompts import build_judge_prompt
        prompt = build_judge_prompt(
            finding={"cwe": "CWE-787", "description": "len is never checked"},
            function_body="int target(void) {\n" + "  x();\n" * 2000 + "}",
            file_path="a.c", imports="", function_name="target",
            max_body_chars=100000)
        trimmed = LLMClient._trim_user_prompt(prompt, 6000)
        self.assertLessEqual(len(trimmed), 6200)
        self.assertIn("int target(void)", trimmed)
        self.assertIn("len is never checked", trimmed)

    def test_router_shares_clients_per_endpoint(self):
        from scanner.llm_client import LLMRouter
        from scanner.config import LLMRoleConfig
        with FakeLLMServer() as a, FakeLLMServer() as b:
            config = llm_config(a)
            router = LLMRouter(config)
            self.assertIs(router.client("analysis"), router.client("judge"))
            self.assertFalse(router.judge_is_independent())
            self.assertEqual(len(router.clients()), 1)

            config = llm_config(a, roles={"judge": LLMRoleConfig(base_url=b.base_url)})
            router = LLMRouter(config)
            self.assertTrue(router.judge_is_independent())
            self.assertIs(router.client("analysis"), router.client("harness"))
            self.assertIsNone(asyncio.run(router.startup()))
            asyncio.run(router.client("judge").analyze("s", "u"))
            self.assertEqual(len(b.requests), 2)        # warmup + the judge call


# ═══════════════════════════════════════════════════════════════
# Database
# ═══════════════════════════════════════════════════════════════

class TestSchemaMigration(unittest.TestCase):

    def v1_database(self) -> sqlite3.Connection:
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript((PROJECT_ROOT / "tests" / "fixtures" / "schema_v1.sql").read_text())
        db.execute("INSERT INTO files (id, path, language, loc, content_hash) "
                   "VALUES (1, 'a.c', 'c', 10, 'h')")
        db.execute("INSERT INTO functions (id, file_id, name, body, start_line, "
                   "end_line, token_count, risk_score) VALUES (1, 1, 'f', 'x', 1, 2, 50, 40)")
        for status in ("CONFIRMED", "UNCERTAIN", None):
            db.execute(
                "INSERT INTO llm_findings (pass_number, function_id, cwe, severity, "
                "confidence, description, verification_status) "
                "VALUES (4, 1, 'CWE-120', 'HIGH', 80, 'd', ?)", (status,))
        db.commit()
        return db

    def test_v1_database_is_migrated_in_place(self):
        from scanner.db import SCHEMA_VERSION, init_database
        db = self.v1_database()
        init_database(db, str(SCHEMA))
        self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        columns = {r[1] for r in db.execute("PRAGMA table_info(llm_findings)")}
        self.assertTrue({"origin", "evidence_tier", "crash_id", "quote_verified"} <= columns)
        self.assertIn("priority", {r[1] for r in db.execute("PRAGMA table_info(functions)")})
        tiers = [r[0] for r in db.execute(
            "SELECT evidence_tier FROM llm_findings ORDER BY id")]
        self.assertEqual(tiers, ["judge_confirmed", "unverified", "unverified"])
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"fuzz_targets", "fuzz_crashes", "variant_tasks"} <= tables)
        init_database(db, str(SCHEMA))            # idempotent

    def test_database_from_a_newer_scanner_is_refused(self):
        from scanner.db import SCHEMA_VERSION, SchemaError, init_database
        db = make_db()
        db.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
        with self.assertRaises(SchemaError):
            init_database(db, str(SCHEMA))

    def test_reset_interrupted_work(self):
        from scanner.db import reset_interrupted_work
        db = make_db()
        db.execute("INSERT INTO files (id, path, language, loc, content_hash) "
                   "VALUES (1, 'a.c', 'c', 10, 'h')")
        for fid, state in ((1, "analyzing"), (2, "complete"), (3, "error")):
            db.execute("INSERT INTO functions (id, file_id, name, body, start_line, "
                       "end_line, token_count, scan_status) VALUES (?, 1, 'f', 'x', 1, 2, 50, ?)",
                       (fid, state))
        for function, status in ((1, None), (2, None), (2, "CONFIRMED")):
            db.execute("INSERT INTO llm_findings (pass_number, function_id, cwe, severity, "
                       "confidence, description, verification_status) "
                       "VALUES (4, ?, 'CWE-1', 'HIGH', 80, 'd', ?)", (function, status))
        stats = reset_interrupted_work(db)
        self.assertEqual(stats["functions"], 2)
        states = dict(db.execute("SELECT id, scan_status FROM functions"))
        self.assertEqual(states, {1: "pending", 2: "complete", 3: "pending"})
        # The half-analysed function's unjudged finding is gone; the
        # completed function keeps both of its findings.
        self.assertEqual(
            [r[0] for r in db.execute("SELECT function_id FROM llm_findings ORDER BY id")],
            [2, 2])


class TestResumeRetries(unittest.TestCase):

    def test_fuzz_targets_in_error_are_retried(self):
        from scanner.db import reset_interrupted_work
        db = make_db()
        for name, status in (("a", "error"), ("b", "running"), ("c", "exhausted")):
            db.execute("INSERT INTO fuzz_targets (kind, name, language, status) "
                       "VALUES ('generated', ?, 'c', ?)", (name, status))
        reset_interrupted_work(db)
        self.assertEqual(dict(db.execute("SELECT name, status FROM fuzz_targets")),
                         {"a": "pending", "b": "ready", "c": "exhausted"})


class TestInventoryAndExtraction(unittest.TestCase):

    def _extract(self, text: str, language: str, suffix: str):
        from scanner.extractor import _parse_single_file
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, "x" + suffix)
        with open(path, "w") as f:
            f.write(text)
        return {f["name"]: f for f in _parse_single_file(path, language)[1]}

    def test_conditional_braces_do_not_lose_later_functions(self):
        """openssh's scp.c: an `if (..) {` per #ifdef branch broke the
        parse of the rest of the file, and sink() was never analysed."""
        text = (
            "int before(int a) { return a + 1; }\n"
            "int split(int fd, int m) {\n"
            "#ifdef HAVE_FCHMOD\n"
            "\tif (fchmod(fd, m)) {\n"
            "#else\n"
            "\tif (chmod(\"x\", m)) {\n"
            "#endif\n"
            "\t\treturn -1;\n"
            "\t}\n"
            "\treturn 0;\n"
            "}\n"
            "void\nsink(int argc, char **argv)\n{\n\tchar buf[16];\n"
            "\tmemcpy(buf, argv[0], argc);\n}\n"
            "#if 0\nint dead(void) { return 0; }\n#else\n"
            "int live(void) { return 1; }\n#endif\n")
        found = self._extract(text, "c", ".c")
        self.assertTrue({"before", "split", "sink", "live"} <= set(found), sorted(found))
        # The body is the original text, both branches included, at the
        # original line numbers.
        self.assertIn("chmod(\"x\", m)", found["split"]["body"])
        self.assertEqual(found["sink"]["start_line"], 12)

    def test_cpp_templates_references_and_operators(self):
        text = (
            "namespace a { namespace b {\n"
            "template <typename T> T twice(T v) { return v + v; }\n"
            "template <class T> class Box { public: T get() const { return v; } T v; };\n"
            "std::string& Store::Name(int i) { return names[i]; }\n"
            "struct S { operator bool() const { return ok; } bool ok; };\n"
            "std::list<int> Tunnel:: List () const { return l; }\n"
            "} }\n")
        found = self._extract(text, "cpp", ".cpp")
        names = set(found)
        self.assertNotIn("<anonymous>", names)
        self.assertTrue({"twice", "get", "Store::Name", "operator bool",
                         "Tunnel::List"} <= names, sorted(names))
        # A class template is not a function (it used to be recorded as
        # one, its whole body included).
        self.assertEqual(len(found), 5, sorted(names))

    def test_deeply_nested_code_does_not_lose_the_file(self):
        chain = "".join(f"else if (x == {i}) y = {i};\n" for i in range(1, 1500))
        text = ("int deep(int x) {\nint y = 0;\nif (x == 0) y = 0;\n" + chain +
                "return y;\n}\nint after(int a) { return a; }\n")
        found = self._extract(text, "c", ".c")
        self.assertIn("deep", found)
        self.assertIn("after", found)

    def test_skip_flags_and_build_named_source_dirs(self):
        import subprocess
        from scanner.config import FilteringConfig
        from scanner.inventory import run_inventory
        repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo, True)
        for rel in ("tools/build/fixdep.c", "tests/t.c", "out/gen.c", "src/a.c"):
            os.makedirs(os.path.join(repo, os.path.dirname(rel)), exist_ok=True)
            with open(os.path.join(repo, rel), "w") as f:
                f.write("int f(int a) { return a; }\n")
        os.symlink("a.c", os.path.join(repo, "src", "alias.c"))
        subprocess.run(["git", "init", "-q", repo], check=True)
        subprocess.run(["git", "-C", repo, "add", "tools", "tests", "src"], check=True)
        db = make_db()
        run_inventory(repo, db, FilteringConfig(), ["c"])
        rows = dict(db.execute("SELECT path, is_test FROM files"))
        # tools/build is committed source; out/ is untracked output; the
        # symlink is the same file again.
        self.assertEqual(set(rows), {"tools/build/fixdep.c", "tests/t.c", "src/a.c"})
        self.assertEqual(rows["tests/t.c"], 1)
        # skip_test_files: false means test files are analysed.
        run_inventory(repo, db, FilteringConfig(skip_test_files=False), ["c"])
        self.assertEqual(
            db.execute("SELECT is_test FROM files WHERE path = 'tests/t.c'").fetchone()[0], 0)

    def test_grammars_for_default_languages_are_installed(self):
        """Guards against the silent 'zero functions extracted' failure."""
        from scanner.config import TargetConfig
        from scanner.extractor import missing_grammars
        languages = TargetConfig(repo_root="/tmp").languages
        self.assertEqual(missing_grammars(languages), [])

    def test_cpp_headers_are_parsed_as_cpp(self):
        """A C++ .h parsed with the C grammar yields a 'function' per namespace."""
        from scanner.config import FilteringConfig
        from scanner.extractor import run_extraction
        from scanner.inventory import run_inventory
        repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo, True)
        with open(os.path.join(repo, "a.h"), "w") as f:
            f.write("namespace ns {\nclass Buf {\n public:\n"
                    "  int get(int i) const { if (i < 0) return -1; return data[i] + i * 2; }\n"
                    "  int data[4];\n};\n}\n")
        with open(os.path.join(repo, "b.h"), "w") as f:
            f.write("struct s { int x; };\nint add(int a, int b);\n")
        db = make_db()
        run_inventory(repo, db, FilteringConfig(), ["c", "cpp"])
        languages = dict(db.execute("SELECT path, language FROM files"))
        self.assertEqual(languages, {"a.h": "cpp", "b.h": "c"})
        run_extraction(repo, db, parallel=1)
        names = {r[0] for r in db.execute("SELECT name FROM functions")}
        self.assertNotIn("<anonymous>", names)
        self.assertTrue(any("get" in n for n in names), names)
        # A C++-only scan keeps its headers.
        db = make_db()
        run_inventory(repo, db, FilteringConfig(), ["cpp"])
        self.assertEqual(db.execute("SELECT COUNT(*) FROM files").fetchone()[0], 2)

    def test_fixture_functions_are_extracted(self):
        db = make_db()
        load_fixture_db(db)
        names = {r[0] for r in db.execute("SELECT name FROM functions")}
        self.assertTrue({"vp_parse_message", "vp_parse_name", "vp_checksum",
                         "main"} <= names, names)

    def test_rerunning_inventory_keeps_unchanged_files_and_their_results(self):
        from scanner.config import FilteringConfig
        from scanner.extractor import run_extraction
        from scanner.inventory import run_inventory
        repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo, True)
        shutil.copytree(FIXTURE / "src", os.path.join(repo, "src"))
        shutil.copytree(FIXTURE / "include", os.path.join(repo, "include"))
        db = make_db()
        db.execute("PRAGMA foreign_keys=ON")
        run_inventory(repo, db, FilteringConfig(), ["c"])
        run_extraction(repo, db, parallel=1)
        before = dict(db.execute("SELECT name, id FROM functions"))
        db.execute("INSERT INTO llm_findings (pass_number, function_id, cwe, severity, "
                   "confidence, description) VALUES (4, ?, 'CWE-1', 'HIGH', 80, 'keep me')",
                   (before["vp_checksum"],))

        with open(os.path.join(repo, "src", "vp_parse.c"), "a") as f:
            f.write("\nint vp_added(int a) { return a + 1; }\n")
        stats = run_inventory(repo, db, FilteringConfig(), ["c"])
        run_extraction(repo, db, parallel=1)

        self.assertEqual(stats["changed_since_last_run"], 1)
        after = dict(db.execute("SELECT name, id FROM functions"))
        self.assertEqual(after["vp_checksum"], before["vp_checksum"])   # untouched file
        self.assertIn("vp_added", after)                                 # re-extracted file
        self.assertEqual(db.execute("SELECT COUNT(*) FROM llm_findings").fetchone()[0], 1)
        self.assertEqual(
            db.execute("SELECT COUNT(*) FROM functions WHERE name = 'vp_parse_name'").fetchone()[0], 1)


# ═══════════════════════════════════════════════════════════════
# Evidence
# ═══════════════════════════════════════════════════════════════

class TestEvidence(unittest.TestCase):

    def test_tier_order(self):
        from scanner.evidence import TIER_RANK, TIERS
        self.assertEqual(TIERS, ("crash_reproduced", "executed_check",
                                 "judge_confirmed", "unverified"))
        ranks = [TIER_RANK[t] for t in TIERS]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_tier_is_only_ever_raised(self):
        from scanner.evidence import raise_tier
        db = make_db()
        db.execute("INSERT INTO llm_findings (id, pass_number, cwe, severity, confidence, "
                   "description) VALUES (1, 4, 'CWE-1', 'HIGH', 80, 'd')")
        self.assertTrue(raise_tier(db, 1, "judge_confirmed"))
        self.assertTrue(raise_tier(db, 1, "crash_reproduced"))
        self.assertFalse(raise_tier(db, 1, "judge_confirmed"))
        self.assertFalse(raise_tier(db, 1, "unverified"))
        self.assertEqual(db.execute(
            "SELECT evidence_tier FROM llm_findings").fetchone()[0], "crash_reproduced")

    def test_cwe_families(self):
        from scanner.evidence import cluster_key, cwe_family, families_compatible
        self.assertEqual(cwe_family("CWE-787"), cwe_family("cwe-122: heap overflow"))
        self.assertNotEqual(cwe_family("CWE-787"), cwe_family("CWE-416"))
        self.assertEqual(cwe_family(None), "other")
        self.assertTrue(families_compatible(cwe_family("CWE-190"), cwe_family("CWE-125")))
        self.assertFalse(families_compatible(cwe_family("CWE-327"), cwe_family("CWE-125")))
        # A leak, a hang or runaway recursion is no evidence of a use-after-free.
        for crash_cwe in ("CWE-401", "CWE-835", "CWE-674"):
            self.assertFalse(families_compatible(cwe_family("CWE-416"), cwe_family(crash_cwe)))
        self.assertEqual(cluster_key("a.c", "f", "CWE-120"), cluster_key("a.c", "f", "CWE-787"))

    def test_quote_check(self):
        from scanner.evidence import quote_in_code
        code = "int f(char *p, size_t n) {\n    char buf[8];\n    memcpy(buf, p, n);\n}"
        self.assertTrue(quote_in_code("memcpy(buf, p, n);", code))
        self.assertTrue(quote_in_code("memcpy( buf,p,n );", code))            # whitespace
        self.assertTrue(quote_in_code("char buf[8];\n...\nmemcpy(buf, p, n);", code))
        self.assertFalse(quote_in_code("strcpy(buf, p);", code))
        self.assertIsNone(quote_in_code("", code))
        self.assertIsNone(quote_in_code("memcpy(buf, p, n);", None))

    def test_quote_is_placed_on_its_source_lines(self):
        from scanner.evidence import quote_line_range
        code = "int f(char *p, size_t n) {\n    char buf[8];\n    memcpy(buf, p, n);\n}"
        self.assertEqual(quote_line_range("memcpy( buf,p,n );", code, 40), (42, 42))
        self.assertEqual(quote_line_range("char buf[8];\n...\nmemcpy(buf, p, n);", code, 40),
                         (41, 42))
        # Re-wrapped across lines by the model.
        self.assertEqual(quote_line_range("char buf[8]; memcpy(buf, p, n);", code, 1), (2, 3))
        self.assertIsNone(quote_line_range("strcpy(buf, p);", code, 40))


class TestStoreFindings(unittest.TestCase):

    def setUp(self):
        self.db = make_db()
        self.db.execute("INSERT INTO files (id, path, language, loc, content_hash) "
                        "VALUES (1, 'a.c', 'c', 50, 'h')")
        self.body = "void f(char *p) {\n    char b[8];\n    strcpy(b, p);\n}"
        self.db.execute(
            "INSERT INTO functions (id, file_id, name, body, start_line, end_line, "
            "token_count) VALUES (1, 1, 'f', ?, 10, 13, 30)", (self.body,))

    def finding(self, **overrides) -> dict:
        finding = {"cwe_id": "CWE-120", "severity": "HIGH", "confidence": 0.9,
                   "description": "overflow", "vulnerable_code": "strcpy(b, p);",
                   "affected_lines": "12:12"}
        finding.update(overrides)
        return {"findings": [finding]}

    def test_verified_quote_keeps_confidence(self):
        from scanner.analyzer import store_findings
        ids = store_findings(self.db, 4, "memory_safety", 1, None, self.finding(),
                             code_shown=self.body)
        row = self.db.execute("SELECT confidence, quote_verified, origin, evidence_tier "
                              "FROM llm_findings WHERE id = ?", ids).fetchone()
        self.assertEqual(tuple(row), (90, 1, "llm", "unverified"))

    def test_hallucinated_quote_is_kept_but_demoted(self):
        from scanner.analyzer import store_findings
        ids = store_findings(self.db, 4, "memory_safety", 1, None,
                             self.finding(vulnerable_code="gets(b);"), code_shown=self.body)
        row = self.db.execute("SELECT confidence, quote_verified FROM llm_findings "
                              "WHERE id = ?", ids).fetchone()
        self.assertEqual(tuple(row), (30, 0))

    def test_rediscovery_by_another_lens_is_merged(self):
        from scanner.analyzer import store_findings
        first = store_findings(self.db, 4, "memory_safety", 1, None, self.finding(),
                               code_shown=self.body)
        second = store_findings(self.db, 4, "input_validation", 1, None,
                                self.finding(cwe_id="CWE-787"), code_shown=self.body)
        self.assertEqual(len(first), 1)
        self.assertEqual(second, [])
        row = self.db.execute("SELECT COUNT(*), MAX(confirmed_by_multiple_lenses) "
                              "FROM llm_findings").fetchone()
        self.assertEqual(tuple(row), (1, 1))

    def test_different_bug_class_on_same_function_is_kept(self):
        from scanner.analyzer import store_findings
        store_findings(self.db, 4, "memory_safety", 1, None, self.finding(),
                       code_shown=self.body)
        other = store_findings(self.db, 4, "crypto", 1, None,
                               self.finding(cwe_id="CWE-327", vulnerable_code="",
                                            affected_lines="11:11"),
                               code_shown=self.body)
        self.assertEqual(len(other), 1)

    def test_group_finding_is_attributed_to_the_named_function(self):
        from scanner.analyzer import store_findings
        ids = store_findings(
            self.db, 5, None, None, None,
            {"findings": [{"cwe_id": "CWE-120", "severity": "HIGH", "confidence": 0.8,
                           "description": "d", "function": "f()",
                           "vulnerable_code": "strcpy(b, p);"}]},
            group_functions={"f": (1, self.body)})
        row = self.db.execute("SELECT function_id, quote_verified FROM llm_findings "
                              "WHERE id = ?", ids).fetchone()
        self.assertEqual(tuple(row), (1, 1))

    def test_group_finding_without_a_function_is_placed_by_its_quote(self):
        # A grouped finding that leaves out "function" (or names one not
        # in the group) had no function, no file, and no quote check:
        # 413 of 595 findings in a scripted openssh-portable run.
        from scanner.analyzer import store_findings
        other = "int g(int x) {\n    return x + 1;\n}"
        self.db.execute(
            "INSERT INTO functions (id, file_id, name, body, start_line, end_line, "
            "token_count) VALUES (2, 1, 'g', ?, 20, 22, 20)", (other,))
        members = {"g": (2, other), "f": (1, self.body)}
        placed = store_findings(
            self.db, 5, None, None, None,
            {"findings": [{"cwe_id": "CWE-120", "severity": "HIGH", "confidence": 0.8,
                           "description": "d", "vulnerable_code": "strcpy(b, p);"}]},
            group_functions=members)
        invented = store_findings(
            self.db, 5, None, None, None,
            {"findings": [{"cwe_id": "CWE-134", "severity": "HIGH", "confidence": 0.8,
                           "description": "d", "function": "nonexistent",
                           "vulnerable_code": "printf(p);"}]},
            group_functions=members)
        rows = [tuple(self.db.execute(
            "SELECT function_id, quote_verified FROM llm_findings WHERE id = ?",
            ids).fetchone()) for ids in (placed, invented)]
        self.assertEqual(rows, [(1, 1), (None, 0)])

    def test_lines_come_from_the_verified_quote_not_the_models_count(self):
        # The body is shown without line numbers; two different overflows
        # in one function, both "located" by the model on the whole
        # function, used to overlap and be merged into one.
        from scanner.analyzer import store_findings
        body = ("void f(char *p, char *q) {\n    char a[8], b[8];\n"
                "    strcpy(a, p);\n    log(\"x\");\n    strcpy(b, q);\n}")
        self.db.execute("UPDATE functions SET body = ?, end_line = 15 WHERE id = 1", (body,))
        first = store_findings(self.db, 4, "memory_safety", 1, None,
                               self.finding(vulnerable_code="strcpy(a, p);",
                                            affected_lines="10:15"), code_shown=body)
        second = store_findings(self.db, 4, "input_validation", 1, None,
                                self.finding(vulnerable_code="strcpy(b, q);",
                                             affected_lines="10:15"), code_shown=body)
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1, "a different bug in the same function is kept")
        lines = [r[0] for r in self.db.execute(
            "SELECT affected_lines FROM llm_findings ORDER BY id")]
        self.assertEqual(lines, ["12:12", "14:14"])

    def test_confidence_scales(self):
        from scanner.analyzer import _coerce_confidence
        self.assertEqual(_coerce_confidence(1), 100)      # JSON `1` means 1.0
        self.assertEqual(_coerce_confidence(0.85), 85)
        self.assertEqual(_coerce_confidence("0.85"), 85)
        self.assertEqual(_coerce_confidence("85%"), 85)
        self.assertEqual(_coerce_confidence(70), 70)
        self.assertEqual(_coerce_confidence("high"), 50)
        self.assertEqual(_coerce_confidence(None), 50)


class TestCflow(unittest.TestCase):

    def setUp(self):
        self.db = make_db()

    def fn(self, fid, file_id, name, start, end):
        self.db.execute(
            "INSERT INTO functions (id, file_id, name, body, start_line, end_line, "
            "token_count) VALUES (?, ?, ?, '', ?, ?, 10)", (fid, file_id, name, start, end))

    @unittest.skipUnless(shutil.which("cflow"), "cflow not installed")
    def test_real_cflow_output_gives_edges(self):
        # run_cflow asked for --format=posix and parsed GNU format, so it
        # never produced a single edge.
        import tempfile
        from scanner.config import SastConfig
        from scanner.sast import run_cflow
        repo = tempfile.mkdtemp()
        with open(os.path.join(repo, "a.c"), "w") as f:
            f.write("int helper(int x) { return x + 1; }\n"
                    "static int walk(int n) { return n ? walk(n - 1) : 0; }\n"
                    "int main(int c, char **v) { return helper(c) + walk(2); }\n")
        self.db.execute("INSERT INTO files (id, path, language, content_hash) "
                        "VALUES (1, 'a.c', 'c', 'h')")
        self.fn(1, 1, "helper", 1, 1)
        self.fn(2, 1, "walk", 2, 2)
        self.fn(3, 1, "main", 3, 3)
        self.assertEqual(run_cflow(repo, self.db, SastConfig()), 2)
        edges = {tuple(r) for r in self.db.execute(
            "SELECT caller_id, callee_id FROM call_edges WHERE source = 'cflow'")}
        self.assertEqual(edges, {(3, 1), (3, 2)})

    @unittest.skipUnless(shutil.which("cflow"), "cflow not installed")
    def test_same_named_functions_in_different_files_are_not_merged(self):
        # Run over many files at once, cflow merged every program's
        # main() into one node with all their callees (openssh-portable:
        # "main (ssh-sk-helper.c) -> ssh_session2 -> client_loop").
        import tempfile
        from scanner.config import SastConfig
        from scanner.sast import run_cflow
        repo = tempfile.mkdtemp()
        for fid, (name, helper) in enumerate((("a.c", "helper_a"),
                                              ("b.c", "helper_b")), start=1):
            with open(os.path.join(repo, name), "w") as f:
                f.write(f"static int {helper}(int x) {{ return x; }}\n"
                        f"int main(int c, char **v) {{ return {helper}(c); }}\n")
            self.db.execute("INSERT INTO files (id, path, language, content_hash) "
                            "VALUES (?, ?, 'c', 'h')", (fid, name))
        self.fn(1, 1, "helper_a", 1, 1)
        self.fn(2, 1, "main", 2, 2)
        self.fn(3, 2, "helper_b", 1, 1)
        self.fn(4, 2, "main", 2, 2)
        run_cflow(repo, self.db, SastConfig())
        edges = {tuple(r) for r in self.db.execute(
            "SELECT caller_id, callee_id FROM call_edges WHERE source = 'cflow'")}
        self.assertEqual(edges, {(2, 1), (4, 3)})

    def test_calls_of_an_unresolved_definition_are_not_given_to_its_caller(self):
        from scanner.sast import _parse_cflow_output
        self.db.execute("INSERT INTO files (id, path, language, content_hash) "
                        "VALUES (1, 'a.c', 'c', 'h')")
        self.fn(1, 1, "main", 1, 9)
        self.fn(2, 1, "dangerous", 20, 30)
        # wrapper() is defined (it has callees) but not in the database
        # (a header, a skipped file): dangerous() is ITS callee.
        sample = ("main() <int main (void) at /r/a.c:1>:\n"
                  "    wrapper() <int wrapper (void) at /r/inc.h:3>:\n"
                  "        dangerous() <int dangerous (void) at /r/a.c:20>\n")
        _parse_cflow_output(sample, self.db, rel_path="a.c")
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM call_edges").fetchone()[0], 0)

    def test_ambiguous_names_are_not_guessed_and_recursion_markers_parse(self):
        from scanner.sast import _parse_cflow_output
        for fid, path in ((1, "a.c"), (2, "b.c"), (3, "c.c")):
            self.db.execute("INSERT INTO files (id, path, language, content_hash) "
                            "VALUES (?, ?, 'c', 'h')", (fid, path))
        self.fn(1, 1, "main", 1, 9)
        self.fn(2, 2, "init", 1, 5)        # two static init()s
        self.fn(3, 3, "init", 1, 5)
        self.fn(4, 3, "walk", 10, 20)
        self.fn(5, 1, "parse", 20, 30)     # two parse()s in one file name,
        self.fn(6, 2, "parse", 40, 50)     # told apart by line
        sample = ("main() <int main (void) at /r/a.c:1>:\n"
                  "    init()\n"
                  "    walk() <int walk (int n) at /r/c.c:12> (R):\n"
                  "        walk() <int walk (int n) at /r/c.c:12> (recursive: see 3)\n"
                  "        parse() <int parse (void) at /r/b.c:41>\n")
        _parse_cflow_output(sample, self.db)
        edges = {tuple(r) for r in self.db.execute(
            "SELECT caller_id, callee_id FROM call_edges")}
        self.assertEqual(edges, {(1, 4), (4, 6)})


class TestPromptText(unittest.TestCase):
    """What the model reads must say what the code means."""

    def test_no_control_characters_from_unescaped_examples(self):
        from scanner.prompts import system_prompts
        for name in dir(system_prompts):
            text = getattr(system_prompts, name)
            if name.isupper() and isinstance(text, str):
                bad = [c for c in text if ord(c) < 32 and c not in "\n\t"]
                self.assertEqual(bad, [], name)
        self.assertIn(r"C escapes (\n, \x41)", system_prompts.HARNESS_WRITER)
        self.assertIn(r"C escapes like \x00", system_prompts.HYPOTHESIS_SEEDS)

    def test_harness_prompts_state_the_libfuzzer_contract(self):
        from scanner.prompts.system_prompts import CRASH_TRIAGE, HARNESS_WRITER
        for phrase in ("LLVMFuzzerInitialize", "must return 0", "never write to it",
                       "Do not define main()"):
            self.assertIn(phrase, HARNESS_WRITER)
        self.assertIn("a leak of memory\n  the harness allocated", CRASH_TRIAGE)

    def test_judge_is_not_told_that_agreeing_lenses_make_a_bug_real(self):
        from scanner.prompts.system_prompts import JUDGE
        from scanner.prompts.user_prompts import build_judge_prompt
        prompt = build_judge_prompt(
            finding={"cwe": "CWE-120", "description": "d"}, function_body="f();",
            file_path="a.c", imports="",
            other_findings_on_function=[{"lens": "crypto", "cwe": "CWE-327",
                                         "description": "x"}])
        self.assertIn("weak evidence", JUDGE)
        self.assertNotIn("more likely real", prompt)
        self.assertIn("weak evidence", prompt)

    def test_crypto_lens_accepts_modern_i2p_algorithms(self):
        from scanner.prompts.system_prompts import CRYPTO, SIDE_CHANNEL
        self.assertNotIn("flag any other algorithm", CRYPTO)
        self.assertIn("ECIES-X25519", CRYPTO)
        self.assertIn("ECIES-X25519", SIDE_CHANNEL)


# ═══════════════════════════════════════════════════════════════
# Prioritisation, lens gating, context
# ═══════════════════════════════════════════════════════════════

class TestPrioritisation(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.db = make_db()
        cls.G = load_fixture_db(cls.db)

    def priority(self, name: str) -> float:
        return self.db.execute(
            "SELECT priority FROM functions WHERE name = ?", (name,)).fetchone()[0]

    def test_parsers_reachable_from_input_outrank_helpers(self):
        self.assertGreater(self.priority("vp_parse_message"), self.priority("vp_msg_free"))
        self.assertGreater(self.priority("vp_parse_name"), self.priority("vp_msg_free"))
        self.assertGreater(self.priority("vp_parse_name"), self.priority("vp_read_u16"))

    def test_call_graph_links_parser_to_handlers(self):
        message = function_id(self.db, "vp_parse_message")
        name = function_id(self.db, "vp_parse_name")
        self.assertTrue(self.G.has_edge(message, name))

    def test_calls_reach_cpp_methods_defined_outside_their_class(self):
        repo = tempfile.mkdtemp(prefix="vulnscan-cpp-")
        self.addCleanup(shutil.rmtree, repo, True)
        with open(os.path.join(repo, "session.cpp"), "w") as f:
            f.write("class Session { public: int HandleData(const char *b, int n);"
                    " void Receive(); };\n"
                    "int Session::HandleData(const char *b, int n) { return b[n]; }\n"
                    "void Session::Receive() { char buf[8]; HandleData(buf, 9); }\n")
        db = make_db()
        G = load_fixture_db(db, repo)
        self.assertTrue(G.has_edge(function_id(db, "Session::Receive"),
                                   function_id(db, "Session::HandleData")))

    def test_wire_parsers_outrank_command_line_mains(self):
        # On openssh-portable the pre-authentication KEXINIT parser (reads
        # fields with sshbuf_get_*, never calls recv) ranked 1757th of
        # 4215, below dozens of command-line main()s that touch argv, and
        # a comment saying "read" made a function an input handler.
        repo = tempfile.mkdtemp(prefix="vulnscan-rank-")
        self.addCleanup(shutil.rmtree, repo, True)
        with open(os.path.join(repo, "proto.c"), "w") as f:
            f.write(
                "int kex_input(struct sshbuf *b) {\n"
                "  u_int32_t n; char *s;\n"
                "  if (sshbuf_get_u32(b, &n) != 0) return -1;\n"
                "  if (sshbuf_get_cstring(b, &s, NULL) != 0) return -1;\n"
                "  return (int)n;\n}\n"
                "int tool_main(int argc, char **argv) {\n"
                "  if (argc < 2) return 1;\n"
                "  return argv[1][0];\n}\n"
                "int quiet(int x) {\n"
                "  /* read the packet; recv() is done by the caller */\n"
                "  log_msg(\"read error\");\n"
                "  return x + 1;\n}\n")
        db = make_db()
        load_fixture_db(db, repo)

        def score(name):
            return db.execute("SELECT risk_score FROM functions WHERE name = ?",
                              (name,)).fetchone()[0]
        self.assertGreater(score("kex_input"), score("tool_main"))
        self.assertGreater(score("tool_main"), 0, "argv still counts, for less")
        self.assertEqual(score("quiet"), 0, "comments and strings are not code")

    def test_lens_gating(self):
        from scanner.callgraph import select_lenses
        configured = ["memory_safety", "crypto", "auth_logic", "input_validation",
                      "concurrency", "cpp_safety"]
        core = ["memory_safety", "input_validation"]
        plain = "int add(int a, int b) { return a + b; }"
        self.assertEqual(select_lenses(plain, "c", configured, core),
                         ["memory_safety", "input_validation"])
        crypto = "int check(const char *key) { return hmac_verify(key); }"
        self.assertIn("crypto", select_lenses(crypto, "c", configured, core))
        locked = "void f(void) { pthread_mutex_lock(&m); counter++; }"
        self.assertIn("concurrency", select_lenses(locked, "c", configured, core))
        # memory_safety makes no sense for Python; gating off runs the rest.
        self.assertNotIn("memory_safety", select_lenses(plain, "python", configured, core))
        ungated = select_lenses(plain, "c", configured, core, gating=False)
        self.assertEqual(sorted(ungated),
                         sorted(l for l in configured if l != "cpp_safety"))
        self.assertEqual(ungated[:2], core, "core lenses run first")

    def test_group_budget_scales_with_the_context_window(self):
        from scanner.callgraph import effective_max_group_tokens
        self.assertEqual(effective_max_group_tokens(14000, 16384, 4096), 14000)
        self.assertGreater(effective_max_group_tokens(14000, 131072, 4096), 40000)
        self.assertEqual(effective_max_group_tokens(14000, 131072, 4096, scale=False), 14000)

    def test_groups_are_formed_once(self):
        from scanner.callgraph import form_function_groups
        form_function_groups(self.G, self.db, 14000)
        count = self.db.execute("SELECT COUNT(*) FROM function_groups").fetchone()[0]
        again = form_function_groups(self.G, self.db, 14000)
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM function_groups").fetchone()[0], count)
        self.assertTrue(again.get("reused_existing"))

    def test_a_taint_path_inside_a_longer_one_is_not_a_group_of_its_own(self):
        import networkx as nx
        from scanner.callgraph import form_function_groups
        db = make_db()
        db.execute("INSERT INTO files (id, path, language, content_hash) "
                   "VALUES (1, 'a.c', 'c', 'h')")
        G = nx.DiGraph()
        # recv_loop -> decode -> copy_a (sink) -> copy_b (sink)
        for fid, name, body in ((1, "recv_loop", "recv(s, b, n, 0); decode(b);"),
                                (2, "decode", "copy_a(b);"),
                                (3, "copy_a", "memcpy(d, b, n); copy_b(d);"),
                                (4, "copy_b", "strcpy(x, d);")):
            db.execute("INSERT INTO functions (id, file_id, name, body, start_line, "
                       "end_line, token_count) VALUES (?, 1, ?, ?, 1, 2, 10)",
                       (fid, name, body))
            G.add_node(fid, language="c")
        for caller, callee in ((1, 2), (2, 3), (3, 4)):
            G.add_edge(caller, callee, confidence=1.0)
        stats = form_function_groups(G, db, 14000)
        groups = [json.loads(r[0]) for r in db.execute(
            "SELECT function_ids FROM function_groups WHERE group_type = 'taint_path'")]
        self.assertEqual(groups, [[1, 2, 3, 4]])
        self.assertEqual(stats["taint_path_subsumed"], 1)
        # The dropped group's sink is still pointed out to the model.
        from scanner.prompts.user_prompts import build_grouped_prompt
        meta = json.loads(db.execute(
            "SELECT metadata FROM function_groups").fetchone()[0])
        self.assertIn(3, meta["inner_sink_ids"])
        prompt = build_grouped_prompt("taint_path", [
            {"id": i, "name": n, "body": ""} for i, n in
            ((1, "recv_loop"), (2, "decode"), (3, "copy_a"), (4, "copy_b"))], meta)
        self.assertRegex(prompt, r"`copy_a`[^\n]* also perform dangerous operations")

    def test_one_source_with_many_sinks_does_not_crowd_out_the_others(self):
        import networkx as nx
        from scanner.callgraph import form_function_groups
        db = make_db()
        db.execute("INSERT INTO files (id, path, language, content_hash) "
                   "VALUES (1, 'a.c', 'c', 'h')")
        G = nx.DiGraph()

        def fn(fid, name, body, priority):
            db.execute("INSERT INTO functions (id, file_id, name, body, start_line, "
                       "end_line, token_count, priority) VALUES (?, 1, ?, ?, 1, 2, 10, ?)",
                       (fid, name, body, priority))
            G.add_node(fid, language="c")

        # main() reads argv and reaches 30 sinks; a network handler with
        # a slightly lower priority reaches one.
        fn(1, "main", "fgets(b, n, stdin);", 90)
        for k in range(30):
            fn(10 + k, f"sink{k}", "strcpy(x, y);", 40)
            G.add_edge(1, 10 + k, confidence=1.0)
        fn(2, "on_packet", "recv(s, b, n, 0);", 85)
        fn(3, "parse_packet", "memcpy(d, b, n);", 85)
        G.add_edge(2, 3, confidence=1.0)
        form_function_groups(G, db, 14000)
        ranked = [json.loads(r[0]) for r in db.execute(
            "SELECT function_ids FROM function_groups ORDER BY risk_score DESC")]
        self.assertEqual(len(ranked), 31, "nothing is dropped")
        self.assertLess(ranked.index([2, 3]), 5,
                        "the other source's chain is not queued behind all of main's")


class TestContextBuilder(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.db = make_db()
        cls.G = load_fixture_db(cls.db)

    def build(self, name: str, budget: int):
        from scanner.context import ContextBuilder
        builder = ContextBuilder(self.db, self.G, str(FIXTURE))
        return builder.for_function(function_id(self.db, name), budget)

    def test_small_budget_means_no_context(self):
        self.assertIsNone(self.build("vp_parse_name", 500))

    def test_context_has_file_header_and_caller(self):
        from scanner.context import estimate_tokens
        ctx = self.build("vp_parse_name", 12000)
        self.assertIsNotNone(ctx)
        text = ctx.all_text()
        self.assertIn("#define VP_NAME_MAX", text)                # local header
        self.assertIn("case VP_T_NAME:", text)                    # caller / file
        self.assertTrue(any("vp.h" in h.title for h in ctx.headers))
        self.assertLessEqual(estimate_tokens(text), 12000)

    def test_callee_bodies_are_included(self):
        ctx = self.build("vp_parse_blob", 12000)
        self.assertIn("16777619u", ctx.all_text())                # body of vp_checksum

    def test_large_file_becomes_a_skeleton(self):
        repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo, True)
        filler = "\n".join(
            f"int filler_{i}(int a)\n{{\n" + "    a += 1;\n" * 60 + "    return a;\n}\n"
            for i in range(40))
        with open(os.path.join(repo, "big.c"), "w") as f:
            f.write("#define LIMIT 16\nstruct item { char name[LIMIT]; };\n" + filler +
                    "\nint target(struct item *it, const char *s)\n{\n"
                    "    strcpy(it->name, s);\n    return 0;\n}\n")
        db = make_db()
        G = load_fixture_db(db, repo)
        from scanner.context import ContextBuilder, estimate_tokens
        ctx = ContextBuilder(db, G, repo).for_function(function_id(db, "target"), 4000)
        self.assertEqual(ctx.file_kind, "file skeleton")
        self.assertIn("#define LIMIT 16", ctx.file_text)
        self.assertIn("filler_3", ctx.file_text)                  # signature kept
        self.assertNotIn("a += 1;\n    a += 1;", ctx.file_text)   # bodies elided
        self.assertLessEqual(estimate_tokens(ctx.all_text()), 4000)


    def test_a_skeleton_too_large_keeps_the_region_around_the_target(self):
        # 400 small functions: even their signatures exceed the budget.
        # Cutting from the top lost the static table next to the target.
        repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo, True)
        filler = "\n".join(f"static int filler_{i}(int a)\n{{\n    return a + {i};\n}}\n"
                           for i in range(400))
        with open(os.path.join(repo, "big.c"), "w") as f:
            f.write("#define LIMIT 16\n" + filler +
                    "\nstatic const int lengths[4] = { 4, 8, 16, 32 };\n"
                    "int target(char *d, const char *s, int k)\n{\n"
                    "    memcpy(d, s, lengths[k]);\n    return 0;\n}\n")
        db = make_db()
        G = load_fixture_db(db, repo)
        from scanner.context import ContextBuilder, estimate_tokens
        ctx = ContextBuilder(db, G, repo).for_function(function_id(db, "target"), 3000)
        self.assertEqual(ctx.file_kind, "file skeleton")
        self.assertIn("#define LIMIT 16", ctx.file_text)
        self.assertIn("static const int lengths[4]", ctx.file_text)
        self.assertIn("TARGET FUNCTION, shown in full below", ctx.file_text)
        self.assertLessEqual(estimate_tokens(ctx.all_text()), 3000)

    def test_full_file_does_not_repeat_the_target_body(self):
        ctx = self.build("vp_parse_name", 12000)
        self.assertEqual(ctx.file_kind, "full file")
        self.assertIn("TARGET FUNCTION, shown in full below", ctx.file_text)
        from scanner.context import TARGET_MARKER  # noqa: F401  (exported)


class TestAnalysisFailures(unittest.TestCase):
    """What the analysis queue records when model calls go wrong."""

    def engine(self, server):
        from scanner.analyzer import AnalysisEngine
        from scanner.config import Config, TargetConfig
        from scanner.llm_client import LLMClient, LLMRouter
        from scanner.config import DebugConfig
        db = make_db()
        G = load_fixture_db(db)
        config = Config(target=TargetConfig(repo_root=str(FIXTURE)))
        config.llm = llm_config(server)
        config.passes.individual_analysis.lenses = ["memory_safety", "input_validation"]
        config.passes.individual_analysis.lens_gating = False
        config.analysis.inline_judge = False
        config.analysis.variant_analysis = False
        client = LLMClient(config.llm, debug=DebugConfig(dump_failures_only=False))
        client.backend.resolve_model()
        engine = AnalysisEngine(db, LLMRouter.single(client), G, config)
        return db, engine

    def test_a_failed_lens_is_not_recorded_as_a_clean_function(self):
        from tests.fake_llm import lens_of

        # Lenses run in order; every attempt of the first (memory_safety,
        # retries and minimal prompt included) gets garbage, the second
        # gets a clean answer.
        second_lens_started = []

        def reply(request):
            if lens_of(request) == "input_validation":
                second_lens_started.append(True)
            return '{"findings": []}' if second_lens_started else "not json, ever"

        with FakeLLMServer(reply) as server:
            db, engine = self.engine(server)
            fid = function_id(db, "vp_parse_name")
            with self.assertLogs("scanner.llm_client", level="ERROR"):
                asyncio.run(engine._analyze_function(fid))
        status, message = db.execute(
            "SELECT scan_status, error_message FROM functions WHERE id = ?", (fid,)).fetchone()
        self.assertEqual(status, "error")
        self.assertIn("memory_safety", message)

    def test_resume_runs_only_the_lens_that_failed(self):
        from scanner.db import reset_interrupted_work
        from tests.fake_llm import lens_of
        finding = ('{"findings": [{"cwe_id": "CWE-787", "severity": "HIGH", '
                   '"description": "overflow", "vulnerable_code": "memcpy", '
                   '"confidence": 0.9}]}')
        broken = {"on": True}

        def reply(request):
            if lens_of(request) == "input_validation" and broken["on"]:
                return "not json, ever"
            return finding if lens_of(request) == "memory_safety" else '{"findings": []}'

        with FakeLLMServer(reply) as server:
            db, engine = self.engine(server)
            fid = function_id(db, "vp_parse_name")
            with self.assertLogs("scanner.llm_client", level="ERROR"):
                asyncio.run(engine._analyze_function(fid))
            self.assertEqual(db.execute("SELECT scan_status FROM functions WHERE id = ?",
                                        (fid,)).fetchone()[0], "error")
            reset_interrupted_work(db)
            broken["on"] = False
            before = len(server.requests)
            asyncio.run(engine._analyze_function(fid))
            lenses = [lens_of(r) for r in server.requests[before:]]
        self.assertEqual(lenses, ["input_validation"])
        self.assertEqual(db.execute("SELECT scan_status FROM functions WHERE id = ?",
                                    (fid,)).fetchone()[0], "complete")
        # The first lens's finding survived the reset and was not duplicated.
        self.assertEqual(db.execute(
            "SELECT COUNT(*) FROM llm_findings WHERE function_id = ?", (fid,)).fetchone()[0], 1)
        self.assertEqual(db.execute(
            "SELECT COUNT(*) FROM function_lens_progress").fetchone()[0], 0)

    def test_an_unexpected_error_on_one_item_does_not_end_the_scan(self):
        with FakeLLMServer(lambda r: '{"findings": []}') as server:
            db, engine = self.engine(server)
            engine.load_queue(functions=True, groups=False)
            total = len(engine._queue)
            victim = engine._queue[-1][1]          # the first one to be taken
            original = engine._analyze_function

            async def flaky(func_id):
                if func_id == victim:
                    raise KeyError("scripted")
                return await original(func_id)
            engine._analyze_function = flaky
            with self.assertLogs("scanner.analyzer", level="ERROR"):
                stats = asyncio.run(engine.run())
        self.assertEqual(stats["functions_analyzed"], total - 1)
        self.assertEqual(db.execute(
            "SELECT scan_status FROM functions WHERE id = ?", (victim,)).fetchone()[0], "error")


# ═══════════════════════════════════════════════════════════════
# The judge
# ═══════════════════════════════════════════════════════════════

class TestJudge(unittest.TestCase):

    BODY = ("int f(const char *p, size_t n)\n{\n    char buf[16];\n"
            "    if (n > sizeof(buf))\n        return -1;\n"
            "    memcpy(buf, p, n);\n    return buf[0];\n}")

    def setUp(self):
        from scanner.config import Config, TargetConfig
        self.db = make_db()
        self.db.execute("INSERT INTO files (id, path, language, loc, content_hash) "
                        "VALUES (1, 'a.c', 'c', 50, 'h')")
        self.db.execute(
            "INSERT INTO functions (id, file_id, name, body, start_line, end_line, "
            "token_count) VALUES (1, 1, 'f', ?, 1, 8, 60)", (self.BODY,))
        self.config = Config(target=TargetConfig(repo_root="/tmp"))

    def add_finding(self, quote_verified, tier="unverified", origin="llm") -> int:
        cursor = self.db.execute(
            "INSERT INTO llm_findings (pass_number, lens, function_id, cwe, severity, "
            "confidence, description, evidence, quote_verified, evidence_tier, origin) "
            "VALUES (4, 'memory_safety', 1, 'CWE-120', 'HIGH', 85, 'overflow', "
            "'memcpy(buf, p, n);', ?, ?, ?)", (quote_verified, tier, origin))
        return cursor.lastrowid

    def judge(self, finding_id: int, reply: dict):
        from scanner.llm_client import LLMClient, LLMRouter
        from scanner.verifier import judge_finding
        with FakeLLMServer(lambda r: json.dumps(reply)) as server:
            self.config.llm = llm_config(server)
            client = LLMClient(self.config.llm)
            client.backend.resolve_model()
            verdict = asyncio.run(judge_finding(
                self.db, LLMRouter.single(client), self.config, None, finding_id))
            self.requests = list(server.requests)
        row = self.db.execute(
            "SELECT verification_status, evidence_tier, verification_reasoning, "
            "adjusted_severity, adjusted_confidence FROM llm_findings WHERE id = ?",
            (finding_id,)).fetchone()
        return verdict, row

    def test_one_unjudgeable_finding_does_not_stop_pass_7(self):
        from unittest import mock
        from scanner import verifier
        from scanner.llm_client import LLMClient, LLMRouter
        first, second = self.add_finding(1), self.add_finding(1)
        real = verifier.judge_finding

        async def judge(db, llm, config, ctx, finding_id):
            if finding_id == first:
                raise KeyError("scripted")
            return await real(db, llm, config, ctx, finding_id)

        reply = {"verdict": "CONFIRMED", "reasoning": "r"}
        with FakeLLMServer(lambda r: json.dumps(reply)) as server:
            self.config.llm = llm_config(server)
            client = LLMClient(self.config.llm)
            client.backend.resolve_model()
            with mock.patch.object(verifier, "judge_finding", judge), \
                    self.assertLogs("scanner.verifier", level="ERROR"):
                asyncio.run(verifier.run_pass_7(
                    self.db, LLMRouter.single(client), self.config))
        statuses = dict(self.db.execute("SELECT id, verification_status FROM llm_findings"))
        self.assertEqual(statuses, {first: None, second: "CONFIRMED"})

    def test_confirmed_raises_the_tier(self):
        verdict, row = self.judge(self.add_finding(1), {
            "verdict": "CONFIRMED", "reasoning": "no guard",
            "adjusted_severity": "CRITICAL", "adjusted_confidence": 0.9})
        self.assertEqual(verdict, "CONFIRMED")
        self.assertEqual(row["evidence_tier"], "judge_confirmed")
        self.assertEqual(row["adjusted_severity"], "CRITICAL")
        self.assertEqual(row["adjusted_confidence"], 90)

    def test_refutation_with_a_real_guard_stands(self):
        verdict, row = self.judge(self.add_finding(1), {
            "verdict": "FALSE_POSITIVE", "reasoning": "bounded",
            "refuting_code": "if (n > sizeof(buf))"})
        self.assertEqual(verdict, "FALSE_POSITIVE")
        self.assertEqual(row["evidence_tier"], "unverified")

    def test_refutation_with_an_invented_guard_is_thrown_out(self):
        verdict, row = self.judge(self.add_finding(1), {
            "verdict": "FALSE_POSITIVE", "reasoning": "bounded",
            "refuting_code": "if (n >= MAX_PACKET) return -EINVAL;"})
        self.assertEqual(verdict, "UNCERTAIN")
        self.assertIn("does not appear in the code", row["verification_reasoning"])

    def test_refutation_without_any_quote_is_thrown_out(self):
        verdict, _ = self.judge(self.add_finding(1), {
            "verdict": "LIKELY_FALSE", "reasoning": "seems fine", "refuting_code": ""})
        self.assertEqual(verdict, "UNCERTAIN")

    def test_unverified_finding_can_be_refuted_without_a_quote(self):
        """The finder cited nothing real, so the judge need not either."""
        verdict, _ = self.judge(self.add_finding(0), {
            "verdict": "FALSE_POSITIVE", "reasoning": "no such statement",
            "refuting_code": ""})
        self.assertEqual(verdict, "FALSE_POSITIVE")

    def test_garbage_verdict_becomes_uncertain_and_bad_reply_parse_error(self):
        verdict, _ = self.judge(self.add_finding(1), {"verdict": "maybe?"})
        self.assertEqual(verdict, "UNCERTAIN")
        # Valid JSON without a verdict is not an answer; the finding stays
        # reportable at its original severity and is retried on the next run.
        verdict, row = self.judge(self.add_finding(1), {"no_verdict": True})
        self.assertEqual(verdict, "PARSE_ERROR")
        self.assertEqual(row["adjusted_severity"], "HIGH")

    def test_execution_confirmed_findings_are_never_judged(self):
        finding = self.add_finding(1, tier="crash_reproduced")
        self.db.execute("UPDATE llm_findings SET verification_status = 'UNCERTAIN' "
                        "WHERE id = ?", (finding,))
        verdict, row = self.judge(finding, {"verdict": "FALSE_POSITIVE"})
        self.assertEqual(verdict, "UNCERTAIN")
        self.assertEqual(row["evidence_tier"], "crash_reproduced")
        self.assertEqual(self.requests, [])

    def test_a_crash_found_while_the_judge_thinks_is_not_overwritten(self):
        """The fuzzing lane raised the finding to the crash tier during the
        judge call; the late FALSE_POSITIVE must not be written over it."""
        from scanner.llm_client import LLMClient, LLMRouter
        from scanner.verifier import judge_finding
        finding = self.add_finding(1)
        reply = {"verdict": "FALSE_POSITIVE", "reasoning": "bounded",
                 "refuting_code": "if (n > sizeof(buf))"}
        with FakeLLMServer(lambda r: json.dumps(reply)) as server:
            self.config.llm = llm_config(server)
            client = LLMClient(self.config.llm)
            client.backend.resolve_model()
            real = client.analyze

            async def analyze(**kwargs):
                self.db.execute(
                    "UPDATE llm_findings SET evidence_tier = 'crash_reproduced' "
                    "WHERE id = ?", (finding,))
                return await real(**kwargs)
            client.analyze = analyze
            verdict = asyncio.run(judge_finding(
                self.db, LLMRouter.single(client), self.config, None, finding))
        status, tier = self.db.execute(
            "SELECT verification_status, evidence_tier FROM llm_findings "
            "WHERE id = ?", (finding,)).fetchone()
        self.assertEqual((status, tier), (None, "crash_reproduced"))
        self.assertIsNone(verdict)

    def test_judge_prompt_asks_for_refutation_with_the_blamed_code(self):
        self.judge(self.add_finding(1), {"verdict": "UNCERTAIN"})
        system = self.requests[0]["messages"][0]["content"]
        user = self.requests[0]["messages"][1]["content"]
        self.assertIn("TRY TO REFUTE", system)
        self.assertIn("memcpy(buf, p, n);", user)
        self.assertIn("if (n > sizeof(buf))", user)


# ═══════════════════════════════════════════════════════════════
# Reports
# ═══════════════════════════════════════════════════════════════

class TestReportOrdering(unittest.TestCase):

    def setUp(self):
        self.db = make_db()
        self.db.execute("INSERT INTO files (id, path, language, loc, content_hash) "
                        "VALUES (1, 'a.c', 'c', 50, 'h')")
        for fid, name in enumerate(("alpha", "beta", "gamma", "delta", "epsilon"), 1):
            self.db.execute(
                "INSERT INTO functions (id, file_id, name, body, start_line, end_line, "
                "token_count) VALUES (?, 1, ?, 'x', ?, ?, 30)",
                (fid, name, fid * 10, fid * 10 + 5))

    def add(self, function, severity, status, tier="unverified", origin="llm",
            cwe="CWE-787", crash_id=None, confidence=80) -> int:
        return self.db.execute(
            "INSERT INTO llm_findings (pass_number, lens, function_id, cwe, severity, "
            "confidence, description, verification_status, adjusted_severity, "
            "adjusted_confidence, evidence_tier, origin, crash_id) "
            "VALUES (4, 'memory_safety', ?, ?, ?, ?, 'desc', ?, ?, ?, ?, ?, ?)",
            (function, cwe, severity, confidence, status, severity, confidence,
             tier, origin, crash_id)).lastrowid

    def add_crash(self, crash_id: int, function: int) -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO fuzz_targets (id, kind, name, work_dir) "
            "VALUES (1, 'existing', 't', '/nonexistent')")
        self.db.execute(
            "INSERT INTO fuzz_crashes (id, target_id, stack_hash, bug_type, summary, "
            "frames, top_function, top_file, top_line, function_id, status, repro_runs, "
            "repro_successes, repro_command, reproducer_path) "
            "VALUES (?, 1, ?, 'heap-buffer-overflow', 'ASan: overflow', ?, 'beta', "
            "'a.c', 22, ?, 'reproduced', 3, 3, 'cd /w && ./fuzzer input', '/nonexistent')",
            (crash_id, f"hash{crash_id}",
             json.dumps([{"function": "beta", "file": "a.c", "line": 22,
                          "origin": "target"}]), function))

    def test_evidence_beats_severity(self):
        from scanner.reporter import fetch_report
        self.add(1, "CRITICAL", "UNCERTAIN")                               # unverified
        self.add(3, "CRITICAL", "CONFIRMED", tier="judge_confirmed")
        self.add_crash(1, 2)
        self.add(2, "MEDIUM", "CONFIRMED", tier="crash_reproduced",
                 origin="fuzz", crash_id=1)
        self.add(4, "LOW", None)                                           # not judged yet
        self.add(5, "CRITICAL", "FALSE_POSITIVE")                          # refuted
        entries = fetch_report(self.db)
        self.assertEqual(
            [(e["function_name"], e["evidence_tier"]) for e in entries],
            [("beta", "crash_reproduced"), ("gamma", "judge_confirmed"),
             ("alpha", "unverified"), ("delta", "unverified")])
        self.assertEqual(entries[0]["crash"]["repro_command"], "cd /w && ./fuzzer input")

    def test_execution_overrides_a_false_positive_verdict(self):
        from scanner.reporter import fetch_report
        self.add_crash(1, 2)
        self.add(2, "HIGH", "FALSE_POSITIVE", tier="crash_reproduced", crash_id=1)
        self.assertEqual(len(fetch_report(self.db)), 1)

    def test_one_root_cause_is_one_entry(self):
        from scanner.reporter import fetch_report
        self.add_crash(1, 2)
        self.add_crash(2, 2)
        fuzz = self.add(2, "HIGH", "CONFIRMED", tier="crash_reproduced",
                        origin="fuzz", crash_id=1, cwe="CWE-122")
        self.add(2, "HIGH", "CONFIRMED", tier="crash_reproduced", origin="fuzz",
                 crash_id=2, cwe="CWE-122")                 # same bug, other harness
        self.add(2, "CRITICAL", "UNCERTAIN", tier="crash_reproduced", crash_id=1,
                 cwe="CWE-787")                             # the LLM's prediction
        self.add(1, "HIGH", "CONFIRMED", tier="crash_reproduced", crash_id=1,
                 cwe="CWE-190")                             # caller-side finding it confirmed
        self.add(2, "LOW", "LIKELY_TRUE", tier="judge_confirmed", cwe="CWE-327")  # unrelated
        entries = fetch_report(self.db)
        self.assertEqual(len(entries), 2)
        crash_entry = entries[0]
        self.assertEqual(crash_entry["id"], fuzz)
        self.assertEqual(len(crash_entry["members"]), 4)
        self.assertEqual([c["id"] for c in crash_entry["other_crashes"]], [2])
        self.assertEqual(entries[1]["cwe"], "CWE-327")

    def test_sarif_and_json_and_html_documents(self):
        from scanner.reporter import (
            build_html, build_json, build_sarif, fetch_report, scan_overview)
        self.add_crash(1, 2)
        self.add(2, "HIGH", "CONFIRMED", tier="crash_reproduced", origin="fuzz", crash_id=1)
        self.add(3, "CRITICAL", "CONFIRMED", tier="judge_confirmed")
        entries = fetch_report(self.db)

        sarif = build_sarif(entries, "proj", "/src")
        results = sarif["runs"][0]["results"]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(results[0]["properties"]["evidence_tier"], "crash_reproduced")
        self.assertGreater(results[0]["rank"], results[1]["rank"])
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["region"],
                         {"startLine": 22})
        self.assertEqual(
            results[0]["stacks"][0]["frames"][0]["location"]["message"]["text"], "beta")
        self.assertIn("rootCause/v1", results[0]["partialFingerprints"])
        for rule in sarif["runs"][0]["tool"]["driver"]["rules"]:
            self.assertNotIn(None, rule.values())
        json.dumps(sarif)

        overview = scan_overview(self.db)
        document = build_json(entries, overview, [], "proj", final=False)
        self.assertEqual(document["report_kind"], "interim")
        self.assertEqual(document["summary"]["by_evidence_tier"]["crash_reproduced"], 1)
        self.assertEqual(document["findings"][0]["evidence_tier"], "crash_reproduced")
        json.dumps(document, default=str)

        html = build_html(entries, overview, [], "proj <b>", final=False)
        self.assertIn("Interim report", html)
        # Every entry has an anchor and a row in the index.
        self.assertIn('id="F1"', html)
        self.assertIn('href="#F2"', html)
        self.assertIn('id="search"', html)
        self.assertIn("proj &lt;b&gt;", html)
        self.assertLess(html.index("REPRODUCED CRASH"), html.index("Judge-confirmed (not executed) (1)"))
        self.assertIn("cd /w &amp;&amp; ./fuzzer input", html)
        self.assertIn("Scanned:", html)

    def test_sarif_locations_are_uri_references(self):
        import tempfile
        from scanner.reporter import build_sarif, fetch_report
        root = tempfile.mkdtemp(prefix="my repo ")
        os.makedirs(os.path.join(root, "src"))
        open(os.path.join(root, "src", "a b.c"), "w").close()
        copy = tempfile.mkdtemp(prefix="work")
        self.add_crash(1, 2)
        self.db.execute("UPDATE fuzz_crashes SET frames = ?", (json.dumps([
            {"function": "in_repo", "file": os.path.join(root, "src", "a b.c"),
             "line": 3, "origin": "target"},
            # A recipe build compiles a copy of the repository.
            {"function": "in_copy", "file": os.path.join(copy, "src", "src", "a b.c"),
             "line": 4, "origin": "target"},
            {"function": "harness", "file": os.path.join(copy, "harness.c"),
             "line": 5, "origin": "harness"},
            {"function": "libc", "file": "csu/../csu/libc-start.c", "line": 6,
             "origin": "runtime"},
        ]),))
        self.add(2, "HIGH", "CONFIRMED", tier="crash_reproduced", origin="fuzz", crash_id=1)
        self.db.execute("UPDATE files SET path = 'src/a b.c'")
        sarif = build_sarif(fetch_report(self.db), "proj", root)
        run = sarif["runs"][0]
        base = run["originalUriBaseIds"]["%SRCROOT%"]["uri"]
        self.assertTrue(base.startswith("file:///") and base.endswith("/"), base)
        self.assertNotIn(" ", base)
        result = run["results"][0]
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"],
                         {"uri": "src/a%20b.c", "uriBaseId": "%SRCROOT%"})
        frames = [fr["location"]["physicalLocation"]["artifactLocation"]
                  for fr in result["stacks"][0]["frames"]]
        self.assertEqual(frames[0], {"uri": "src/a%20b.c", "uriBaseId": "%SRCROOT%"})
        self.assertEqual(frames[1], {"uri": "src/a%20b.c", "uriBaseId": "%SRCROOT%"})
        self.assertTrue(frames[2]["uri"].startswith("file:///"))
        self.assertEqual(frames[3], {"uri": "csu/../csu/libc-start.c"})

    def test_report_lists_targets_that_did_not_build_and_partial_runs(self):
        from scanner.reporter import build_html, fetch_report, scan_overview
        self.db.execute(
            "INSERT INTO fuzz_targets (kind, name, status, work_dir, error_message) "
            "VALUES ('existing', 'repo_fuzz_x', 'build_failed', '/s/t/repo_fuzz_x', "
            "'cc ...\nfuzz_x.c:3:10: fatal error: config.h: No such file\n1 error generated.')")
        self.db.execute("INSERT INTO scan_runs (repo_root, status, notes) VALUES "
                        "('/src', 'partial', '40 functions not analysed (time budget)')")
        overview = scan_overview(self.db)
        html = build_html(fetch_report(self.db), overview, [], "p", final=True)
        self.assertIn("Fuzz targets that did not build (1)", html)
        self.assertIn("config.h: No such file", html)
        self.assertIn("/s/t/repo_fuzz_x/build.sh", html)
        self.assertIn("Partial scan: 40 functions not analysed (time budget)", html)
        self.assertIn("--resume", html)


# ═══════════════════════════════════════════════════════════════
# Fuzzing lane, model-free parts
# ═══════════════════════════════════════════════════════════════

ASAN_REPORT = """\
INFO: Seed: 1844906746
./fuzzer: Running 1 inputs 1 time(s) each.
=================================================================
==2==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x5030000001b0 at pc 0x560a1b5c6d18 bp 0x7ffe8e4c7620 sp 0x7ffe8e4c6de0
WRITE of size 33 at 0x5030000001b0 thread T0
    #0 0x560a1b5c6d17 in __asan_memcpy (/scratch/t/fuzzer+0xffd17) (BuildId: ca8d)
    #1 0x560a1b607575 in vp_parse_name /src/repo/src/vp_parse.c:13:5
    #2 0x560a1b607442 in LLVMFuzzerTestOneInput /scratch/t/harness.c:11:5
    #3 0x560a1b514ca4 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/scratch/t/fuzzer+0x4dca4) (BuildId: ca8d)
    #4 0x560a1b52e046 in main (/scratch/t/fuzzer+0x67046) (BuildId: ca8d)
    #5 0x7f4d2842a1c9 in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16

0x5030000001b0 is located 0 bytes after 32-byte region [0x503000000190,0x5030000001b0)
allocated by thread T0 here:
    #0 0x560a1b5c8dd3 in malloc (/scratch/t/fuzzer+0x101dd3) (BuildId: ca8d)
    #1 0x560a1b60754c in vp_parse_name /src/repo/src/vp_parse.c:9:18

SUMMARY: AddressSanitizer: heap-buffer-overflow (/scratch/t/fuzzer+0xffd17) (BuildId: ca8d) in __asan_memcpy
==2==ABORTING
"""

UBSAN_REPORT = """\
./fuzzer: Running 1 inputs 1 time(s) each.
/src/repo/src/vp_parse.c:39:5: runtime error: index 8 out of bounds for type 'char[8]'
    #0 0x56386a281b59 in vp_parse_tag /src/repo/src/vp_parse.c:39:14
    #1 0x56386a281442 in LLVMFuzzerTestOneInput /scratch/t/harness.c:11:5
    #2 0x56386a18eca4 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/scratch/t/fuzzer+0x4dca4) (BuildId: 454a)

SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /src/repo/src/vp_parse.c:39:5
"""

HARNESS_FAULT_REPORT = """\
==2==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffc at pc 0x55 bp 0x7f sp 0x7f
WRITE of size 52 at 0x7ffc thread T0
    #0 0x560a1b5c6d17 in __asan_memcpy (/scratch/t/fuzzer+0xffd17) (BuildId: ca8d)
    #1 0x560a1b607442 in LLVMFuzzerTestOneInput /scratch/t/harness.c:12:5
    #2 0x560a1b514ca4 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/scratch/t/fuzzer+0x4dca4) (BuildId: ca8d)

SUMMARY: AddressSanitizer: stack-buffer-overflow (/scratch/t/fuzzer+0xffd17) in __asan_memcpy
"""


class TestSanitizerParsing(unittest.TestCase):

    def parse(self, text: str, exit_code: int = 1,
              harness: str = "/scratch/t/harness.c"):
        from scanner.fuzz.sanitizer import classify_frames, parse_report
        report = parse_report(text, exit_code)
        classify_frames(report, ["/src/repo"], [harness])
        return report

    def test_asan_report(self):
        from scanner.fuzz.sanitizer import classify, describe, rule_triage
        report = self.parse(ASAN_REPORT)
        self.assertTrue(report.crashed)
        self.assertEqual(report.tool, "AddressSanitizer")
        self.assertEqual(report.bug_type, "heap-buffer-overflow")
        self.assertEqual(report.access, "WRITE")
        top = report.top_target_frame()
        self.assertEqual((top.function, top.line), ("vp_parse_name", 13))
        self.assertEqual([f.origin for f in report.frames[:3]],
                         ["runtime", "target", "harness"])
        self.assertEqual(classify(report), ("CWE-122", "CRITICAL"))
        self.assertIn("vp_parse_name() at vp_parse.c:13", describe(report))
        self.assertIsNone(rule_triage(report))       # needs a harness review

    def test_sandbox_file_size_limit_and_exit_are_not_memory_faults(self):
        # openssh-portable's sftp-server harness truncated a file past the
        # sandbox's RLIMIT_FSIZE; the report said "libFuzzer reported file"
        # and put it at the top tier, through the project's own harness.
        from scanner.fuzz.sanitizer import (
            NON_FAULT_BUG_TYPES, RESOURCE_BUG_TYPES, parse_report)
        report = parse_report(
            "==2== ERROR: libFuzzer: file size exceeded\n"
            "==2== ERROR: libFuzzer: fuzz target exited\n"
            "    #7 0x7fd2 in truncate64 misc/truncate64.c:29:10\n"
            "    #8 0x557e in process_setstat /src/repo/sftp-server.c:1030:7\n")
        self.assertEqual(report.bug_type, "file-size-exceeded")
        self.assertIn(report.bug_type, RESOURCE_BUG_TYPES)
        exited = parse_report("==2== ERROR: libFuzzer: fuzz target exited\n"
                              "    #4 0x7f in exit stdlib/exit.c:138:3\n")
        self.assertEqual(exited.bug_type, "unexpected-exit")
        self.assertIn(exited.bug_type, NON_FAULT_BUG_TYPES)

    def test_ubsan_report(self):
        from scanner.fuzz.sanitizer import classify
        report = self.parse(UBSAN_REPORT)
        self.assertEqual(report.tool, "UndefinedBehaviorSanitizer")
        self.assertEqual(report.bug_type, "index-out-of-bounds")
        self.assertEqual(report.top_target_frame().function, "vp_parse_tag")
        cwe, severity = classify(report)
        self.assertTrue(cwe.startswith("CWE-"))
        self.assertIn(severity, ("CRITICAL", "HIGH", "MEDIUM"))

    def test_recoverable_ubsan_output_with_exit_zero_is_not_a_crash(self):
        report = self.parse(UBSAN_REPORT, exit_code=0)
        self.assertFalse(report.crashed)

    def test_clean_run_is_not_a_crash(self):
        report = self.parse("INFO: Seed: 1\nExecuted input in 0 ms\n", exit_code=0)
        self.assertFalse(report.crashed)

    def test_stack_hash_ignores_addresses_and_line_numbers(self):
        from scanner.fuzz.sanitizer import stack_hash
        first = stack_hash(self.parse(ASAN_REPORT))
        shifted = ASAN_REPORT.replace("0x560a1b", "0x7fffaa").replace(
            "vp_parse.c:13:5", "vp_parse.c:14:9")
        self.assertEqual(first, stack_hash(self.parse(shifted)))
        other = ASAN_REPORT.replace("vp_parse_name", "vp_parse_label")
        self.assertNotEqual(first, stack_hash(self.parse(other)))

    def test_stack_hash_does_not_depend_on_the_harness_that_reached_the_bug(self):
        from scanner.fuzz.sanitizer import stack_hash
        first = stack_hash(self.parse(ASAN_REPORT))
        project_harness = ASAN_REPORT.replace(
            "/scratch/t/harness.c", "/src/repo/fuzz/vp_fuzz_message.c")
        self.assertEqual(first, stack_hash(self.parse(
            project_harness, harness="/src/repo/fuzz/vp_fuzz_message.c")))

    def test_fault_in_harness_is_recognised_without_a_model(self):
        from scanner.fuzz.sanitizer import rule_triage
        verdict, rule, _ = rule_triage(self.parse(HARNESS_FAULT_REPORT))
        self.assertEqual(verdict, "harness_bug")
        self.assertIn(rule, ("no_target_frame", "fault_in_harness"))

    def test_bug_types_that_are_not_memory_corruption(self):
        from scanner.fuzz.sanitizer import NON_FAULT_BUG_TYPES, classify
        oom = ASAN_REPORT.replace(
            "heap-buffer-overflow on address 0x5030000001b0 at pc",
            "out of memory: allocator is trying to allocate 0x10000000000 bytes at pc")
        report = self.parse(oom)
        self.assertEqual(report.bug_type, "out-of-memory")
        self.assertIn(report.bug_type, NON_FAULT_BUG_TYPES)
        # UBSan pointer arithmetic is not an array index overflow.
        for message, kind in (
                ("pointer index expression with base 0x000000000010 overflowed",
                 "pointer-overflow"),
                ("applying non-zero offset 8 to null pointer", "pointer-overflow"),
                ("index 8 out of bounds for type 'char[8]'", "index-out-of-bounds"),
                ("member access within null pointer of type 'struct s'",
                 "null-pointer-use")):
            report = self.parse(UBSAN_REPORT.replace(
                "index 8 out of bounds for type 'char[8]'", message))
            self.assertEqual(report.bug_type, kind, message)
        self.assertEqual(classify(self.parse(UBSAN_REPORT))[0], "CWE-129")

    def test_unattributable_frames_above_the_harness_prove_nothing(self):
        """A target frame with a relative debug path (a project build) is
        "unknown", not absent: the crash must not be blamed on the harness."""
        from scanner.fuzz.sanitizer import rule_triage
        relative = ASAN_REPORT.replace("/src/repo/src/vp_parse.c", "src/vp_parse.c")
        report = self.parse(relative)
        self.assertEqual(report.frames[1].origin, "unknown")
        self.assertIsNone(rule_triage(report))

    def test_unsymbolized_stack_proves_nothing(self):
        from scanner.fuzz.sanitizer import rule_triage
        raw = ("==2==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n"
               "    #0 0x55 (/scratch/t/fuzzer+0x1234)\n    #1 0x56 (/scratch/t/fuzzer+0x2345)\n"
               "SUMMARY: AddressSanitizer: SEGV (/scratch/t/fuzzer+0x1234)\n")
        report = self.parse(raw)
        self.assertTrue(report.crashed)
        self.assertIsNone(report.top_target_frame())
        self.assertIsNone(rule_triage(report))


class TestHarnessHelpers(unittest.TestCase):

    def test_parse_two_block_reply(self):
        from scanner.fuzz.harness import parse_harness_response
        reply = (
            "Here you go.\n```c\n#include <stdint.h>\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { return 0; }\n```\n"
            '```json\n{"language": "c", "extra_sources": ["src/a.c"], '
            '"seeds": ["VP\\\\x01", "hex:5650"], "dictionary": ["hex:cafe"], '
            '"notes": "n"}\n```')
        proposal = parse_harness_response(reply)
        self.assertIn("LLVMFuzzerTestOneInput", proposal.source)
        self.assertEqual(proposal.extra_sources, ["src/a.c"])
        self.assertEqual(proposal.seeds, [b"VP\x01", b"VP"])
        self.assertEqual(proposal.dictionary, [b"\xca\xfe"])

    def test_reply_without_a_harness_is_rejected(self):
        from scanner.fuzz.harness import parse_harness_response
        self.assertIsNone(parse_harness_response("I cannot write this harness."))
        self.assertIsNone(parse_harness_response("```c\nint helper(void);\n```"))

    def test_cpp_harness_without_metadata(self):
        from scanner.fuzz.harness import parse_harness_response
        proposal = parse_harness_response(
            '```cpp\nextern "C" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)'
            " { return 0; }\n```", default_language="c")
        self.assertEqual(proposal.language, "cpp")
        self.assertEqual(proposal.seeds, [])

    def test_dictionary_harvest_and_roundtrip(self):
        from scanner.fuzz.harness import (
            harvest_dictionary, read_dictionary_files, write_dictionary)
        tokens = harvest_dictionary(
            'if (memcmp(p, "RIFF", 4) == 0 && magic == 0xCAFEBABE) { }')
        self.assertIn(b"RIFF", tokens)
        self.assertIn(b"\xca\xfe\xba\xbe", tokens)
        path = tempfile.NamedTemporaryFile(suffix=".dict", delete=False).name
        self.addCleanup(os.unlink, path)
        write_dictionary(path, [b"RIFF", b"\x00\xff", b"RIFF"])
        self.assertEqual(read_dictionary_files([path]), [b"RIFF", b"\x00\xff"])

    def test_model_listed_sources_outside_the_project_are_not_compiled(self):
        from scanner.config import FuzzingConfig, FuzzSandboxConfig
        from scanner.fuzz.build import BuildResult, Builder
        from scanner.fuzz.sandbox import Sandbox
        work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, work, True)
        harness = os.path.join(work, "harness.c")
        with open(harness, "w") as f:
            f.write("int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n)"
                    "{ return 0; }\n")
        builder = Builder(FuzzingConfig(), Sandbox(FuzzSandboxConfig()), str(FIXTURE), make_db())
        compiled = []

        async def fake_run_build(work_dir, harness_path, language, sources, include_dirs):
            compiled.extend(sources)
            return BuildResult(True)
        builder._run_build = fake_run_build
        outside = os.path.join(work, "outside.c")
        open(outside, "w").close()
        asyncio.run(builder.build(
            work, harness, "c",
            ["src/vp_parse.c", outside, "../vulnparse/src/vp_util.c", "../../../etc/hostname"]))
        self.assertEqual(compiled, ["src/vp_parse.c", "../vulnparse/src/vp_util.c"])

    def test_closure_resolves_cpp_symbols_in_their_own_scope(self):
        """i2pd: thirty i18n/*.cpp files define GetLocale() (one per
        namespace) and many classes have a Send(); the linker names the
        scope, and the file defining that scope is the one to add."""
        from scanner.config import FilteringConfig, FuzzingConfig, FuzzSandboxConfig
        from scanner.extractor import run_extraction
        from scanner.fuzz.build import Builder
        from scanner.fuzz.sandbox import Sandbox
        from scanner.inventory import run_inventory
        repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo, True)
        files = {
            "i18n/Afrikaans.cpp": "namespace i2p { namespace i18n { namespace afrikaans {\n"
                                  "int GetLocale() { return 1; }\n} } }\n",
            "i18n/Turkmen.cpp": "namespace i2p { namespace i18n { namespace turkmen {\n"
                                "int GetLocale() { return 2; }\n} } }\n",
            "client/Tunnel.cpp": "#include \"Tunnel.h\"\n"
                                 "int Tunnel::Send(const char *b, int n) { return n; }\n",
            "core/Streaming.cpp": "#include \"Streaming.h\"\nnamespace i2p { namespace stream {\n"
                                  "int Stream::Send(const unsigned char *b, unsigned long n)\n"
                                  "{ return (int)n; }\n} }\n",
        }
        for name, text in files.items():
            os.makedirs(os.path.join(repo, os.path.dirname(name)), exist_ok=True)
            with open(os.path.join(repo, name), "w") as f:
                f.write(text)
        db = make_db()
        run_inventory(repo, db, FilteringConfig(), ["c", "cpp"])
        run_extraction(repo, db, parallel=1)
        builder = Builder(FuzzingConfig(), Sandbox(FuzzSandboxConfig()), repo, db)
        have = ["client/Other.cpp"]
        self.assertEqual(builder._source_defining(
            "i2p::i18n::turkmen::GetLocale()", have, set()), "i18n/Turkmen.cpp")
        self.assertEqual(builder._source_defining(
            "i2p::stream::Stream::Send(unsigned char const*, unsigned long)",
            have, set()), "core/Streaming.cpp")
        # The vtable of a class lives with its out-of-line methods.
        self.assertEqual(builder._source_defining(
            "vtable for i2p::stream::Stream", have, set()), "core/Streaming.cpp")
        # Unqualified C symbols resolve as before.
        self.assertIsNotNone(builder._source_defining("GetLocale", have, set()))

    def test_existing_harness_and_its_corpus_are_discovered(self):
        from scanner.fuzz.harness import discover_existing_harnesses, find_repo_samples
        found = discover_existing_harnesses(str(FIXTURE))
        self.assertEqual([h.path for h in found], ["fuzz/vp_fuzz_message.c"])
        self.assertTrue(found[0].seed_dirs[0].endswith("vp_fuzz_message_seed_corpus"))
        self.assertTrue(any(p.endswith("hello.vp") for p in find_repo_samples(str(FIXTURE))))

    def test_a_driver_that_calls_the_entry_point_is_not_a_harness(self):
        # c-ares ships test/ares-fuzz.c, an AFL-style main() that declares
        # LLVMFuzzerTestOneInput and calls it; it was planned as a fuzz
        # target (and could never link against libFuzzer's main). Its
        # corpora are test/fuzzinput and test/fuzznames.
        from scanner.fuzz.harness import discover_existing_harnesses, find_repo_samples
        repo = tempfile.mkdtemp(prefix="vulnscan-harness-")
        self.addCleanup(shutil.rmtree, repo, True)
        os.makedirs(os.path.join(repo, "test", "fuzzinput"))
        with open(os.path.join(repo, "test", "fuzzinput", "0001"), "wb") as f:
            f.write(b"\x12\x34")
        with open(os.path.join(repo, "test", "fuzz.c"), "w") as f:
            f.write("int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n);\n"
                    "int LLVMFuzzerTestOneInput(const unsigned char *d,\n"
                    "                           unsigned long n)\n{\n  return 0;\n}\n")
        with open(os.path.join(repo, "test", "driver.c"), "w") as f:
            f.write("int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n);\n"
                    "int main(void) { return LLVMFuzzerTestOneInput(0, 0); }\n")
        found = discover_existing_harnesses(repo)
        self.assertEqual([h.path for h in found], ["test/fuzz.c"])
        self.assertEqual([os.path.relpath(p, repo) for p in find_repo_samples(repo)],
                         ["test/fuzzinput/0001"])

    def test_candidates_are_buffer_taking_parsers(self):
        from scanner.fuzz.harness import pick_candidates
        db = make_db()
        load_fixture_db(db)
        names = [db.execute("SELECT name FROM functions WHERE id = ?", (fid,)).fetchone()[0]
                 for fid, _ in pick_candidates(db, limit=10, per_file=10)]
        self.assertIn("vp_parse_message", names)
        self.assertIn("vp_parse_name", names)
        self.assertNotIn("main", names)
        self.assertNotIn("vp_msg_free", names)
        self.assertEqual(len(pick_candidates(db, limit=10, per_file=1)),
                         len({p for p in ("src/vp_parse.c", "src/vp_util.c")}))


    def test_candidates_must_be_drivable_from_bytes(self):
        # openssh-portable: sftp_upload ("load"), process_sign_request2
        # (SocketEntry *) and the key-blob parser its own pubkey_fuzz
        # already calls were picked over cert_parse(struct sshbuf *).
        from scanner.fuzz.harness import pick_candidates
        db = make_db()
        db.execute("INSERT INTO files (id, path, language, content_hash) "
                   "VALUES (1, 'k.c', 'c', 'h')")
        for fid, name, params in (
                (1, "cert_parse", "(struct sshbuf *b, struct sshkey *key)"),
                (2, "process_sign_request2", "(SocketEntry *e)"),
                (3, "sftp_upload", "(struct sftp_conn *c, const char *path)"),
                (4, "sshkey_from_blob", "(const u_char *blob, size_t len)"),
                (5, "parse_line", "(const char *line)")):
            db.execute("INSERT INTO functions (id, file_id, name, params, body, "
                       "start_line, end_line, token_count, priority) "
                       "VALUES (?, 1, ?, ?, '', 1, 2, 100, 50)", (fid, name, params))
        chosen = {db.execute("SELECT name FROM functions WHERE id = ?",
                             (fid,)).fetchone()[0]
                  for fid, _ in pick_candidates(db, limit=10, per_file=10,
                                                covered={"sshkey_from_blob"})}
        self.assertEqual(chosen, {"cert_parse", "parse_line"})


class TestFuzzRunnerIsolation(unittest.TestCase):
    """Where a fuzz target runs and what it may write."""

    def test_target_runs_in_its_own_directory(self):
        # The sftp-server harness creates, renames and deletes files with
        # fuzzed names relative to its cwd: 4841 files appeared next to
        # the fuzzer binary, which it could equally have renamed away.
        from scanner.config import FuzzingConfig
        from scanner.fuzz.runner import FuzzRunner
        from scanner.fuzz.sandbox import RunResult
        calls = []

        class Recorder:
            def make_writable_dir(self, path):
                os.makedirs(path, exist_ok=True)

            async def run(self, argv, *, cwd, rw_paths=(), **kwargs):
                calls.append((argv, cwd, rw_paths))
                return RunResult(0, "#10 DONE cov: 1 ft: 1\n", False, 1.0)

        work = tempfile.mkdtemp(prefix="vulnscan-runner-")
        self.addCleanup(shutil.rmtree, work, True)
        runner = FuzzRunner(FuzzingConfig(), Recorder(), {})
        asyncio.run(runner.run_slice(work, 5))
        asyncio.run(runner.run_input(work, os.path.join(work, "artifacts", "crash-1")))
        asyncio.run(runner.minimize(work, __file__, os.path.join(work, "c", "input.min")))
        for argv, cwd, rw_paths in calls:
            self.assertEqual(argv[0], os.path.join(work, "fuzzer"))
            self.assertNotEqual(os.path.realpath(cwd), os.path.realpath(work))
            self.assertTrue(cwd.startswith(work))
            self.assertNotIn(work, rw_paths)
        self.assertEqual(set(calls[0][2]), {os.path.join(work, "corpus"),
                                            os.path.join(work, "artifacts")})
        self.assertIn(f"-artifact_prefix={work}/artifacts/", calls[0][0])


class TestSandbox(unittest.TestCase):
    """Runs real (harmless) commands through the sandbox."""

    def setUp(self):
        from scanner.config import FuzzSandboxConfig
        from scanner.fuzz.sandbox import Sandbox
        self.config = FuzzSandboxConfig(max_file_size_mb=1)
        self.sandbox = Sandbox.detect(self.config)
        if self.sandbox.unusable_reason:
            self.skipTest(f"sandbox unusable here: {self.sandbox.unusable_reason}")
        self.dir = tempfile.mkdtemp(prefix="vulnscan-sbx-")
        os.chmod(self.dir, 0o755)
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.work = os.path.join(self.dir, "work")
        self.sandbox.make_writable_dir(self.work)

    def run_in_sandbox(self, argv, **kwargs):
        kwargs.setdefault("timeout", 30)
        return asyncio.run(self.sandbox.run(argv, cwd=self.work, **kwargs))

    def test_never_root(self):
        result = self.run_in_sandbox(["id", "-u"])
        self.assertTrue(result.ok, result.output)
        self.assertNotEqual(result.output.strip().splitlines()[-1], "0")

    def test_timeout_kills_the_whole_process_group(self):
        result = self.run_in_sandbox(
            ["sh", "-c", "sleep 6173 & sleep 6174"], timeout=1)
        self.assertTrue(result.timed_out)
        self.assertLess(result.duration, 15)
        # The backgrounded child is gone too, not just the shell (SIGKILL
        # to a PID namespace completes asynchronously: allow a moment).
        import time

        def survivors():
            found = []
            for pid in filter(str.isdigit, os.listdir("/proc")):
                try:
                    with open(f"/proc/{pid}/cmdline", "rb") as f:
                        if b"6173" in f.read():
                            found.append(pid)
                except OSError:
                    pass
            return found
        deadline = time.monotonic() + 5
        while survivors() and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual(survivors(), [])

    def test_process_limit_is_a_budget_not_a_cap_on_the_whole_user(self):
        """RLIMIT_NPROC counts all of a user's tasks: the configured limit
        must not stop a job from forking just because the user already
        runs many processes (a desktop session, other fuzz jobs)."""
        import subprocess
        sleepers = []
        if self.sandbox.drop_uid is not None:
            # Give the sandbox user some processes of its own first.
            for _ in range(4):
                sleepers.append(subprocess.Popen(
                    ["setpriv", f"--reuid={self.sandbox.drop_uid}",
                     f"--regid={self.sandbox.drop_gid}", "--clear-groups",
                     "sleep", "30"]))
            import time
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not all(
                    os.stat(f"/proc/{p.pid}").st_uid == self.sandbox.drop_uid
                    for p in sleepers):
                time.sleep(0.05)
        try:
            self.sandbox.config.max_processes = 3
            result = self.run_in_sandbox(
                ["sh", "-c", "(true) & wait; echo forked-ok"])
        finally:
            for p in sleepers:
                p.kill()
                p.wait()
        self.assertIn("forked-ok", result.output)

    def test_file_size_limit(self):
        self.run_in_sandbox(
            ["sh", "-c", "dd if=/dev/zero of=big bs=1M count=8 2>&1; ls -l big"])
        size = os.path.getsize(os.path.join(self.work, "big"))
        self.assertLessEqual(size, 1024 * 1024)

    def test_environment_is_minimal(self):
        os.environ["SCANNER_TEST_SECRET"] = "do-not-leak"
        self.addCleanup(os.environ.pop, "SCANNER_TEST_SECRET", None)
        result = self.run_in_sandbox(["env"])
        self.assertNotIn("do-not-leak", result.output)
        self.assertNotIn("PROXY", result.output.upper())

    def test_writes_outside_the_work_dir_are_refused_when_isolated(self):
        if "read-only" not in self.sandbox.describe():
            self.skipTest("no filesystem isolation on this host (bubblewrap missing)")
        outside = os.path.join(self.dir, "outside")
        os.makedirs(outside)
        os.chmod(outside, 0o777)
        result = self.run_in_sandbox(
            ["sh", "-c", f"echo x > {outside}/escaped; echo x > inside"])
        self.assertFalse(os.path.exists(os.path.join(outside, "escaped")), result.output)
        self.assertTrue(os.path.exists(os.path.join(self.work, "inside")))

    def test_targets_get_a_private_writable_tmp(self):
        """Harnesses write scratch files to a hard-coded /tmp (openssh's
        sshconfig_fuzz uses mkstemp("/tmp/...")): a run with private_tmp
        can, without touching the host's /tmp, and still reads what it
        needs from under /tmp."""
        if "read-only" not in self.sandbox.describe():
            self.skipTest("no filesystem isolation on this host (bubblewrap missing)")
        readable = os.path.join(self.dir, "readable")
        os.makedirs(readable)
        with open(os.path.join(readable, "data"), "w") as f:
            f.write("seen\n")
        os.chmod(os.path.join(readable, "data"), 0o644)
        self.sandbox.read_paths = [readable]
        name = f"/tmp/vulnscan-private-{os.getpid()}"
        self.addCleanup(lambda: os.path.exists(name) and os.remove(name))
        script = (f"echo x > {name} && cat {name} && cat {readable}/data "
                  f"&& echo y > inside")
        result = self.run_in_sandbox(["sh", "-c", script], private_tmp=True)
        self.assertTrue(result.ok, result.output)
        self.assertIn("seen", result.output)
        self.assertFalse(os.path.exists(name))
        self.assertTrue(os.path.exists(os.path.join(self.work, "inside")))
        # Without it, /tmp stays read-only as before.
        result = self.run_in_sandbox(["sh", "-c", f"echo x > {name}"])
        self.assertFalse(result.ok)

    def test_no_network_when_isolated(self):
        if "network: isolated" not in self.sandbox.describe():
            self.skipTest("no network isolation on this host")
        # /sys is the host's (read-only) view, so ask the network namespace
        # itself: only loopback exists, and the host's loopback is unreachable.
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        probe = (
            "import socket\n"
            "s = socket.socket(); s.settimeout(3)\n"
            "try:\n"
            f"    s.connect(('127.0.0.1', {listener.getsockname()[1]})); print('CONNECTED')\n"
            "except OSError as e:\n"
            "    print('BLOCKED', e)\n")
        result = self.run_in_sandbox([sys.executable, "-c", probe])
        self.assertIn("BLOCKED", result.output)
        self.assertNotIn("CONNECTED", result.output)
        result = self.run_in_sandbox(["cat", "/proc/net/dev"])
        interfaces = [line.split(":")[0].strip()
                      for line in result.output.splitlines() if ":" in line]
        self.assertEqual(interfaces, ["lo"], result.output)


class TestUnshareOnlySandbox(unittest.TestCase):
    """The path taken on hosts without bubblewrap, forced here."""

    def test_unshare_path_isolates_network_and_never_runs_as_root(self):
        import pwd
        import subprocess
        from scanner.config import FuzzSandboxConfig
        from scanner.fuzz.sandbox import Sandbox
        flags = ["-n"] if os.geteuid() == 0 else ["-r", "-n"]
        if not shutil.which("unshare") or subprocess.run(
                ["unshare", *flags, "true"], capture_output=True).returncode:
            self.skipTest("unshare -n does not work here")
        sandbox = Sandbox(config=FuzzSandboxConfig(), network="unshare", filesystem="none")
        if os.geteuid() == 0:
            entry = pwd.getpwnam("nobody")
            sandbox.drop_uid, sandbox.drop_gid, sandbox.drop_user = \
                entry.pw_uid, entry.pw_gid, "nobody"
        directory = tempfile.mkdtemp(prefix="vulnscan-unshare-")
        os.chmod(directory, 0o755)
        self.addCleanup(shutil.rmtree, directory, True)
        work = os.path.join(directory, "work")
        sandbox.make_writable_dir(work)
        self.assertEqual(sandbox.wrap(["true"], cwd=work)[0], "unshare")
        result = asyncio.run(sandbox.run(
            ["sh", "-c", "id -u; echo x > inside; cat /proc/net/dev"],
            cwd=work, timeout=30))
        self.assertTrue(result.ok, result.output)
        lines = result.output.strip().splitlines()
        if os.geteuid() == 0:
            self.assertNotEqual(lines[0], "0")
        interfaces = [ln.split(":")[0].strip() for ln in lines if ":" in ln]
        self.assertEqual(interfaces, ["lo"], result.output)
        self.assertTrue(os.path.exists(os.path.join(work, "inside")))


class TestRecipeFingerprint(unittest.TestCase):

    def test_changing_the_compiler_reruns_the_recipe(self):
        from scanner.config import FuzzingConfig, FuzzSandboxConfig
        from scanner.fuzz.build import Builder
        from scanner.fuzz.sandbox import Sandbox
        sandbox = Sandbox.detect(FuzzSandboxConfig())
        if sandbox.unusable_reason:
            self.skipTest(sandbox.unusable_reason)
        scratch = tempfile.mkdtemp(prefix="vulnscan-recipe-")
        os.chmod(scratch, 0o755)
        self.addCleanup(shutil.rmtree, scratch, True)
        config = FuzzingConfig()
        config.build.mode = "recipe"
        config.build.setup_commands = ["echo $CC > used-compiler"]

        def prepare(cc):
            config.build.cc = cc
            builder = Builder(config, sandbox, str(FIXTURE), make_db())
            self.assertTrue(asyncio.run(builder.prepare(scratch)), builder.prepare_error)
            with open(os.path.join(scratch, "build-tree", "used-compiler")) as f:
                return f.read().strip()
        self.assertEqual(prepare("clang"), shutil.which("clang"))
        # Objects built by another compiler would not link: rebuild.
        self.assertEqual(prepare("gcc"), shutil.which("gcc"))


class TestCrashDeduplication(unittest.TestCase):
    """The lane's crash bookkeeping, with a scripted runner (no compiler)."""

    def setUp(self):
        from scanner.config import Config, FuzzSandboxConfig, TargetConfig
        from scanner.fuzz.lane import FuzzLane
        from scanner.fuzz.sandbox import Sandbox
        from scanner.fuzz.sanitizer import parse_report
        from scanner.fuzz.toolchain import FuzzCapabilities
        import networkx as nx

        sandbox = Sandbox.detect(FuzzSandboxConfig())
        if sandbox.unusable_reason:
            self.skipTest(f"sandbox unusable here: {sandbox.unusable_reason}")
        self.dir = tempfile.mkdtemp(prefix="vulnscan-dedup-")
        os.chmod(self.dir, 0o755)
        self.addCleanup(shutil.rmtree, self.dir, True)
        # The lane announces reproduced crashes loudly; not on the test console.
        lane_logger = logging.getLogger("scanner.fuzz.lane")
        quiet = logging.NullHandler()
        lane_logger.addHandler(quiet)
        lane_logger.propagate = False
        self.addCleanup(setattr, lane_logger, "propagate", True)
        self.addCleanup(lane_logger.removeHandler, quiet)

        config = Config(target=TargetConfig(repo_root=str(FIXTURE)))
        config.fuzzing.scratch_dir = os.path.join(self.dir, "fuzz")
        config.fuzzing.repro_runs = 2
        self.db = make_db()
        caps = FuzzCapabilities(enabled=True, sandbox=sandbox, cc="clang", cxx="clang++")
        self.lane = FuzzLane(config, self.db, nx.DiGraph(), caps, llm=None)

        self.inputs = {}
        for name in ("first", "second"):
            work = os.path.join(self.dir, name)
            os.makedirs(work)
            cursor = self.db.execute(
                "INSERT INTO fuzz_targets (kind, name, language, status, work_dir) "
                "VALUES ('generated', ?, 'c', 'ready', ?)", (name, work))
            path = os.path.join(work, "crash-input")
            with open(path, "wb") as f:
                f.write(b"AAAA")
            self.inputs[cursor.lastrowid] = path

        lane = self.lane

        class ScriptedRunner:
            env = {"ASAN_OPTIONS": "x=1"}
            calls = 0
            fail_minimize = False

            async def run_input(self, work_dir, input_path):
                type(self).calls += 1
                await asyncio.sleep(0.01)       # let the other job interleave
                return None, parse_report(
                    ASAN_REPORT.replace("/src/repo", lane.repo_root), 1)

            async def minimize(self, work_dir, source, destination):
                await asyncio.sleep(0.01)
                if type(self).fail_minimize:
                    raise RuntimeError("scripted failure")
                return False

        self.runner = ScriptedRunner
        self.lane.runner = ScriptedRunner()

    def crashes(self):
        return self.db.execute(
            "SELECT status, duplicate_count FROM fuzz_crashes").fetchall()

    def test_two_targets_reaching_the_same_stack_at_once_store_one_crash(self):
        async def both():
            return await asyncio.gather(*(
                self.lane._process_crash_input(target_id, path, origin="fuzz")
                for target_id, path in self.inputs.items()))

        results = asyncio.run(both())
        self.assertEqual(sum(r is not None for r in results), 1, results)
        self.assertEqual(len(self.crashes()), 1)
        self.assertEqual(self.lane.stats["crashes_duplicate"], 1)
        self.assertEqual(self.lane._stacks_in_flight, set())
        # Reported as an executed check: no model reviewed the harness.
        finding = self.db.execute(
            "SELECT evidence_tier, crash_id FROM llm_findings").fetchall()
        self.assertEqual(len(finding), 1)
        self.assertEqual(finding[0]["evidence_tier"], "executed_check")

    def test_crash_bound_target_keeps_running_while_it_finds_new_crashes(self):
        from scanner.fuzz.runner import SliceResult
        target_id, path = next(iter(self.inputs.items()))
        work = os.path.dirname(path)
        with open(os.path.join(work, "fuzzer"), "w") as f:
            f.write("placeholder: the scripted runner never executes it")

        def crash_bound_slice():
            artifact = os.path.join(work, "artifacts-crash")
            with open(artifact, "wb") as f:
                f.write(b"BBBB")

            async def run_slice(work_dir, seconds, **kwargs):
                return SliceResult(seconds=1.0, coverage=10, features=20,
                                   artifacts=[artifact], saturated=True)
            self.lane.runner.run_slice = run_slice

        def status():
            return self.db.execute(
                "SELECT status FROM fuzz_targets WHERE id = ?", (target_id,)).fetchone()[0]

        # First slice: saturated, but the crash is new -> another slice.
        crash_bound_slice()
        asyncio.run(self.lane._fuzz(target_id))
        self.assertEqual(status(), "ready")
        self.assertEqual(len(self.crashes()), 1)
        # Second slice: the same crash again and nothing new -> retired.
        crash_bound_slice()
        asyncio.run(self.lane._fuzz(target_id))
        self.assertEqual(status(), "saturated")
        self.assertEqual(len(self.crashes()), 1)

    def test_a_failure_while_processing_does_not_poison_the_stack_hash(self):
        target_id, path = next(iter(self.inputs.items()))
        self.runner.fail_minimize = True
        with self.assertLogs("scanner.fuzz.lane", level="ERROR"):
            result = asyncio.run(
                self.lane._process_crash_input(target_id, path, origin="fuzz"))
        self.assertIsNone(result)
        self.assertEqual(self.crashes(), [])
        self.assertEqual(self.lane._stacks_in_flight, set())
        # The same crash is processed normally the next time it shows up.
        self.runner.fail_minimize = False
        result = asyncio.run(
            self.lane._process_crash_input(target_id, path, origin="fuzz"))
        self.assertIsNotNone(result)
        self.assertEqual(len(self.crashes()), 1)

    def process(self, target_id):
        return asyncio.run(self.lane._process_crash_input(
            target_id, self.inputs[target_id], origin="fuzz"))

    def test_an_earlier_inconclusive_verdict_does_not_hide_a_crash(self):
        """
        A recorded stack only makes a new occurrence a duplicate when the
        earlier verdict stands: a flaky first sighting, or a harness fault
        blamed on another target's harness, must not swallow it.
        """
        first, second = self.inputs
        for earlier_status in ("flaky", "harness_fault"):
            with self.subTest(earlier=earlier_status):
                self.db.execute("DELETE FROM llm_findings")
                self.db.execute("DELETE FROM fuzz_crashes")
                for target_id, path in self.inputs.items():
                    with open(path, "wb") as f:
                        f.write(b"AAAA")
                self.assertIsNotNone(self.process(first))
                self.db.execute("UPDATE fuzz_crashes SET status = ?", (earlier_status,))
                self.db.execute("DELETE FROM llm_findings")
                self.assertIsNotNone(self.process(second))
                rows = self.db.execute(
                    "SELECT status, stack_hash FROM fuzz_crashes ORDER BY id").fetchall()
                self.assertEqual([r[0] for r in rows], [earlier_status, "reproduced"])
                # The old record keeps its history under a retired key.
                self.assertTrue(rows[0][1].startswith(rows[1][1] + "~"))
                self.assertEqual(self.db.execute(
                    "SELECT COUNT(*) FROM llm_findings WHERE origin = 'fuzz'").fetchone()[0], 1)

    def test_a_project_harness_upgrades_an_unreviewed_crash(self):
        first, second = self.inputs
        self.assertIsNotNone(self.process(first))           # model harness: unclear
        self.db.execute("UPDATE fuzz_targets SET kind = 'existing', "
                        "source_path = 'fuzz/vp_fuzz_message.c' WHERE id = ?", (second,))
        self.assertIsNotNone(self.process(second))
        tiers = sorted(r[0] for r in self.db.execute(
            "SELECT evidence_tier FROM llm_findings WHERE origin = 'fuzz'"))
        self.assertEqual(tiers, ["crash_reproduced", "executed_check"])
        # Once the project harness has it, a third sighting is a duplicate.
        with open(self.inputs[second], "wb") as f:
            f.write(b"AAAA")
        self.assertIsNone(self.process(second))

    def test_a_crash_that_fails_after_its_input_moved_is_requeued(self):
        target_id, path = next(iter(self.inputs.items()))

        async def broken_triage(*args, **kwargs):
            raise RuntimeError("scripted triage failure")
        self.lane._triage = broken_triage
        with self.assertLogs("scanner.fuzz.lane", level="ERROR"):
            self.assertIsNone(self.process(target_id))
        self.assertFalse(os.path.exists(path))
        work = os.path.dirname(path)
        requeued = self.lane._pending_artifacts(work)
        self.assertEqual(len(requeued), 1, os.listdir(work))
        self.assertEqual(self.crashes(), [])
        # The next look at the target processes it normally.
        del self.lane._triage
        with open(os.path.join(work, "fuzzer"), "w") as f:
            f.write("placeholder")
        self.lane._find_leftover_crash_inputs()
        self.assertIn(target_id, self.lane._artifact_jobs)
        self.assertEqual(self.lane._pick(), ("artifacts", target_id))
        asyncio.run(self.lane._process_leftovers(target_id))
        self.assertEqual([r[0] for r in self.crashes()], ["reproduced"])
        self.assertEqual(self.lane._pending_artifacts(work), [])

    def test_resume_puts_an_interrupted_crash_back_in_the_queue(self):
        from scanner.db import reset_interrupted_work
        target_id, path = next(iter(self.inputs.items()))
        work = os.path.dirname(path)
        crash_dir = os.path.join(work, "crashes", "abc")
        os.makedirs(crash_dir)
        shutil.move(path, os.path.join(crash_dir, "input"))
        self.db.execute(
            "INSERT INTO fuzz_crashes (target_id, stack_hash, bug_type, status, "
            "reproducer_path) VALUES (?, 'abc', 'heap-buffer-overflow', 'new', ?)",
            (target_id, os.path.join(crash_dir, "input")))
        stats = reset_interrupted_work(self.db)
        self.assertEqual(stats["fuzz_crashes"], 1)
        self.assertEqual(self.crashes(), [])
        self.assertEqual(len(self.lane._pending_artifacts(work)), 1)

    def test_a_class_that_is_not_reported_is_run_once(self):
        target_id, _ = next(iter(self.inputs.items()))
        from scanner.fuzz.sanitizer import parse_report
        calls = []

        async def hang(work_dir, input_path):
            calls.append(input_path)
            return None, parse_report(
                "==1== ERROR: libFuzzer: timeout after 10 seconds\n"
                "SUMMARY: libFuzzer: timeout\n", 1)
        self.lane.runner.run_input = hang
        self.assertIsNotNone(self.process(target_id))
        self.assertEqual(self.crashes()[0][0], "ignored")
        self.assertEqual(len(calls), 1)

    def test_project_harnesses_build_without_waiting_for_model_build_slots(self):
        self.db.execute("DELETE FROM fuzz_targets")
        for index in range(4):
            self.db.execute(
                "INSERT INTO fuzz_targets (kind, name, language, status) "
                "VALUES ('existing', ?, 'c', 'pending')", (f"repo_{index}",))
        self.lane._ready.set()
        picked = [self.lane._pick() for _ in range(5)]
        self.assertEqual([job[0] for job in picked[:4]], ["prepare"] * 4)
        self.assertIsNone(picked[4])

    def test_jobs_that_wait_on_the_model_are_capped(self):
        self.db.execute("UPDATE fuzz_targets SET status = 'pending'")
        self.db.execute(
            "INSERT INTO fuzz_targets (kind, name, language, status) "
            "VALUES ('generated', 'third', 'c', 'pending')")
        self.lane.llm = object()            # never called by _pick
        self.lane._ready.set()
        cap = self.lane._max_model_jobs
        picked = [self.lane._pick() for _ in range(cap + 1)]
        self.assertEqual([job[0] for job in picked[:cap]], ["prepare"] * cap)
        self.assertIsNone(picked[cap])

    def test_leaks_and_hangs_never_reach_the_top_tier(self):
        target_id, _ = next(iter(self.inputs.items()))
        from scanner.fuzz.sanitizer import parse_report
        leak = ASAN_REPORT.replace(
            "ERROR: AddressSanitizer: heap-buffer-overflow on address",
            "ERROR: LeakSanitizer: detected memory leaks on address")
        self.assertEqual(parse_report(leak).bug_type, "memory-leak")

        async def leak_run(work_dir, input_path):
            return None, parse_report(leak.replace("/src/repo", self.lane.repo_root), 1)
        self.lane.runner.run_input = leak_run
        # Leaks are not reported unless asked for ...
        self.assertIsNotNone(self.process(target_id))
        self.assertEqual(self.crashes()[0][0], "ignored")
        # ... and when they are, not as a reproduced memory-safety crash,
        # even through the project's own harness.
        self.db.execute("DELETE FROM fuzz_crashes")
        self.lane.cfg.detect_leaks = True
        self.db.execute("UPDATE fuzz_targets SET kind = 'existing', "
                        "source_path = 'fuzz/vp_fuzz_message.c' WHERE id = ?", (target_id,))
        with open(self.inputs[target_id], "wb") as f:
            f.write(b"AAAA")
        self.assertIsNotNone(self.process(target_id))
        tier, cwe = self.db.execute(
            "SELECT evidence_tier, cwe FROM llm_findings WHERE origin = 'fuzz'").fetchone()
        self.assertEqual((tier, cwe), ("executed_check", "CWE-401"))

    def test_own_harnesses_in_a_scratch_dir_inside_the_repo_are_not_trusted(self):
        repo = os.path.join(self.dir, "repo")
        shutil.copytree(FIXTURE, repo)
        own = os.path.join(repo, "scan-out", "fuzz", "targets", "gen_x_1")
        os.makedirs(own)
        with open(os.path.join(own, "harness.c"), "w") as f:
            f.write("int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n)"
                    "{ return 0; }\n")
        self.lane.repo_root = repo
        self.lane.scratch = os.path.join(repo, "scan-out", "fuzz")
        self.db.execute("DELETE FROM fuzz_targets")
        self.lane._plan_targets()
        self.assertEqual(
            [r[0] for r in self.db.execute("SELECT source_path FROM fuzz_targets")],
            ["fuzz/vp_fuzz_message.c"])

    def test_stop_cancels_a_running_recipe_build(self):

        async def scenario():
            ran = asyncio.Event()

            async def slow_prepare(scratch):
                ran.set()
                await asyncio.sleep(3600)
            self.lane.builder.prepare = slow_prepare
            self.lane.cfg.workers = 1
            await self.lane.start()
            await asyncio.wait_for(ran.wait(), 5)
            await asyncio.wait_for(self.lane.stop(), 5)
            return self.lane._startup_task.cancelled()

        self.assertTrue(asyncio.run(scenario()))

    def test_a_repaired_harness_that_crashes_the_same_way_is_retired(self):
        target_id, path = next(iter(self.inputs.items()))
        self.assertIsNotNone(self.process(target_id))
        # Triage had blamed this target's (model-written) harness.
        self.db.execute("UPDATE fuzz_crashes SET status = 'harness_fault'")
        self.db.execute("UPDATE fuzz_targets SET status = 'ready' WHERE id = ?",
                        (target_id,))
        # The repaired harness hits the very same stack.
        with open(path, "wb") as f:
            f.write(b"AAAA")
        self.assertIsNone(self.process(target_id))
        status, message = self.db.execute(
            "SELECT status, error_message FROM fuzz_targets WHERE id = ?",
            (target_id,)).fetchone()
        self.assertEqual(status, "harness_fault")
        self.assertIn("still crashes", message)

    def test_the_exported_harness_is_the_one_that_crashed(self):
        from scanner.reporter import export_crash_artifacts
        target_id, path = next(iter(self.inputs.items()))
        work = os.path.dirname(path)
        with open(os.path.join(work, "harness.c"), "w") as f:
            f.write("/* the harness that crashed */\n")
        with open(os.path.join(work, "build.sh"), "w") as f:
            f.write("# build of the harness that crashed\n")
        crash_id = self.process(target_id)
        # A later repair rewrites the work directory.
        with open(os.path.join(work, "harness.c"), "w") as f:
            f.write("/* a repaired harness */\n")
        with open(os.path.join(work, "build.sh"), "w") as f:
            f.write("# a later build\n")
        reproducer = self.db.execute(
            "SELECT reproducer_path FROM fuzz_crashes WHERE id = ?", (crash_id,)).fetchone()[0]
        out = os.path.join(self.dir, "artifacts")
        entry = {"crash": {"id": crash_id, "reproducer_path": reproducer,
                           "work_dir": work, "target_kind": "generated"}}
        export_crash_artifacts([entry], out, str(FIXTURE))
        exported = entry["crash"]["artifacts"]
        with open(exported["harness.c"]) as f:
            self.assertIn("crashed", f.read())
        with open(exported["build.sh"]) as f:
            self.assertIn("crashed", f.read())

    def test_the_sighting_run_counts_as_a_reproduction_run(self):
        from scanner.fuzz.runner import SliceResult
        target_id, path = next(iter(self.inputs.items()))
        work = os.path.dirname(path)
        with open(os.path.join(work, "fuzzer"), "w") as f:
            f.write("placeholder")
        artifact = os.path.join(work, "crash-new")
        with open(artifact, "wb") as f:
            f.write(b"BBBB")

        async def run_slice(work_dir, seconds, **kwargs):
            return SliceResult(seconds=1.0, coverage=1, features=1, artifacts=[artifact])
        self.lane.runner.run_slice = run_slice
        self.runner.calls = 0
        asyncio.run(self.lane._fuzz(target_id))
        runs, successes = self.db.execute(
            "SELECT repro_runs, repro_successes FROM fuzz_crashes").fetchone()
        self.assertEqual((runs, successes), (2, 2))
        # repro_runs = 2: one sighting run plus one more, not 1 + 2.
        self.assertEqual(self.runner.calls, 2)

    def test_a_crash_overrules_an_earlier_refutation(self):
        self.db.execute("INSERT INTO files (id, path, language, loc, content_hash) "
                        "VALUES (7, 'src/vp_parse.c', 'c', 50, 'h')")
        self.db.execute("INSERT INTO functions (id, file_id, name, body, start_line, "
                        "end_line, token_count) VALUES (7, 7, 'vp_parse_name', 'x', 5, 20, 50)")
        finding = self.db.execute(
            "INSERT INTO llm_findings (pass_number, lens, function_id, cwe, severity, "
            "confidence, description, verification_status, verification_reasoning) "
            "VALUES (4, 'memory_safety', 7, 'CWE-787', 'HIGH', 80, 'overflow', "
            "'FALSE_POSITIVE', 'there is a guard')").lastrowid
        target_id, _ = next(iter(self.inputs.items()))
        self.db.execute("UPDATE fuzz_targets SET kind = 'existing', "
                        "source_path = 'fuzz/vp_fuzz_message.c' WHERE id = ?", (target_id,))
        self.assertIsNotNone(self.process(target_id))
        status, tier, reasoning = self.db.execute(
            "SELECT verification_status, evidence_tier, verification_reasoning "
            "FROM llm_findings WHERE id = ?", (finding,)).fetchone()
        self.assertEqual((status, tier), ("CONFIRMED", "crash_reproduced"))
        self.assertIn("FALSE_POSITIVE", reasoning)


class TestToolchainDetection(unittest.TestCase):

    def detect(self, **overrides):
        from scanner.config import FuzzingConfig
        from scanner.fuzz import toolchain
        scratch = tempfile.mkdtemp(prefix="vulnscan-tc-")
        os.chmod(scratch, 0o755)
        self.addCleanup(shutil.rmtree, scratch, True)
        config = FuzzingConfig(scratch_dir=os.path.join(scratch, "fuzz"), **overrides)
        languages = overrides.pop("languages", ["c"]) if "languages" in overrides else ["c"]
        return asyncio.run(toolchain.detect(config, str(FIXTURE), languages))

    def test_disabled_by_config(self):
        caps = self.detect(enabled=False)
        self.assertFalse(caps.enabled)
        self.assertIn("fuzzing.enabled is false", caps.reason)

    def test_missing_compiler_gives_an_actionable_reason(self):
        from scanner.config import FuzzBuildConfig
        caps = self.detect(build=FuzzBuildConfig(cc="clang-does-not-exist"))
        self.assertFalse(caps.enabled)
        self.assertIn("clang-does-not-exist", caps.reason)
        self.assertIn("apt install clang", caps.reason)
        self.assertIn("OFF", caps.summary())

    def test_no_native_code_means_no_fuzzing(self):
        from scanner.config import FuzzingConfig
        from scanner.fuzz import toolchain
        caps = asyncio.run(toolchain.detect(FuzzingConfig(), str(FIXTURE), ["python", "go"]))
        self.assertFalse(caps.enabled)
        self.assertIn("C or C++", caps.reason)


class TestCommandLine(unittest.TestCase):

    def run_main(self, argv: list[str]) -> tuple[int, str]:
        import contextlib
        import io
        from scanner.main import main
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(argv)
        return code, err.getvalue()

    def test_user_errors_get_a_message_and_an_exit_code_not_a_traceback(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        code, err = self.run_main([])
        self.assertEqual(code, 5)
        self.assertIn("--target", err)
        code, err = self.run_main(["--config", os.path.join(directory, "nope.yaml")])
        self.assertEqual(code, 4)
        self.assertIn("cp config.example.yaml", err)
        bad = os.path.join(directory, "bad.yaml")
        with open(bad, "w") as f:
            f.write("target: [\n")
        code, err = self.run_main(["--config", bad])
        self.assertEqual(code, 4)
        self.assertIn("not valid YAML", err)
        self.assertNotIn("Traceback", err)
        code, err = self.run_main(["--target", os.path.join(directory, "missing")])
        self.assertEqual(code, 4)
        self.assertIn("not a directory", err)

    def test_help_documents_exit_codes(self):
        import contextlib
        import io
        from scanner.main import parse_args
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            parse_args(["--help"])
        for text in ("exit codes:", "130", "--backend", "--resume"):
            self.assertIn(text, out.getvalue())

    def test_check_shows_the_resolved_model_and_what_each_lane_will_do(self):
        import io
        from unittest import mock
        from rich.console import Console
        import scanner.main as scanner_main
        from scanner.config import load_config
        workdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, workdir, True)
        with FakeLLMServer(models=("served-model",)) as server:
            config = load_config(None, target=str(FIXTURE), overrides={"llm": {
                "backend": "openai", "base_url": server.base_url},
                "sast": {"semgrep": {"enabled": False}, "cflow": {"enabled": False}}})
            from scanner.config import apply_workdir
            apply_workdir(config, workdir)
            out = io.StringIO()
            with mock.patch.object(scanner_main, "console", Console(file=out, width=200)):
                code = asyncio.run(scanner_main.run_check(config, no_fuzz=True))
        text = out.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn("openai:served-model", text)
        self.assertIn("LLM lane:", text)
        self.assertIn("Fuzz lane:", text)
        self.assertIn("Ready to scan.", text)
        self.assertNotIn("/dev/shm", text)        # --workdir: no tmpfs nag

    def test_progress_line(self):
        from scanner.main import ProgressDaemon
        line = ProgressDaemon.format({
            'phase': 'B', 'step': 'analysis', 'functions_done': 10,
            'functions_total': 40, 'functions_failed': 1, 'groups_done': 2,
            'groups_total': 5, 'items_per_hour': 120.0, 'eta_hours': 0.3,
            'findings_by_tier': {'crash_reproduced': 1, 'executed_check': 0,
                                 'judge_confirmed': 2, 'unverified': 3},
            'fuzz_targets': 4, 'fuzz_targets_active': 2, 'fuzz_executions': 12345,
            'crashes_reproduced': 1, 'model_calls': 50, 'model_failures': 2,
            'elapsed_seconds': 600})
        for text in ("[analysis]", "functions 10/40 (1 failed)", "1 reproduced crash",
                     "12,345 execs", "2 failed", "ETA ~0.3 h", "elapsed 10m"):
            self.assertIn(text, line)
        # --fuzz-only analyses nothing; "functions 0/40" read as stuck.
        line = ProgressDaemon.format({
            'phase': 'B', 'step': 'fuzz_only', 'functions_done': 0,
            'functions_total': 40, 'functions_failed': 0, 'groups_done': 0,
            'groups_total': 5, 'items_per_hour': 0.0, 'eta_hours': None,
            'findings_by_tier': {'crash_reproduced': 0, 'executed_check': 0,
                                 'judge_confirmed': 0, 'unverified': 0},
            'fuzz_targets': 4, 'fuzz_targets_active': 2, 'fuzz_executions': 9,
            'crashes_reproduced': 0})
        self.assertNotIn("functions", line)
        self.assertIn("fuzz: 2/4 targets", line)

    def test_flags(self):
        from scanner.main import parse_args
        args = parse_args(["--config", "c.yaml", "--workdir", "out", "--resume",
                           "--time-budget", "2.5", "--no-fuzz"])
        self.assertEqual((args.workdir, args.resume, args.time_budget, args.no_fuzz),
                         ("out", True, 2.5, True))
        args = parse_args(["--config", "c.yaml", "--check"])
        self.assertTrue(args.check)
        self.assertFalse(args.fuzz_only)

    def test_previous_database_is_moved_aside_not_destroyed(self):
        from scanner.main import _archive_previous_database
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, "scan.db")
        db = sqlite3.connect(path)
        db.executescript(SCHEMA.read_text())
        db.execute("INSERT INTO files (path, language, loc, content_hash) "
                   "VALUES ('a.c', 'c', 1, 'h')")
        db.commit()
        db.close()
        with self.assertLogs("scanner", level="WARNING"):
            _archive_previous_database(path)
        self.assertFalse(os.path.exists(path))
        archived = [n for n in os.listdir(directory) if n.startswith("scan.db.prev-")]
        self.assertEqual(len(archived), 1)

    def test_resume_after_losing_the_tmpfs_database_restores_the_snapshot(self):
        from scanner.db import snapshot_database
        from scanner.main import (
            _protect_previous_snapshots, _restore_from_snapshot)
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        live, snapshots = os.path.join(directory, "shm", "scan.db"), os.path.join(directory, "snap")
        os.makedirs(os.path.dirname(live))
        db = sqlite3.connect(live)
        db.executescript(SCHEMA.read_text())
        db.execute("INSERT INTO files (path, language, loc, content_hash) "
                   "VALUES ('a.c', 'c', 1, 'h')")
        db.commit()
        db.close()
        self.assertTrue(snapshot_database(live, snapshots))
        os.remove(live)                      # the reboot

        # A new scan keeps the old scan's snapshot out of reach of pruning.
        with self.assertLogs("scanner", level="WARNING"):
            _protect_previous_snapshots(live, snapshots)
        kept = os.listdir(snapshots)
        self.assertEqual(len(kept), 1)
        self.assertTrue(kept[0].startswith("previous-scan_"), kept)

        # --resume picks up the newest snapshot.
        os.replace(os.path.join(snapshots, kept[0]),
                   os.path.join(snapshots, kept[0][len("previous-"):]))
        with self.assertLogs("scanner", level="WARNING"):
            self.assertTrue(_restore_from_snapshot(live, snapshots))
        restored = sqlite3.connect(live)
        self.addCleanup(restored.close)
        self.assertEqual(restored.execute("SELECT COUNT(*) FROM files").fetchone()[0], 1)
        # A live database is never overwritten by a snapshot.
        self.assertFalse(_restore_from_snapshot(live, snapshots))

    def test_empty_database_is_left_alone(self):
        from scanner.main import _archive_previous_database
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, "scan.db")
        db = sqlite3.connect(path)
        db.executescript(SCHEMA.read_text())
        db.commit()
        db.close()
        _archive_previous_database(path)
        self.assertTrue(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()
