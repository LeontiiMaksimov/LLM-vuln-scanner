"""
test_scanner.py - Unit tests for vulnerability scanner modules.

Run with:
    python -m pytest tests/test_scanner.py -v
or without pytest:
    python tests/test_scanner.py

Tests are organized by module and focus on logic that can be exercised
without real tree-sitter grammars or a live Ollama instance. Each test
is self-contained and uses in-memory SQLite.
"""

from __future__ import annotations
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure the project root is on the path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


def _get_schema() -> str:
    """Load schema.sql content."""
    return (PROJECT_ROOT / 'sql' / 'schema.sql').read_text()


_OPEN_DBS: list[sqlite3.Connection] = []


def _make_db() -> sqlite3.Connection:
    """Create an in-memory DB with schema applied and row_factory set."""
    db = sqlite3.connect(':memory:')
    db.row_factory = sqlite3.Row
    db.executescript(_get_schema())
    _OPEN_DBS.append(db)
    return db


def tearDownModule():
    while _OPEN_DBS:
        _OPEN_DBS.pop().close()


# ═══════════════════════════════════════════════════════════════
# Config tests
# ═══════════════════════════════════════════════════════════════

class TestConfig(unittest.TestCase):
    """Tests for scanner.config module."""

    def test_load_config_example(self):
        """config.example.yaml loads without error when repo_root exists."""
        from scanner.config import load_config
        with tempfile.TemporaryDirectory() as tmpdir:
            # Patch repo_root to a real dir
            import yaml
            src = (PROJECT_ROOT / 'config.example.yaml').read_text()
            raw = yaml.safe_load(src)
            raw['target']['repo_root'] = tmpdir
            patched = Path(tmpdir) / 'test.yaml'
            with open(patched, 'w') as f:
                yaml.dump(raw, f)
            cfg = load_config(str(patched))
            # No project_name in the example: the directory's name.
            self.assertEqual(cfg.target.project_name, Path(tmpdir).name)
            # The example targets a Strata server and lets the scanner
            # discover the model; the Ollama settings keep their defaults.
            self.assertEqual(cfg.llm.backend, 'strata')
            self.assertEqual(cfg.llm.model, '')
            self.assertEqual(cfg.llm.endpoint, 'http://127.0.0.1:8080/v1')
            self.assertEqual(cfg.llm.context_window, 131072)
            self.assertEqual(cfg.llm.host, 'http://127.0.0.1:11434')
            self.assertEqual(cfg.llm.keep_alive, '24h')
            self.assertEqual(cfg.fuzzing.enabled, 'auto')

    def test_sampling_defaults(self):
        """SamplingConfig has sane defaults."""
        from scanner.config import SamplingConfig
        s = SamplingConfig()
        self.assertEqual(s.temperature, 0.1)
        self.assertEqual(s.num_predict, 4096)
        self.assertEqual(s.top_p, 0.9)

    def test_llm_config_get_sampling_fallback(self):
        """get_sampling returns defaults for unknown pass names."""
        from scanner.config import LLMConfig
        c = LLMConfig()
        s = c.get_sampling('nonexistent_pass')
        self.assertEqual(s.temperature, 0.1)

    def test_missing_config_file(self):
        """load_config raises FileNotFoundError for missing file."""
        from scanner.config import load_config
        with self.assertRaises(FileNotFoundError):
            load_config('/nonexistent/config.yaml')


# ═══════════════════════════════════════════════════════════════
# Schema tests
# ═══════════════════════════════════════════════════════════════

class TestSchema(unittest.TestCase):
    """Tests for sql/schema.sql."""

    def test_all_tables_exist(self):
        db = _make_db()
        tables = {r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name != 'sqlite_sequence'"
        ).fetchall()}
        expected = {
            'files', 'functions', 'call_edges', 'function_groups',
            'sast_findings', 'llm_findings', 'scan_checkpoints', 'scan_runs',
            # added in schema v2
            'fuzz_targets', 'fuzz_crashes', 'variant_tasks',
            # per-lens resume of a function's analysis
            'function_lens_progress',
        }
        self.assertEqual(tables, expected)

    def test_insert_and_query_function(self):
        db = _make_db()
        db.execute(
            "INSERT INTO files (path, language, loc, content_hash) VALUES ('a.c', 'c', 10, 'h')"
        )
        db.execute(
            "INSERT INTO functions (file_id, name, body, start_line, end_line, token_count) "
            "VALUES (1, 'main', 'int main() {}', 1, 3, 10)"
        )
        row = db.execute("SELECT name, body FROM functions WHERE id = 1").fetchone()
        self.assertEqual(row['name'], 'main')

    def test_call_edges_unique_constraint(self):
        """Duplicate call edges are silently ignored."""
        db = _make_db()
        db.execute("INSERT INTO files (path, language, loc, content_hash) VALUES ('a.c', 'c', 10, 'h')")
        db.execute("INSERT INTO functions (file_id, name, body, start_line, end_line, token_count) VALUES (1, 'f', '...', 1, 2, 5)")
        db.execute("INSERT INTO functions (file_id, name, body, start_line, end_line, token_count) VALUES (1, 'g', '...', 3, 4, 5)")
        db.execute("INSERT INTO call_edges (caller_id, callee_id, call_type, confidence, source) VALUES (1, 2, 'direct', 1.0, 'ts')")
        # Second insert should not error
        db.execute("INSERT OR IGNORE INTO call_edges (caller_id, callee_id, call_type, confidence, source) VALUES (1, 2, 'direct', 1.0, 'ts')")
        count = db.execute("SELECT COUNT(*) FROM call_edges").fetchone()[0]
        self.assertEqual(count, 1)


# ═══════════════════════════════════════════════════════════════
# Gitignore tests
# ═══════════════════════════════════════════════════════════════

class TestGitignore(unittest.TestCase):
    """Tests for inventory.GitignoreMatcher."""

    def _make_matcher(self, root_gi_content: str, sub_gis: dict[str, str] | None = None):
        from scanner.inventory import GitignoreMatcher
        tmpdir = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(tmpdir, ignore_errors=True))

        if root_gi_content:
            with open(os.path.join(tmpdir, '.gitignore'), 'w') as f:
                f.write(root_gi_content)

        for sub_path, content in (sub_gis or {}).items():
            d = os.path.join(tmpdir, sub_path)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, '.gitignore'), 'w') as f:
                f.write(content)

        m = GitignoreMatcher(tmpdir)
        for sub_path in (sub_gis or {}):
            m.add_gitignore_file(os.path.join(tmpdir, sub_path, '.gitignore'))
        return m

    def test_glob_pattern(self):
        m = self._make_matcher("*.log\n")
        self.assertTrue(m.should_ignore('debug.log', False))
        self.assertTrue(m.should_ignore('src/app.log', False))
        self.assertFalse(m.should_ignore('main.c', False))

    def test_directory_only(self):
        m = self._make_matcher("build/\n")
        self.assertTrue(m.should_ignore('build', True))
        self.assertFalse(m.should_ignore('build', False))  # file named 'build'
        self.assertTrue(m.should_ignore('build/output.o', False))  # ancestor

    def test_anchored_pattern(self):
        m = self._make_matcher("/dist\n")
        self.assertTrue(m.should_ignore('dist', True))
        self.assertFalse(m.should_ignore('sub/dist', True))

    def test_negation(self):
        m = self._make_matcher("*.log\n!important.log\n")
        self.assertTrue(m.should_ignore('debug.log', False))
        self.assertFalse(m.should_ignore('important.log', False))

    def test_subdirectory_gitignore(self):
        m = self._make_matcher("", {'sub': "temp_*\n"})
        self.assertTrue(m.should_ignore('sub/temp_file.txt', False))
        self.assertFalse(m.should_ignore('temp_file.txt', False))

    def test_comment_and_blank(self):
        m = self._make_matcher("# this is a comment\n\n*.bak\n")
        self.assertTrue(m.should_ignore('x.bak', False))
        self.assertFalse(m.should_ignore('x.c', False))

    def test_empty_repo(self):
        """No .gitignore → nothing is ignored."""
        m = self._make_matcher("")
        self.assertFalse(m.should_ignore('anything.c', False))


# ═══════════════════════════════════════════════════════════════
# Cflow parser tests
# ═══════════════════════════════════════════════════════════════

class TestCflowParser(unittest.TestCase):
    """Tests for sast._parse_cflow_output."""

    def setUp(self):
        self.db = _make_db()
        # Insert files and functions matching the cflow samples
        self.db.execute("INSERT INTO files (id, path, language, loc, content_hash) VALUES (1, 'main.c', 'c', 50, 'h1')")
        self.db.execute("INSERT INTO files (id, path, language, loc, content_hash) VALUES (2, 'log.c', 'c', 50, 'h2')")
        self.db.execute("INSERT INTO files (id, path, language, loc, content_hash) VALUES (3, 'args.c', 'c', 50, 'h3')")
        for fid, file_id, name in [(10, 1, 'main'), (11, 2, 'init_logging'), (12, 3, 'parse_args'), (13, 3, 'validate_arg')]:
            self.db.execute(
                "INSERT INTO functions (id, file_id, name, body, start_line, end_line, token_count) VALUES (?, ?, ?, '...', 1, 5, 10)",
                (fid, file_id, name)
            )
        self.db.commit()

    def test_basic_call_chain(self):
        from scanner.sast import _parse_cflow_output
        sample = (
            "main() <int main (int argc, char **argv) at main.c:10>:\n"
            "    init_logging() <void init_logging () at log.c:42>\n"
            "    parse_args() <int parse_args (int, char **) at args.c:55>\n"
            "        validate_arg() <int validate_arg (char *) at args.c:23>\n"
        )
        count = _parse_cflow_output(sample, self.db)
        self.db.commit()
        edges = {(r[0], r[1]) for r in self.db.execute("SELECT caller_id, callee_id FROM call_edges").fetchall()}
        self.assertEqual(edges, {(10, 11), (10, 12), (12, 13)})
        self.assertEqual(count, 3)

    def test_unresolved_calls_skipped(self):
        from scanner.sast import _parse_cflow_output
        sample = (
            "main() <int main (int argc, char **argv) at main.c:10>:\n"
            "    printf()\n"
            "    strlen()\n"
        )
        count = _parse_cflow_output(sample, self.db)
        self.assertEqual(count, 0)

    def test_empty_output(self):
        from scanner.sast import _parse_cflow_output
        count = _parse_cflow_output("", self.db)
        self.assertEqual(count, 0)

    def test_edges_are_cflow_sourced(self):
        from scanner.sast import _parse_cflow_output
        sample = "main() <int main () at main.c:10>:\n    init_logging() <void init_logging () at log.c:42>\n"
        _parse_cflow_output(sample, self.db)
        self.db.commit()
        row = self.db.execute("SELECT source, confidence FROM call_edges").fetchone()
        self.assertEqual(row[0], 'cflow')
        self.assertEqual(row[1], 1.0)


# ═══════════════════════════════════════════════════════════════
# Prompt builder tests
# ═══════════════════════════════════════════════════════════════

class TestPromptBuilders(unittest.TestCase):
    """Tests for prompts.user_prompts builders."""

    def test_individual_prompt_basic(self):
        from scanner.prompts.user_prompts import build_individual_prompt
        result = build_individual_prompt(
            func={'name': 'parse_input', 'body': 'void parse_input(char *buf) { strcpy(dest, buf); }',
                  'start_line': 10, 'end_line': 12, 'params': '(char *buf)'},
            file_path='src/parser.c', language='c', imports='#include <string.h>',
            sast_findings=[], callers=[], callees=[],
        )
        self.assertIn('parse_input', result)
        self.assertIn('parser.c', result)
        self.assertIn('strcpy', result)
        self.assertIn('string.h', result)

    def test_individual_prompt_includes_previous_findings(self):
        from scanner.prompts.user_prompts import build_individual_prompt
        result = build_individual_prompt(
            func={'name': 'f', 'body': 'void f() {}', 'start_line': 1, 'end_line': 1, 'params': '()'},
            file_path='a.c', language='c', imports='',
            sast_findings=[], callers=[], callees=[],
            previous_findings=[{'lens': 'memory_safety', 'cwe': 'CWE-120', 'severity': 'HIGH', 'description': 'Buffer overflow'}],
        )
        self.assertIn('Previous Analysis Lenses', result)
        self.assertIn('CWE-120', result)

    def test_grouped_prompt_taint_path(self):
        from scanner.prompts.user_prompts import build_grouped_prompt
        result = build_grouped_prompt(
            group_type='taint_path',
            functions=[
                {'name': 'get_input', 'body': '...', 'file_path': 'a.c', 'start_line': 1, 'end_line': 5, 'language': 'c'},
                {'name': 'do_copy', 'body': '...', 'file_path': 'b.c', 'start_line': 10, 'end_line': 20, 'language': 'c'},
            ],
            metadata={'source_id': 1, 'sink_id': 2},
        )
        self.assertIn('TAINT PATH', result)
        self.assertIn('get_input', result)
        self.assertIn('do_copy', result)

    def test_judge_prompt_includes_cross_references(self):
        from scanner.prompts.user_prompts import build_judge_prompt
        result = build_judge_prompt(
            finding={'cwe': 'CWE-120', 'severity': 'HIGH', 'confidence': 85, 'description': 'test', 'affected_lines': '10:12'},
            function_body='void f() { strcpy(a, b); }',
            file_path='x.c', imports='',
            other_findings_on_function=[
                {'lens': 'input_validation', 'cwe': 'CWE-78', 'description': 'Command injection'},
            ],
        )
        self.assertIn('Other Findings', result)
        self.assertIn('CWE-78', result)


# ═══════════════════════════════════════════════════════════════
# System prompt / lens tests
# ═══════════════════════════════════════════════════════════════

class TestSystemPrompts(unittest.TestCase):
    """Tests for prompts.system_prompts."""

    def test_all_lenses_have_output_schema(self):
        from scanner.prompts.system_prompts import LENS_PROMPTS, OUTPUT_SCHEMA
        for name, prompt in LENS_PROMPTS.items():
            self.assertIn('OUTPUT FORMAT', prompt, f"Lens {name} missing OUTPUT FORMAT")
            self.assertIn('"findings"', prompt, f"Lens {name} missing findings schema")

    def test_get_lens_prompt_valid(self):
        from scanner.prompts.system_prompts import get_lens_prompt
        for name in ('memory_safety', 'crypto', 'auth_logic', 'input_validation'):
            prompt = get_lens_prompt(name)
            self.assertIsInstance(prompt, str)
            self.assertGreater(len(prompt), 500)

    def test_get_lens_prompt_invalid(self):
        from scanner.prompts.system_prompts import get_lens_prompt
        with self.assertRaises(ValueError):
            get_lens_prompt('nonexistent_lens')


# ═══════════════════════════════════════════════════════════════
# LLM client helper tests
# ═══════════════════════════════════════════════════════════════

class TestLLMClientHelpers(unittest.TestCase):
    """Test static helper methods on LLMClient."""

    def test_extract_json_fenced(self):
        from scanner.llm_client import LLMClient
        raw = '```json\n{"findings": []}\n```'
        self.assertEqual(LLMClient._extract_json(raw), {"findings": []})

    def test_extract_json_plain(self):
        from scanner.llm_client import LLMClient
        raw = '```\n{"findings": []}\n```'
        self.assertEqual(LLMClient._extract_json(raw), {"findings": []})

    def test_extract_json_clean(self):
        from scanner.llm_client import LLMClient
        raw = '{"findings": []}'
        self.assertEqual(LLMClient._extract_json(raw), {"findings": []})

    def test_extract_json_mixed_text(self):
        from scanner.llm_client import LLMClient
        raw = 'Here is my analysis:\n{"findings": [{"cwe_id": "CWE-120"}]}'
        result = LLMClient._extract_json(raw)
        self.assertIsNotNone(result)
        self.assertIn("findings", result)

    def test_extract_json_empty(self):
        from scanner.llm_client import LLMClient
        self.assertIsNone(LLMClient._extract_json(""))
        self.assertIsNone(LLMClient._extract_json("no json here"))


# ═══════════════════════════════════════════════════════════════
# Risk pattern tests
# ═══════════════════════════════════════════════════════════════

class TestRiskPatterns(unittest.TestCase):
    """Test the regex patterns used for risk scoring in callgraph.py."""

    def test_dangerous_c_apis(self):
        from scanner.callgraph import DANGEROUS_APIS, _matches_any
        body = 'result = strcpy(dest, src); system("/bin/sh");'
        self.assertTrue(_matches_any(body, DANGEROUS_APIS['c']))

    def test_safe_c_code(self):
        from scanner.callgraph import DANGEROUS_APIS, _matches_any
        body = 'int x = a + b; return x;'
        self.assertFalse(_matches_any(body, DANGEROUS_APIS['c']))

    def test_input_patterns_java(self):
        from scanner.callgraph import INPUT_PATTERNS, _matches_any
        body = 'String val = request.getParameter("id");'
        self.assertTrue(_matches_any(body, INPUT_PATTERNS['java']))

    def test_auth_crypto_patterns(self):
        from scanner.callgraph import AUTH_CRYPTO_PATTERNS, _matches_any
        body = 'if (authenticate(user, password)) { session = createSession(); }'
        self.assertTrue(_matches_any(body, AUTH_CRYPTO_PATTERNS))


# ═══════════════════════════════════════════════════════════════
# Reporter deduplication tests
# ═══════════════════════════════════════════════════════════════

class TestReporter(unittest.TestCase):
    """Tests for reporter module helpers."""

    def test_sarif_severity_mapping(self):
        from scanner.reporter import SARIF_LEVELS
        self.assertEqual(SARIF_LEVELS['CRITICAL'], 'error')
        self.assertEqual(SARIF_LEVELS['HIGH'], 'error')
        self.assertEqual(SARIF_LEVELS['MEDIUM'], 'warning')
        self.assertEqual(SARIF_LEVELS['LOW'], 'note')

    def test_html_escape(self):
        from scanner.reporter import _html_escape
        self.assertEqual(_html_escape('<script>alert("xss")</script>'),
                         '&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;')

    def testfetch_report_deduplication(self):
        """Duplicate findings (same file+func+cwe+severity) are deduped."""
        from scanner.reporter import fetch_report
        db = _make_db()

        # Insert test data
        db.execute("INSERT INTO files (id, path, language, loc, content_hash) VALUES (1, 'a.c', 'c', 50, 'h1')")
        db.execute("INSERT INTO functions (id, file_id, name, body, start_line, end_line, token_count) VALUES (1, 1, 'f', '...', 1, 5, 10)")

        # Two findings with same dedup key but different confidence
        db.execute(
            """INSERT INTO llm_findings
                (pass_number, lens, function_id, cwe, severity, confidence,
                 description, verification_status, adjusted_severity, adjusted_confidence)
            VALUES (4, 'memory_safety', 1, 'CWE-120', 'HIGH', 70,
                    'Buffer overflow v1', 'CONFIRMED', 'HIGH', 70)"""
        )
        db.execute(
            """INSERT INTO llm_findings
                (pass_number, lens, function_id, cwe, severity, confidence,
                 description, verification_status, adjusted_severity, adjusted_confidence)
            VALUES (4, 'input_validation', 1, 'CWE-120', 'HIGH', 90,
                    'Buffer overflow v2', 'CONFIRMED', 'HIGH', 90)"""
        )
        db.commit()

        findings = fetch_report(db)
        # Should be deduped to 1 finding (the one with higher confidence)
        self.assertEqual(len(findings), 1)
        self.assertEqual(dict(findings[0])['adjusted_confidence'], 90)

    def test_false_positives_filtered(self):
        """Findings with FALSE_POSITIVE verdict are excluded from reports."""
        from scanner.reporter import fetch_report
        db = _make_db()
        db.execute("INSERT INTO files (id, path, language, loc, content_hash) VALUES (1, 'a.c', 'c', 50, 'h1')")
        db.execute("INSERT INTO functions (id, file_id, name, body, start_line, end_line, token_count) VALUES (1, 1, 'f', '...', 1, 5, 10)")
        db.execute(
            """INSERT INTO llm_findings
                (pass_number, function_id, cwe, severity, confidence,
                 description, verification_status)
            VALUES (4, 1, 'CWE-120', 'HIGH', 50, 'Not real', 'FALSE_POSITIVE')"""
        )
        db.commit()
        findings = fetch_report(db)
        self.assertEqual(len(findings), 0)


# ═══════════════════════════════════════════════════════════════
# Analyzer helper tests
# ═══════════════════════════════════════════════════════════════

class TestAnalyzerHelpers(unittest.TestCase):
    """Tests for analyzer.store_findings."""

    def test_store_findings_normalizes_confidence(self):
        """Confidence float 0.85 should be stored as int 85."""
        from scanner.analyzer import store_findings
        db = _make_db()
        db.execute("INSERT INTO files (id, path, language, loc, content_hash) VALUES (1, 'a.c', 'c', 50, 'h1')")
        db.execute("INSERT INTO functions (id, file_id, name, body, start_line, end_line, token_count) VALUES (1, 1, 'f', '...', 1, 5, 10)")
        result = {
            'findings': [{
                'cwe_id': 'CWE-120',
                'severity': 'HIGH',
                'confidence': 0.85,
                'description': 'Buffer overflow',
                'exploit_scenario': 'Send long string',
                'affected_lines': '10:12',
                'suggested_fix': 'Use strlcpy',
            }]
        }
        count = len(store_findings(db, 4, 'memory_safety', 1, None, result))
        db.commit()
        self.assertEqual(count, 1)
        row = db.execute("SELECT confidence FROM llm_findings WHERE id = 1").fetchone()
        self.assertEqual(row[0], 85)

    def test_store_findings_empty(self):
        from scanner.analyzer import store_findings
        db = _make_db()
        count = len(store_findings(db, 4, None, None, None, {'findings': []}))
        self.assertEqual(count, 0)

    def test_store_findings_bad_input(self):
        from scanner.analyzer import store_findings
        db = _make_db()
        # None result
        count = len(store_findings(db, 4, None, None, None, None))
        self.assertEqual(count, 0)
        # Missing findings key
        count = len(store_findings(db, 4, None, None, None, {'oops': []}))
        self.assertEqual(count, 0)


# ═══════════════════════════════════════════════════════════════
# DB helper tests
# ═══════════════════════════════════════════════════════════════

class TestDBHelpers(unittest.TestCase):
    """Tests for scanner.db module."""

    def test_open_db_memory(self):
        from scanner.db import open_db
        db = open_db(':memory:')
        self.addCleanup(db.close)
        # Should have WAL mode (only works on file DBs, memory uses 'memory')
        mode = db.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertIn(mode, ('wal', 'memory'))

    def test_init_database(self):
        from scanner.db import open_db, init_database
        db = open_db(':memory:')
        self.addCleanup(db.close)
        schema_path = str(PROJECT_ROOT / 'sql' / 'schema.sql')
        init_database(db, schema_path)
        tables = {r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name != 'sqlite_sequence'"
        ).fetchall()}
        self.assertIn('files', tables)
        self.assertIn('llm_findings', tables)


# ═══════════════════════════════════════════════════════════════
# Status writer tests
# ═══════════════════════════════════════════════════════════════

class TestStatusWriter(unittest.TestCase):
    """Tests for main.StatusWriter."""

    def test_writes_json(self):
        from scanner.main import StatusWriter
        with tempfile.NamedTemporaryFile(suffix='.json', delete=False) as f:
            path = f.name
        try:
            sw = StatusWriter(path)
            sw.update(phase='A', pass_num=0)
            with open(path) as f:
                data = json.load(f)
            self.assertEqual(data['phase'], 'A')
            self.assertEqual(data['pass_num'], 0)
            self.assertIn('updated_at', data)
        finally:
            os.unlink(path)

    def test_none_path_noop(self):
        """StatusWriter with None path does nothing, no crash."""
        from scanner.main import StatusWriter
        sw = StatusWriter(None)
        sw.update(test=True)  # Should not raise


if __name__ == '__main__':
    unittest.main()
