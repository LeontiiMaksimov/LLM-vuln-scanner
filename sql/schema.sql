-- ============================================================
-- SQLite schema for the vulnerability scanner.
--
-- Design notes:
-- - All tables use INTEGER PRIMARY KEY for fast joins
-- - Status columns enable resume-after-crash (queries find pending
--   work and continue from there)
-- - Generous use of indexes since we're read-heavy after Phase A
-- - JSON columns store arrays/objects (call_sites, function_ids, etc)
--   to avoid extra junction tables for many-to-many relationships
-- - Designed to run in WAL mode on tmpfs for max write throughput
-- ============================================================

-- Files discovered during inventory.
-- One row per source file in the target codebase.
CREATE TABLE IF NOT EXISTS files (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    path            TEXT UNIQUE NOT NULL,           -- relative to repo_root
    language        TEXT NOT NULL,                  -- c, cpp, java, python, etc
    framework       TEXT,                           -- detected framework name(s)
    loc             INTEGER NOT NULL DEFAULT 0,     -- line count
    last_modified   TEXT,                           -- ISO8601 from git log
    is_test         INTEGER NOT NULL DEFAULT 0,    -- 1 = test file (skip)
    is_generated    INTEGER NOT NULL DEFAULT 0,    -- 1 = auto-generated (skip)
    content_hash    TEXT NOT NULL,                  -- SHA-256 for change detection
    imports         TEXT,                           -- file-level imports/includes
    risk_score      REAL DEFAULT 0,                 -- aggregate risk (max of functions)
    scan_status     TEXT NOT NULL DEFAULT 'pending',
                    -- pending → parsing → parsed → analyzing → complete
                    -- on error: 'error_<reason>'
    error_message   TEXT,
    created_at      TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_files_status ON files(scan_status);
CREATE INDEX IF NOT EXISTS idx_files_language ON files(language);
CREATE INDEX IF NOT EXISTS idx_files_risk ON files(risk_score DESC);

-- ------------------------------------------------------------

-- Functions extracted from source files.
-- One row per function/method. Includes the full body text.
CREATE TABLE IF NOT EXISTS functions (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id         INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    class_name      TEXT,                           -- enclosing class/struct (NULL if free function)
    params          TEXT,                           -- parameter list as raw text
    return_type     TEXT,                           -- return type (where parseable)
    start_line      INTEGER NOT NULL,
    end_line        INTEGER NOT NULL,
    body            TEXT NOT NULL,                  -- full source text of the function
    token_count     INTEGER NOT NULL DEFAULT 0,     -- estimated LLM token count
    call_sites      TEXT,                           -- JSON array of called function names
    risk_score      REAL DEFAULT 0,                 -- 0-100 risk priority
    scan_status     TEXT NOT NULL DEFAULT 'pending',
                    -- pending → analyzing → complete | skipped | error
    error_message   TEXT,
    created_at      TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_funcs_file ON functions(file_id);
CREATE INDEX IF NOT EXISTS idx_funcs_status ON functions(scan_status);
CREATE INDEX IF NOT EXISTS idx_funcs_risk ON functions(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_funcs_name ON functions(name);

-- ------------------------------------------------------------

-- Call graph edges between functions.
-- (caller_id, callee_id) is the primary key; we don't permit
-- duplicate edges. Edge weight could later represent call frequency.
CREATE TABLE IF NOT EXISTS call_edges (
    caller_id       INTEGER NOT NULL REFERENCES functions(id) ON DELETE CASCADE,
    callee_id       INTEGER NOT NULL REFERENCES functions(id) ON DELETE CASCADE,
    call_type       TEXT NOT NULL DEFAULT 'direct',
                    -- direct, indirect, virtual, callback
    confidence      REAL NOT NULL DEFAULT 1.0,
                    -- 1.0 = same-file resolved, 0.7 = same-module, 0.3 = best-guess
    source          TEXT NOT NULL DEFAULT 'tree-sitter',
                    -- tree-sitter, cflow, pycg, manual
    PRIMARY KEY (caller_id, callee_id)
);

CREATE INDEX IF NOT EXISTS idx_edges_callee ON call_edges(callee_id);
CREATE INDEX IF NOT EXISTS idx_edges_confidence ON call_edges(confidence DESC);

-- ------------------------------------------------------------

-- Function groups for cross-function analysis (Pass 5).
-- A group is a set of functions to be analyzed together because
-- their interactions matter (taint flows, shared state, etc).
CREATE TABLE IF NOT EXISTS function_groups (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    group_type      TEXT NOT NULL,
                    -- taint_path, mutual_recursion, shared_state, auth_chain
    function_ids    TEXT NOT NULL,                  -- JSON array of function IDs
    total_tokens    INTEGER NOT NULL,               -- sum of member token counts
    metadata        TEXT,                           -- JSON: source_id, sink_id, etc
    risk_score      REAL DEFAULT 0,                 -- max risk of members
    scan_status     TEXT NOT NULL DEFAULT 'pending',
    error_message   TEXT,
    created_at      TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_groups_status ON function_groups(scan_status);
CREATE INDEX IF NOT EXISTS idx_groups_risk ON function_groups(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_groups_type ON function_groups(group_type);

-- ------------------------------------------------------------

-- Findings from traditional SAST tools (Semgrep, Bandit, etc).
-- These feed into LLM prompts as context AND serve as cross-references
-- during the judge pass (findings confirmed by both SAST + LLM are
-- high-confidence true positives).
CREATE TABLE IF NOT EXISTS sast_findings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    tool            TEXT NOT NULL,                  -- semgrep, bandit, cflow, codeql
    rule_id         TEXT NOT NULL,                  -- tool-specific rule identifier
    file_id         INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    line_start      INTEGER NOT NULL,
    line_end        INTEGER,
    severity        TEXT,                           -- INFO, WARNING, ERROR
    message         TEXT NOT NULL,
    cwe             TEXT,                           -- comma-separated CWE IDs
    snippet         TEXT,                           -- triggering code snippet
    created_at      TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_sast_file ON sast_findings(file_id);
CREATE INDEX IF NOT EXISTS idx_sast_tool ON sast_findings(tool);
CREATE INDEX IF NOT EXISTS idx_sast_lines ON sast_findings(file_id, line_start);

-- ------------------------------------------------------------

-- Findings from LLM analysis (Passes 4, 5, 6).
-- Each pass + lens combination produces findings here. The judge pass
-- (Pass 7) updates verification_status and adjusted_confidence.
CREATE TABLE IF NOT EXISTS llm_findings (
    id                          INTEGER PRIMARY KEY AUTOINCREMENT,
    pass_number                 INTEGER NOT NULL,    -- 4, 5, or 6
    lens                        TEXT,                -- memory_safety, crypto, etc (Pass 4)
    function_id                 INTEGER REFERENCES functions(id) ON DELETE CASCADE,
    group_id                    INTEGER REFERENCES function_groups(id) ON DELETE CASCADE,
    cwe                         TEXT,                -- CWE identifier
    severity                    TEXT NOT NULL,       -- CRITICAL, HIGH, MEDIUM, LOW
    confidence                  INTEGER NOT NULL,    -- 0-100 (initial LLM confidence)
    description                 TEXT NOT NULL,
    exploitation_scenario       TEXT,
    suggested_fix               TEXT,
    affected_lines              TEXT,                -- "start:end" string
    evidence                    TEXT,                -- supporting code snippet
    raw_llm_response            TEXT,                -- full JSON for debugging
    -- Filled by Pass 7 (judge):
    verification_status         TEXT,                -- CONFIRMED, LIKELY_TRUE,
                                                     -- UNCERTAIN, LIKELY_FALSE,
                                                     -- FALSE_POSITIVE
    verification_reasoning      TEXT,
    adjusted_severity           TEXT,
    adjusted_confidence         INTEGER,
    -- Cross-reference flags (set during Pass 8 reporting):
    confirmed_by_sast           INTEGER DEFAULT 0,   -- SAST also flagged this
    confirmed_by_multiple_lenses INTEGER DEFAULT 0,  -- multiple Pass 4 lenses agreed
    created_at                  TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_llmf_function ON llm_findings(function_id);
CREATE INDEX IF NOT EXISTS idx_llmf_group ON llm_findings(group_id);
CREATE INDEX IF NOT EXISTS idx_llmf_severity ON llm_findings(severity);
CREATE INDEX IF NOT EXISTS idx_llmf_verification ON llm_findings(verification_status);
CREATE INDEX IF NOT EXISTS idx_llmf_pass ON llm_findings(pass_number, lens);

-- ------------------------------------------------------------

-- Checkpoints for crash recovery.
-- Updated periodically during long passes. On restart, we resume
-- from the last checkpoint.
CREATE TABLE IF NOT EXISTS scan_checkpoints (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    pass_number             INTEGER NOT NULL,
    lens                    TEXT,                    -- for Pass 4 multi-lens
    last_processed_id       INTEGER,                 -- last function_id or group_id
    items_completed         INTEGER NOT NULL DEFAULT 0,
    items_total             INTEGER NOT NULL DEFAULT 0,
    timestamp               TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_checkpoints_pass ON scan_checkpoints(pass_number, lens, timestamp DESC);

-- ------------------------------------------------------------

-- Run metadata - one row per scanner invocation.
-- Useful for tracking scan history and incremental scans.
CREATE TABLE IF NOT EXISTS scan_runs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_root           TEXT NOT NULL,
    project_name        TEXT,
    started_at          TEXT DEFAULT CURRENT_TIMESTAMP,
    completed_at        TEXT,
    status              TEXT NOT NULL DEFAULT 'running',
                        -- running, complete, failed, aborted
    config_snapshot     TEXT,                       -- YAML config used
    notes               TEXT
);
