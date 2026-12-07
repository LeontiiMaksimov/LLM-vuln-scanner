"""
config.py - Configuration loading and validation.

Loads config.yaml, validates required fields, and provides typed access
to settings. Uses dataclasses for IDE autocomplete and type checking.

Why dataclasses instead of pydantic:
- One less dependency
- Faster to instantiate (matters when we create thousands of objects)
- Sufficient for our validation needs (we don't need pydantic's coercion)
"""

from __future__ import annotations
import dataclasses
import difflib
import logging
import os
import typing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Union
import yaml

logger = logging.getLogger(__name__)

# Backend names accepted in llm.backend (and llm.roles.<role>.backend).
#   ollama - the Ollama native API (the original backend)
#   openai - any OpenAI-compatible /v1 server (vLLM, llama.cpp server,
#            LM Studio, hosted endpoints, ...)
#   strata - an OpenAI-compatible server with Strata's documented defaults
#            (http://127.0.0.1:8080/v1, model discovered from /v1/models)
LLM_BACKENDS = ("ollama", "openai", "strata")

# Default endpoint per backend, used when the config leaves it blank.
DEFAULT_BASE_URLS = {
    "ollama": "http://127.0.0.1:11434",
    "openai": "http://127.0.0.1:8000/v1",
    "strata": "http://127.0.0.1:8080/v1",
}

# Keys of earlier versions that nothing reads any more. Old config files
# that set them still load; unlike other unknown keys they are not
# reported as possible typos.
LEGACY_KEYS = frozenset({
    "target.project_type", "passes.callgraph", "llm.max_retries",
    "limits.ast_cache_mb", "limits.gpu_temp_pause_celsius",
    "limits.gpu_temp_abort_celsius",
})

# The roles an LLM call can have. Each can be routed to its own endpoint
# via llm.roles.<role>; unlisted roles use the top-level llm settings.
LLM_ROLES = ("analysis", "judge", "harness", "crash_triage")


@dataclass
class TargetConfig:
    repo_root: str
    # Names the report files (<project>_latest.html, ...). Blank = the
    # name of the repo_root directory.
    project_name: str = ""
    languages: list[str] = field(default_factory=lambda: ["c", "cpp"])

    def __post_init__(self):
        # Resolve to absolute path so all later code can rely on it
        self.repo_root = str(Path(self.repo_root).expanduser().resolve())
        if not Path(self.repo_root).is_dir():
            raise ValueError(
                f"target.repo_root is not a directory: {self.repo_root}. "
                f"Set it in the config or pass --target PATH.")
        if not self.project_name:
            self.project_name = Path(self.repo_root).name or "project"


@dataclass
class DatabaseConfig:
    path: str = "/dev/shm/vuln_scanner.db"
    snapshot_interval_seconds: int = 300
    snapshot_dir: str = "/mnt/nvme/scanner/snapshots"


@dataclass
class SamplingConfig:
    temperature: float = 0.1
    num_predict: int = 4096   # Ollama's name for max_tokens
    top_p: float = 0.9


@dataclass
class LLMRoleConfig:
    """
    Per-role override of the top-level llm settings (llm.roles.<role>).

    Every field left at its "unset" default inherits the top-level value,
    so `roles: {judge: {model: other-model}}` is a complete override.
    """
    backend: str = ""
    host: str = ""                 # Ollama endpoint
    base_url: str = ""             # OpenAI-compatible endpoint
    model: Optional[str] = None    # None = inherit; "" = discover
    api_key_env: str = ""
    context_window: int = 0
    max_concurrent_requests: int = 0
    json_mode: str = ""
    think: Optional[bool] = None
    extra_body: Optional[dict] = None


@dataclass
class LLMConfig:
    # Which API to speak: "ollama" (default, backward compatible),
    # "openai" (any OpenAI-compatible /v1 server) or "strata".
    backend: str = "ollama"
    # Ollama HTTP endpoint (only used by the ollama backend).
    host: str = "http://127.0.0.1:11434"
    # OpenAI-compatible endpoint root, with or without the trailing /v1.
    # Blank = the backend's documented default (see DEFAULT_BASE_URLS).
    base_url: str = ""
    # Model name. For ollama: the tag to use (must be pulled). For
    # openai/strata: leave blank to use the one model the server
    # reports on GET /v1/models.
    model: str = "batiai/gemma4-31b:q6"
    # Name of an environment variable holding the API key (optional on
    # localhost). Keeping the key out of the YAML keeps it out of the
    # scan_runs table and out of bug reports.
    api_key_env: str = ""
    # Context window of the served model in tokens. 0 = auto: the ollama
    # backend uses its adaptive num_ctx ladder; OpenAI-compatible
    # backends probe the server and fall back to a conservative 32768.
    # Set this to the value you launched the server with (e.g. 131072
    # for `strata launch --context 128k`): prompt assembly is sized
    # from it.
    context_window: int = 0
    # "auto": send response_format=json_object and silently stop if the
    # server rejects it. "on": always send it. "off": never send it and
    # rely on the JSON recovery ladder (use this if constrained output
    # suppresses the model's reasoning on your server).
    json_mode: str = "auto"
    # Extra fields merged into every OpenAI-compatible request body, for
    # server-specific switches (e.g. {"chat_template_kwargs":
    # {"enable_thinking": false}}).
    extra_body: dict = field(default_factory=dict)
    sampling: dict[str, SamplingConfig] = field(default_factory=dict)
    max_concurrent_requests: int = 3
    retry_backoff_seconds: list[int] = field(default_factory=lambda: [2, 5, 15])
    request_timeout_seconds: int = 300
    # When calls keep failing and the endpoint stops answering health
    # checks, wait this long for it to come back (a restart, a blip)
    # before stopping the scan with exit code 7.
    outage_grace_seconds: int = 300
    # Keep model loaded in VRAM between requests (Ollama-specific).
    # Without this, Ollama unloads after 5min idle, causing huge cold starts.
    keep_alive: str = "24h"

    # Reasoning/thinking mode control (Ollama `think` parameter).
    # DEFAULT FALSE for Ollama because small reasoning models otherwise
    # burn their entire num_predict budget on internal "thinking" tokens
    # and return an empty content field. OpenAI-compatible servers have
    # no standard switch: use extra_body for those.
    think: bool = False

    # Per-role endpoint overrides, keyed by one of LLM_ROLES.
    roles: dict[str, LLMRoleConfig] = field(default_factory=dict)

    def __post_init__(self):
        self.backend = (self.backend or "ollama").lower()
        if self.backend not in LLM_BACKENDS:
            raise ValueError(
                f"llm.backend must be one of {LLM_BACKENDS}, "
                f"got {self.backend!r}"
            )
        if self.json_mode not in ("auto", "on", "off"):
            # YAML parses bare on/off as booleans.
            if self.json_mode is True:
                self.json_mode = "on"
            elif self.json_mode is False:
                self.json_mode = "off"
            else:
                raise ValueError(
                    f"llm.json_mode must be auto, on or off, "
                    f"got {self.json_mode!r}"
                )
        for role in self.roles:
            if role not in LLM_ROLES:
                raise ValueError(
                    f"Unknown llm.roles entry {role!r}. "
                    f"Valid roles: {LLM_ROLES}"
                )
        if not self.retry_backoff_seconds:
            raise ValueError("llm.retry_backoff_seconds must list at least one "
                             "pause, e.g. [2, 5, 15]")
        if self.max_concurrent_requests < 1:
            raise ValueError("llm.max_concurrent_requests must be at least 1")
        if self.request_timeout_seconds <= 0:
            raise ValueError("llm.request_timeout_seconds must be positive")

    def get_sampling(self, pass_kind: str) -> SamplingConfig:
        """Get sampling params for a given pass type, with sane defaults."""
        return self.sampling.get(pass_kind, SamplingConfig())

    def for_role(self, role: str) -> "LLMConfig":
        """
        Resolve the effective settings for one role: the top-level
        settings with that role's overrides applied. The result has no
        `roles` of its own.
        """
        override = self.roles.get(role)
        resolved = dataclasses.replace(self, roles={})
        if override is None:
            return resolved
        if override.backend:
            resolved.backend = override.backend.lower()
            if resolved.backend not in LLM_BACKENDS:
                raise ValueError(
                    f"llm.roles.{role}.backend must be one of "
                    f"{LLM_BACKENDS}, got {override.backend!r}"
                )
            if resolved.backend != self.backend:
                # A different backend must not inherit the other
                # backend's endpoint or model name. (`host` is only read
                # by the ollama backend, so it can stay.)
                resolved.base_url = ""
                resolved.model = "" if override.model is None else override.model
        if override.host:
            resolved.host = override.host
        if override.base_url:
            resolved.base_url = override.base_url
        if override.model is not None:
            resolved.model = override.model
        if override.api_key_env:
            resolved.api_key_env = override.api_key_env
        if override.context_window:
            resolved.context_window = override.context_window
        if override.max_concurrent_requests:
            resolved.max_concurrent_requests = override.max_concurrent_requests
        if override.json_mode:
            resolved.json_mode = override.json_mode
        if override.think is not None:
            resolved.think = override.think
        if override.extra_body is not None:
            resolved.extra_body = override.extra_body
        return resolved

    @property
    def endpoint(self) -> str:
        """The URL this configuration talks to (for logs and errors)."""
        if self.backend == "ollama":
            return self.host
        return self.base_url or DEFAULT_BASE_URLS[self.backend]

    @property
    def api_key(self) -> str:
        return os.environ.get(self.api_key_env, "") if self.api_key_env else ""


@dataclass
class IndividualAnalysisConfig:
    enabled: bool = True
    # The LENSES are the key insight: instead of running one generic
    # vulnerability prompt, we run multiple specialized prompts. Each lens
    # has its own system prompt focused on a specific vulnerability class.
    # This forces the LLM to deeply consider one category at a time
    # rather than fixating on whichever pattern is most obvious.
    lenses: list[str] = field(default_factory=lambda: [
        "memory_safety",
        "crypto",
        "auth_logic",
        "input_validation"
    ])
    # Run a lens on a function only when the function shows some sign of
    # that vulnerability class (e.g. the crypto lens only where crypto
    # identifiers appear). Lenses in `core_lenses` always run. This is
    # the main GPU-hour saver: with 12 lenses enabled most
    # function x lens calls are otherwise spent on irrelevant pairs.
    lens_gating: bool = True
    core_lenses: list[str] = field(default_factory=lambda: [
        "memory_safety", "input_validation",
    ])


@dataclass
class GroupedAnalysisConfig:
    enabled: bool = True
    max_group_tokens: int = 14000
    # Raise the group budget automatically when the analysis model has a
    # large context window (the 14000 default was sized for 16K).
    scale_to_context: bool = True


@dataclass
class PassesConfig:
    inventory: bool = True
    sast: bool = True
    extraction: bool = True
    individual_analysis: IndividualAnalysisConfig = field(default_factory=IndividualAnalysisConfig)
    grouped_analysis: GroupedAnalysisConfig = field(default_factory=GroupedAnalysisConfig)
    architecture_analysis: bool = True
    judge_verification: bool = True
    reporting: bool = True


@dataclass
class RiskScoringConfig:
    handles_user_input: int = 25
    local_input: int = 10            # argv, environment, terminal only
    dangerous_apis: int = 20
    network_io: int = 15
    auth_crypto: int = 15
    high_in_degree: int = 10
    has_sast_findings: int = 10
    large_function: int = 5
    # Added in v2. These only affect ordering (functions.priority); the
    # 0-100 risk_score keeps its original meaning.
    reachable_from_input: int = 15   # within 3 calls of an input source
    parser_like: int = 15            # parse/decode/unpack over (buf, len)
    recently_changed: int = 10       # touched in git within recent_days
    recent_days: int = 180


@dataclass
class SemgrepConfig:
    enabled: bool = True
    binary: str = "semgrep"
    configs: list[str] = field(default_factory=lambda: ["auto", "p/security-audit"])
    timeout_seconds: int = 3600
    max_target_bytes: int = 5_000_000


@dataclass
class CflowConfig:
    enabled: bool = True
    binary: str = "cflow"


@dataclass
class BanditConfig:
    enabled: bool = False
    binary: str = "bandit"


@dataclass
class SastConfig:
    semgrep: SemgrepConfig = field(default_factory=SemgrepConfig)
    cflow: CflowConfig = field(default_factory=CflowConfig)
    bandit: BanditConfig = field(default_factory=BanditConfig)


@dataclass
class FilteringConfig:
    skip_directories: list[str] = field(default_factory=lambda: [
        ".git", "node_modules", "vendor", "third_party",
        "build", "dist", "out", "__pycache__"
    ])
    skip_test_files: bool = True
    skip_generated_files: bool = True
    min_function_tokens: int = 20


@dataclass
class OutputConfig:
    reports_dir: str = "/mnt/nvme/scanner/reports"
    formats: dict[str, bool] = field(default_factory=lambda: {
        "sarif": True, "html": True, "json": True
    })
    # Rewrite <project>_latest.{html,sarif,json} this often while the
    # scan runs, so results are usable before it finishes. 0 = only at
    # the end.
    live_report_interval_seconds: int = 600


@dataclass
class LimitsConfig:
    parser_threads: int = 8         # worker processes for Pass 2


@dataclass
class LoggingConfig:
    level: str = "INFO"
    log_file: str = "/var/log/vuln-scanner/scanner.log"
    log_individual_findings: bool = False
    # One progress line (and a status-file update) this often while
    # Phases B and C run. 0 = off.
    progress_interval_seconds: int = 60


@dataclass
class AnalysisConfig:
    """Settings that shape Phase B/C as a whole (new in schema v2)."""
    # Stop starting new analysis work after this many hours and move on
    # to verification and reporting. 0 = no limit. Work is ordered best
    # target first, so a budgeted scan keeps the most promising part.
    time_budget_hours: float = 0.0
    # Give the model the surrounding code (file skeleton, local headers,
    # caller and callee bodies) instead of 5-line excerpts, when the
    # model's context window allows it.
    rich_context: bool = True
    # Upper bound on assembled context per prompt, in estimated tokens.
    # More is not always better: very long prompts are slower and dilute
    # attention. The effective budget is min(this, what the window fits).
    max_context_tokens: int = 24000
    # Judge each function's findings as soon as its lenses finish, rather
    # than only in Pass 7 at the very end. Makes interim reports useful.
    inline_judge: bool = True
    # After a finding is confirmed (crash-reproduced or judged CONFIRMED),
    # look for the same bug pattern in sibling functions.
    variant_analysis: bool = True
    variant_max_siblings: int = 8
    # Functions analysed concurrently. 0 = the analysis endpoint's
    # max_concurrent_requests.
    workers: int = 0


@dataclass
class FuzzBuildConfig:
    # "auto": compile the harness together with the source files it
    #   needs, discovered from its #includes and from undefined-symbol
    #   linker errors. Works for self-contained C/C++ code; does not run
    #   the project's build system.
    # "recipe": run `setup_commands` once to produce sanitizer-
    #   instrumented objects/libraries, then link every harness against
    #   `link_args`. Needed for real projects with generated headers,
    #   config.h, external dependencies, etc.
    mode: str = "auto"
    cc: str = "clang"
    cxx: str = "clang++"
    sanitizers: list[str] = field(default_factory=lambda: ["address", "undefined"])
    # Extra compiler flags for harness (and auto-mode source) compiles.
    cflags: list[str] = field(default_factory=list)
    cxxflags: list[str] = field(default_factory=list)
    # Include directories, relative to the repository root.
    include_dirs: list[str] = field(default_factory=list)
    # Extra source files always compiled in (auto mode), repo-relative.
    extra_sources: list[str] = field(default_factory=list)
    # Shell commands run once, in the build tree (a copy of the
    # repository), with CC/CXX/CFLAGS/CXXFLAGS (also FUZZ_CFLAGS/
    # FUZZ_CXXFLAGS) / LIB_FUZZING_ENGINE/SRC/OUT exported. recipe mode:
    # the project build. auto mode: optional, typically just the configure
    # step that generates config.h.
    setup_commands: list[str] = field(default_factory=list)
    setup_timeout_seconds: int = 3600
    # Arguments appended to every harness link line. Recipe mode: the
    # project's instrumented static libraries or objects (relative paths
    # are resolved against the build tree) and -l flags. Auto mode:
    # system libraries the code needs, e.g. [-lz, -lssl, -lcrypto].
    link_args: list[str] = field(default_factory=list)
    # recipe mode: build in a copy of the repository under the scratch
    # directory so the scanned tree is never modified.
    copy_repo: bool = True
    compile_timeout_seconds: int = 300
    # How many times compiler errors are fed back to the model.
    max_fix_attempts: int = 3

    def __post_init__(self):
        if self.mode not in ("auto", "recipe"):
            raise ValueError(
                f"fuzzing.build.mode must be auto or recipe, got {self.mode!r}"
            )


@dataclass
class FuzzSandboxConfig:
    # "auto": isolate when a mechanism is available, warn when not.
    # "required": disable fuzzing if isolation is unavailable.
    # "off": never isolate (not recommended).
    network_isolation: str = "auto"
    # Use bubblewrap, when installed, to make the filesystem read-only
    # outside the scratch directory.
    filesystem_isolation: str = "auto"
    # Builds and fuzzers never run as root. If the scanner itself runs
    # as root, children are dropped to this user.
    run_as_user: str = "nobody"
    # Per-fuzzer memory cap (libFuzzer -rss_limit_mb / -malloc_limit_mb).
    memory_limit_mb: int = 4096
    # Address-space cap for compiler processes (not for recipe
    # setup_commands, which run sanitizer-instrumented programs).
    build_memory_limit_mb: int = 16384
    max_file_size_mb: int = 2048
    max_processes: int = 1024

    def __post_init__(self):
        for name in ("network_isolation", "filesystem_isolation"):
            value = getattr(self, name)
            if value is True:
                value = "required"
            elif value is False:
                value = "off"
            if value not in ("auto", "required", "off"):
                raise ValueError(
                    f"fuzzing.sandbox.{name} must be auto, required or off"
                )
            setattr(self, name, value)


@dataclass
class FuzzingConfig:
    """
    The fuzzing lane: CPU-bound libFuzzer jobs that run alongside the
    GPU-bound LLM passes. See ARCHITECTURE.md ("The fuzzing lane").
    """
    # "auto": on when clang + libFuzzer + sanitizers work, otherwise the
    # scan continues LLM-only and says so. true: same, but a missing
    # toolchain is an error. false: never fuzz.
    enabled: Union[bool, str] = "auto"
    # Concurrent fuzz/build jobs. 0 = CPU count minus two.
    workers: int = 0
    scratch_dir: str = "/mnt/nvme/scanner/fuzz"
    # Reuse LLVMFuzzerTestOneInput harnesses already in the repository.
    use_existing_harnesses: bool = True
    # Ask the model to write harnesses for the highest-risk entry points.
    generate_harnesses: bool = True
    max_generated_targets: int = 20
    # Turn LLM findings into targeted fuzz jobs (harness + trigger seeds).
    hypotheses: bool = True
    max_hypothesis_targets: int = 40
    # Fuzzing time is handed out in slices; a target that is still
    # finding coverage gets another slice, a plateaued one is retired.
    slice_seconds: int = 600
    max_seconds_per_target: int = 14400
    plateau_seconds: int = 300
    # libFuzzer per-input timeout and maximum input length (0 = default).
    input_timeout_seconds: int = 10
    max_input_len: int = 0
    # A crash must reproduce this many times in a row to be reported.
    repro_runs: int = 3
    minimize_seconds: int = 30
    # Hangs and out-of-memory conditions are real but noisy. Off by default.
    report_timeouts_and_ooms: bool = False
    detect_leaks: bool = False
    build: FuzzBuildConfig = field(default_factory=FuzzBuildConfig)
    sandbox: FuzzSandboxConfig = field(default_factory=FuzzSandboxConfig)

    def __post_init__(self):
        if isinstance(self.enabled, str):
            lowered = self.enabled.lower()
            if lowered in ("true", "yes", "on"):
                self.enabled = True
            elif lowered in ("false", "no", "off"):
                self.enabled = False
            elif lowered == "auto":
                self.enabled = "auto"
            else:
                raise ValueError(
                    f"fuzzing.enabled must be true, false or auto, "
                    f"got {self.enabled!r}"
                )
        elif not isinstance(self.enabled, bool):
            raise ValueError(
                f"fuzzing.enabled must be true, false or auto, got {self.enabled!r}")
        # libFuzzer reads -max_total_time=0 as "no limit", and a zero
        # timeout or repro count makes no sense either.
        for name in ("slice_seconds", "max_seconds_per_target",
                     "input_timeout_seconds", "repro_runs"):
            if getattr(self, name) < 1:
                raise ValueError(f"fuzzing.{name} must be at least 1, "
                                 f"got {getattr(self, name)!r}")
        for name in ("workers", "plateau_seconds", "minimize_seconds",
                     "max_input_len", "max_generated_targets",
                     "max_hypothesis_targets"):
            if getattr(self, name) < 0:
                raise ValueError(f"fuzzing.{name} must not be negative")

    @property
    def effective_workers(self) -> int:
        if self.workers > 0:
            return self.workers
        return max(1, (os.cpu_count() or 4) - 2)


@dataclass
class DebugConfig:
    """
    Controls for writing LLM exchange transcripts to disk.

    These are strictly additive - the DB remains the source of truth.
    The .txt files exist to make debugging 1000x easier: you can
    `grep -l "all_empty" llm_debug/failures/` or just open a file
    instead of SQLite-wrangling.
    """
    # Dump EVERY LLM exchange (success or fail) to debug_dir/<tag>.txt.
    # For a full scan this can produce hundreds of thousands of files,
    # so it defaults OFF. Useful when debugging a specific lens or pass.
    dump_llm_responses: bool = False

    # Always dump FAILED calls (under debug_dir/failures/<tag>.txt),
    # even when dump_llm_responses is off. Cheap, usually on.
    dump_failures_only: bool = True

    # Where transcripts go. Same disk as output.reports_dir is fine.
    debug_dir: str = "/mnt/nvme/scanner/llm_debug"


@dataclass
class Config:
    target: TargetConfig
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    passes: PassesConfig = field(default_factory=PassesConfig)
    analysis: AnalysisConfig = field(default_factory=AnalysisConfig)
    fuzzing: FuzzingConfig = field(default_factory=FuzzingConfig)
    risk_scoring: RiskScoringConfig = field(default_factory=RiskScoringConfig)
    sast: SastConfig = field(default_factory=SastConfig)
    filtering: FilteringConfig = field(default_factory=FilteringConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    debug: DebugConfig = field(default_factory=DebugConfig)
    # Keep everything the scanner writes under this one directory
    # (as --workdir does); overrides the individual paths above.
    workdir: Optional[str] = None


def _build_dataclass(cls, data: Optional[dict], path: str = ""):
    """
    Recursively construct a dataclass from a dict.

    Handles nested dataclasses, Optional[...] of them, and
    dict[str, <dataclass>] (llm.sampling, llm.roles). Keys that do not
    correspond to a field are reported with their full dotted path, since
    a silently ignored typo in a config file costs a multi-day scan.
    """
    if data is None:
        return cls()
    if not isinstance(data, dict):
        raise ValueError(
            f"Config section '{path or cls.__name__}' must be a mapping, "
            f"got {type(data).__name__}"
        )

    hints = typing.get_type_hints(cls)
    kwargs: dict[str, Any] = {}

    unknown = sorted(set(data) - set(hints))
    for key in unknown:
        dotted = f"{path}.{key}" if path else key
        if dotted in LEGACY_KEYS:
            logger.info("Config key '%s' has no effect any more; it can be removed", dotted)
        else:
            close = difflib.get_close_matches(key, list(hints), n=1, cutoff=0.6)
            hint = f" - did you mean '{path + '.' if path else ''}{close[0]}'?" if close else ""
            logger.warning("Ignoring unknown config key '%s'%s", dotted, hint)

    for name, field_type in hints.items():
        if name not in data:
            continue
        value = data[name]
        child_path = f"{path}.{name}" if path else name
        target = _dataclass_in(field_type)

        if target is not None and isinstance(value, dict):
            kwargs[name] = _build_dataclass(target, value, child_path)
            continue

        value_type = _dict_value_dataclass(field_type)
        if value_type is not None and isinstance(value, dict):
            kwargs[name] = {
                k: _build_dataclass(value_type, v, f"{child_path}.{k}")
                for k, v in value.items()
            }
            continue

        if value is None and target is not None:
            # "section:" with nothing under it means "all defaults".
            kwargs[name] = target()
            continue

        kwargs[name] = _check_value(field_type, value, child_path)

    try:
        return cls(**kwargs)
    except TypeError as e:
        raise ValueError(f"Invalid config section '{path}': {e}") from e


_TYPE_NAMES = {bool: "true or false", int: "a whole number", float: "a number",
               str: "a string", list: "a list", dict: "a mapping"}


def _check_value(field_type, value, path: str):
    """
    Check (and where harmless, convert) one configured value against its
    field's type, so that `slice_seconds: "600"` or `cflags: -O2` fails
    here with the key's name instead of as a TypeError deep in a scan.
    Unions other than Optional[X] are left to __post_init__.
    """
    origin = typing.get_origin(field_type)
    if origin is Union:
        args = [a for a in typing.get_args(field_type) if a is not type(None)]
        if value is None and len(args) < len(typing.get_args(field_type)):
            return None
        if len(args) != 1:
            return value
        return _check_value(args[0], value, path)
    if origin in (list, dict) or field_type in (list, dict):
        container = origin or field_type
        if not isinstance(value, container):
            raise ValueError(
                f"Config key '{path}' must be {_TYPE_NAMES[container]}, "
                f"got {value!r}")
        if container is list:
            args = typing.get_args(field_type)
            if args and args[0] is str:
                return [_check_value(str, item, f"{path}[{i}]")
                        for i, item in enumerate(value)]
            if args and args[0] in (int, float):
                for i, item in enumerate(value):
                    _check_value(float, item, f"{path}[{i}]")
        return value
    if field_type is bool:
        if not isinstance(value, bool):
            raise ValueError(f"Config key '{path}' must be true or false, got {value!r}")
        return value
    if field_type is int:
        if isinstance(value, float) and value.is_integer():
            return int(value)
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"Config key '{path}' must be a whole number, got {value!r}")
        return value
    if field_type is float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"Config key '{path}' must be a number, got {value!r}")
        return float(value)
    if field_type is str:
        # Scalars pass unchanged: YAML turns `json_mode: on` into True and
        # `keep_alive: 300` into an int, and the owning class (or Ollama)
        # knows what to do with those. A missing or structured value is
        # never meant.
        if value is None or isinstance(value, (list, dict)):
            raise ValueError(f"Config key '{path}' must be a string, got {value!r}")
        return value
    return value


def _dataclass_in(tp) -> Optional[type]:
    """Return the dataclass type in `tp` or `Optional[tp]`, else None."""
    if dataclasses.is_dataclass(tp):
        return tp
    if typing.get_origin(tp) is Union:
        for arg in typing.get_args(tp):
            if dataclasses.is_dataclass(arg):
                return arg
    return None


def _dict_value_dataclass(tp) -> Optional[type]:
    """For dict[str, <dataclass>] return the dataclass, else None."""
    if typing.get_origin(tp) is dict:
        args = typing.get_args(tp)
        if len(args) == 2 and dataclasses.is_dataclass(args[1]):
            return args[1]
    return None


def load_config(path: Optional[str], target: Optional[str] = None,
                overrides: Optional[dict] = None) -> Config:
    """
    Load and validate config.yaml.

    path:      the YAML file, or None for the built-in defaults (then
               `target` is required).
    target:    --target; replaces target.repo_root, which then need not
               be set (or exist) in the file.
    overrides: {"section": {"key": value}} applied on top of the file
               (command-line flags such as --backend).

    Config files written for the Ollama-only v1 scanner load unchanged:
    every section added since has defaults, and `llm.backend` defaults
    to "ollama".

    Raises:
        FileNotFoundError: if the config file doesn't exist
        ValueError: if required fields are missing or invalid (the
            message names the key)
    """
    raw: Any = {}
    if path is not None:
        config_path = Path(path)
        if not config_path.is_file():
            raise FileNotFoundError(
                f"Config file not found: {path}. Create one with: "
                f"cp config.example.yaml config.yaml")
        try:
            with open(config_path, 'r') as f:
                raw = yaml.safe_load(f)
        except yaml.YAMLError as e:
            raise ValueError(f"{path} is not valid YAML: {e}") from e
        except OSError as e:
            raise ValueError(f"Cannot read {path}: {e}") from e
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise ValueError(f"Config file {path} must be a mapping of sections "
                             f"(target:, llm:, ...)")

    raw_target = raw.get('target')
    if raw_target is None:
        raw_target = raw['target'] = {}
    if not isinstance(raw_target, dict):
        raise ValueError("Config section 'target' must be a mapping")
    if target:
        raw_target['repo_root'] = target
    if 'repo_root' not in raw_target:
        raise ValueError(
            "No target: set target.repo_root in the config or pass --target PATH")

    for section, values in (overrides or {}).items():
        current = raw.get(section)
        if not isinstance(current, dict):
            current = raw[section] = {}
        if section == 'llm' and 'backend' in values and \
                str(current.get('backend', 'ollama')).lower() != values['backend']:
            # Another backend on the command line must not inherit the
            # file's endpoint or model name for the old one.
            for key in ('base_url', 'model'):
                if key not in values:
                    current.pop(key, None)
        current.update(values)

    # The built-in default model is an Ollama tag. An OpenAI-compatible
    # backend with no model configured means "ask the server".
    llm_raw = raw.get('llm')
    if isinstance(llm_raw, dict):
        backend = str(llm_raw.get('backend', 'ollama')).lower()
        if backend != 'ollama' and 'model' not in llm_raw:
            llm_raw['model'] = ""

    config = _build_dataclass(Config, raw)
    if config.workdir:
        apply_workdir(config, os.path.expanduser(config.workdir))
    return config


def apply_workdir(config: Config, workdir: str) -> None:
    """
    Relocate every path the scanner writes under one directory.

    The shipped defaults (/dev/shm, /mnt/nvme, /var/log) suit the
    dedicated scan box that scripts/setup-debian.sh prepares. On any
    other machine `--workdir ./scan-out` gives a self-contained run with
    no root-owned directories needed.
    """
    root = Path(workdir).resolve()
    config.workdir = str(root)
    config.database.path = str(root / "scan.db")
    config.database.snapshot_dir = str(root / "snapshots")
    config.output.reports_dir = str(root / "reports")
    config.logging.log_file = str(root / "scanner.log")
    config.debug.debug_dir = str(root / "llm_debug")
    config.fuzzing.scratch_dir = str(root / "fuzz")


def validate_environment(
    config: Config,
    check_llm: bool = True,
    *,
    split_llm: bool = False,
):
    """
    Validate that the runtime environment matches what the config requires.

    Returns (errors, warnings), or (errors, warnings, llm_errors) when
    split_llm is set:
        errors:     blocking issues that will cause the scan to fail
        warnings:   things that may degrade quality but don't block execution
        llm_errors: the subset of blocking issues that are a model endpoint
                    being unreachable or not serving the configured model.
                    With split_llm, these are returned separately (and left
                    out of `errors`) so the caller can exit 2 ("model
                    endpoint not usable at startup") rather than 4
                    ("configuration or environment problem"). Without
                    split_llm they are merged into `errors` as before.

    The orchestrator treats any errors as fatal and refuses to run.

    What we check (no side effects beyond creating output directories):
    - target.repo_root exists and is readable
    - database.path is on tmpfs (recommended) or warn
    - database.snapshot_dir and output.reports_dir are writable
    - SAST binaries that are enabled actually exist
    - with check_llm: every configured LLM endpoint answers and serves
      the configured model (skipped for --dry-run, which needs no model)
    - a GPU is visible, when the LLM runs on this machine
    """
    import shutil
    import subprocess

    errors: list[str] = []
    warnings: list[str] = []

    # --- target.repo_root ---
    if not os.path.isdir(config.target.repo_root):
        errors.append(
            f"target.repo_root does not exist or is not a directory: "
            f"{config.target.repo_root}"
        )
    elif not os.access(config.target.repo_root, os.R_OK):
        errors.append(
            f"target.repo_root is not readable: {config.target.repo_root}"
        )

    # --- database.path on tmpfs? ---
    db_dir = os.path.dirname(config.database.path) or '/'
    if os.path.ismount('/dev/shm') and not config.workdir \
            and not config.database.path.startswith('/dev/shm'):
        warnings.append(
            "database.path is not on /dev/shm (tmpfs). Fine for small "
            "scans; on a multi-day scan fsync overhead adds up. "
            "Recommended there: /dev/shm/vuln_scanner.db"
        )
    if not os.path.isdir(db_dir):
        try:
            os.makedirs(db_dir, exist_ok=True)
        except OSError as e:
            errors.append(f"Cannot create database directory {db_dir}: {e}")

    # --- writable output directories ---
    for label, directory in (
        ("database.snapshot_dir", config.database.snapshot_dir),
        ("output.reports_dir", config.output.reports_dir),
    ):
        try:
            os.makedirs(directory, exist_ok=True)
            if not os.access(directory, os.W_OK):
                errors.append(f"{label} not writable: {directory}")
        except OSError as e:
            errors.append(
                f"Cannot create {label} {directory}: {e}. "
                f"Use --workdir DIR to keep all scanner output under one "
                f"directory you own."
            )

    # --- SAST binaries ---
    # Check both the configured path AND the tool name in PATH, since
    # tools may be installed via pip (in a venv), apt, snap, or brew.
    def _find_sast_binary(configured: str, name: str) -> bool:
        """True if the binary is findable by any method."""
        if os.path.isfile(configured) and os.access(configured, os.X_OK):
            return True
        if shutil.which(name):
            return True
        if shutil.which(os.path.basename(configured)):
            return True
        return False

    if config.sast.semgrep.enabled:
        if not _find_sast_binary(config.sast.semgrep.binary, 'semgrep'):
            warnings.append(
                f"semgrep not found ({config.sast.semgrep.binary}); Pass 1 runs "
                f"without it (optional, adds static-analysis hints). Install "
                f"into the scanner's venv with: venv/bin/pip install semgrep, "
                f"or set sast.semgrep.enabled: false"
            )
    if config.sast.cflow.enabled:
        if not _find_sast_binary(config.sast.cflow.binary, 'cflow'):
            warnings.append(
                f"cflow not found ({config.sast.cflow.binary}); the call graph "
                f"is built from tree-sitter alone (optional). Install with: "
                f"sudo apt install cflow, or set sast.cflow.enabled: false"
            )
    if config.sast.bandit.enabled:
        if not _find_sast_binary(config.sast.bandit.binary, 'bandit'):
            warnings.append(
                f"bandit not found at {config.sast.bandit.binary} or in PATH. "
                f"Install with: pip install bandit"
            )

    # --- tree-sitter grammars ---
    # Without a grammar a language's files parse to zero functions and
    # nothing downstream ever sees them.
    try:
        from scanner.extractor import grammar_install_hint, missing_grammars
        missing = missing_grammars(config.target.languages)
    except ImportError as e:
        missing = []
        errors.append(f"tree-sitter is not installed ({e}). Run: pip install -r requirements.txt")
    if missing:
        message = (
            f"No tree-sitter grammar for: {', '.join(missing)}. Files in "
            f"these languages will not be analysed. Fix: "
            f"{grammar_install_hint(missing)} (or remove them from "
            f"target.languages)."
        )
        if len(missing) == len(set(config.target.languages)):
            errors.append(message)
        else:
            warnings.append(message)

    if not check_llm:
        return (errors, warnings, []) if split_llm else (errors, warnings)

    # --- LLM endpoints: reachable, and serving the configured model ---
    from scanner.llm_backends import check_endpoint

    # Endpoint reachability/model-availability problems are collected
    # separately from the rest so the orchestrator can report them as
    # "model endpoint not usable" (exit 2). A malformed llm.roles entry is
    # a static config problem (exit 4), so it stays in `errors`.
    llm_errors: list[str] = []
    seen: set[tuple] = set()
    local_endpoint = False
    for role in LLM_ROLES:
        try:
            resolved = config.llm.for_role(role)
        except ValueError as e:
            errors.append(str(e))
            continue
        key = (resolved.backend, resolved.endpoint, resolved.model)
        if key in seen:
            continue
        seen.add(key)
        if any(h in resolved.endpoint for h in ("127.0.0.1", "localhost", "[::1]")):
            local_endpoint = True
        endpoint_errors, endpoint_warnings = check_endpoint(resolved)
        llm_errors.extend(endpoint_errors)
        warnings.extend(endpoint_warnings)

    # --- GPU present (only meaningful when the model runs here) ---
    if local_endpoint:
        try:
            result = subprocess.run(
                ['nvidia-smi', '--query-gpu=name,memory.total',
                 '--format=csv,noheader'],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode != 0:
                warnings.append(
                    f"nvidia-smi failed (exit {result.returncode}). "
                    f"If the model falls back to CPU it will be very slow."
                )
        except subprocess.TimeoutExpired:
            warnings.append("nvidia-smi timed out - GPU may be hung")
        except OSError:
            # Not installed, or a PATH entry this user cannot search.
            warnings.append(
                "nvidia-smi could not be run, so the GPU could not be checked. "
                "Ignore this if the model server runs elsewhere or without "
                "an NVIDIA GPU."
            )

    if split_llm:
        return errors, warnings, llm_errors
    errors.extend(llm_errors)
    return errors, warnings
