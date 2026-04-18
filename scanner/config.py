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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
import yaml


@dataclass
class TargetConfig:
    repo_root: str
    project_name: str = "Unknown"
    project_type: str = "generic_c"
    languages: list[str] = field(default_factory=lambda: ["c"])

    def __post_init__(self):
        # Resolve to absolute path so all later code can rely on it
        self.repo_root = str(Path(self.repo_root).resolve())
        if not Path(self.repo_root).is_dir():
            raise ValueError(f"repo_root not a directory: {self.repo_root}")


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
class LLMConfig:
    # Ollama HTTP endpoint
    host: str = "http://127.0.0.1:11434"
    # Ollama model tag. Q6 is the quality target. On a 32GB GPU it fits
    # ONLY when the Ollama systemd service is configured with flash
    # attention + q8_0 KV cache (setup-debian.sh does this) and the
    # scanner's adaptive num_ctx is active (always on). Without those,
    # Q6 spills layers into system RAM.
    # If `ollama ps` shows CPU/GPU split after load, fall back to Q4:
    #   ollama pull gemma4:31b
    #   # then in config.yaml:
    #   model: "gemma4:31b"
    model: str = "batiai/gemma4-31b:q6"
    sampling: dict[str, SamplingConfig] = field(default_factory=dict)
    max_concurrent_requests: int = 3
    max_retries: int = 3
    retry_backoff_seconds: list[int] = field(default_factory=lambda: [2, 5, 15])
    request_timeout_seconds: int = 300
    # Keep model loaded in VRAM between requests (Ollama-specific).
    # Without this, Ollama unloads after 5min idle, causing huge cold starts.
    keep_alive: str = "24h"

    # Reasoning/thinking mode control for models like gemma4, deepseek-r1,
    # qwen-qwq, etc. DEFAULT FALSE because reasoning models otherwise burn
    # their entire num_predict budget on internal "thinking" tokens and
    # return an empty content field. Set True only if you want to see the
    # reasoning chain (debugging). Requires ollama Python client that
    # accepts the `think` parameter (pip install -U ollama).
    think: bool = False

    def get_sampling(self, pass_kind: str) -> SamplingConfig:
        """Get sampling params for a given pass type, with sane defaults."""
        return self.sampling.get(pass_kind, SamplingConfig())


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


@dataclass
class GroupedAnalysisConfig:
    enabled: bool = True
    max_group_tokens: int = 14000


@dataclass
class PassesConfig:
    inventory: bool = True
    sast: bool = True
    extraction: bool = True
    callgraph: bool = True
    individual_analysis: IndividualAnalysisConfig = field(default_factory=IndividualAnalysisConfig)
    grouped_analysis: GroupedAnalysisConfig = field(default_factory=GroupedAnalysisConfig)
    architecture_analysis: bool = True
    judge_verification: bool = True
    reporting: bool = True


@dataclass
class RiskScoringConfig:
    handles_user_input: int = 25
    dangerous_apis: int = 20
    network_io: int = 15
    auth_crypto: int = 15
    high_in_degree: int = 10
    has_sast_findings: int = 10
    large_function: int = 5


@dataclass
class SemgrepConfig:
    enabled: bool = True
    binary: str = "/usr/bin/semgrep"
    configs: list[str] = field(default_factory=lambda: ["auto", "p/security-audit"])
    timeout_seconds: int = 3600
    max_target_bytes: int = 5_000_000


@dataclass
class CflowConfig:
    enabled: bool = True
    binary: str = "/usr/bin/cflow"


@dataclass
class BanditConfig:
    enabled: bool = False
    binary: str = "/usr/local/bin/bandit"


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


@dataclass
class LimitsConfig:
    parser_threads: int = 8
    ast_cache_mb: int = 20480
    gpu_temp_pause_celsius: int = 85
    gpu_temp_abort_celsius: int = 88


@dataclass
class LoggingConfig:
    level: str = "INFO"
    log_file: str = "/var/log/vuln-scanner/scanner.log"
    log_individual_findings: bool = False
    progress_interval_seconds: int = 30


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
    risk_scoring: RiskScoringConfig = field(default_factory=RiskScoringConfig)
    sast: SastConfig = field(default_factory=SastConfig)
    filtering: FilteringConfig = field(default_factory=FilteringConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    debug: DebugConfig = field(default_factory=DebugConfig)


def _build_dataclass(cls, data: dict):
    """
    Recursively construct a dataclass from a dict, handling nested
    dataclasses. This is a simplified version of what pydantic does.

    TODO: This doesn't handle all edge cases (Optional types, Union types,
    etc.). Consider replacing with pydantic if config grows complex.
    """
    if data is None:
        return cls()

    # Get the dataclass field types
    fields = cls.__dataclass_fields__
    kwargs = {}

    for name, field_def in fields.items():
        if name not in data:
            continue
        value = data[name]
        field_type = field_def.type

        # Handle string forward refs (from `from __future__ import annotations`)
        if isinstance(field_type, str):
            field_type = eval(field_type, globals())

        # If field type is a dataclass and value is a dict, recurse
        if hasattr(field_type, '__dataclass_fields__') and isinstance(value, dict):
            kwargs[name] = _build_dataclass(field_type, value)
        elif name == 'sampling' and isinstance(value, dict):
            # Special case: sampling is a dict of SamplingConfig
            kwargs[name] = {
                k: SamplingConfig(**v) for k, v in value.items()
            }
        else:
            kwargs[name] = value

    return cls(**kwargs)


def load_config(path: str) -> Config:
    """
    Load and validate config.yaml.

    Raises:
        FileNotFoundError: if the config file doesn't exist
        ValueError: if required fields are missing or invalid
    """
    config_path = Path(path)
    if not config_path.is_file():
        raise FileNotFoundError(f"Config file not found: {path}")

    with open(config_path, 'r') as f:
        raw = yaml.safe_load(f)

    # The 'target' section is the only truly required field
    if 'target' not in raw:
        raise ValueError("Config must have a 'target' section")
    if 'repo_root' not in raw['target']:
        raise ValueError("Config must specify target.repo_root")

    return _build_dataclass(Config, raw)


def validate_environment(config: Config) -> tuple[list[str], list[str]]:
    """
    Validate that the runtime environment matches what the config requires.

    Returns (errors, warnings):
        errors:   blocking issues that will cause the scan to fail
        warnings: things that may degrade quality but don't block execution

    The orchestrator should treat any errors as fatal and refuse to run.
    Warnings should be logged prominently but not block execution.

    What we check (no side effects, no network calls beyond local Ollama):
    - target.repo_root exists and is readable
    - database.path is on tmpfs (recommended) or warn
    - database.snapshot_dir is writable
    - output.reports_dir is writable
    - SAST binaries that are enabled actually exist
    - Ollama is reachable at llm.host
    - The configured llm.model is pulled (one of the listed models)
    - GPU is present (nvidia-smi exits 0)
    """
    import os
    import shutil
    import subprocess
    from urllib.request import urlopen
    from urllib.error import URLError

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
    if os.path.ismount('/dev/shm') and not config.database.path.startswith('/dev/shm'):
        warnings.append(
            f"database.path is not on /dev/shm (tmpfs). Performance will be "
            f"degraded by fsync overhead. Recommended: /dev/shm/vuln_scanner.db"
        )
    if not os.path.isdir(db_dir):
        try:
            os.makedirs(db_dir, exist_ok=True)
        except OSError as e:
            errors.append(f"Cannot create database directory {db_dir}: {e}")

    # --- database.snapshot_dir ---
    try:
        os.makedirs(config.database.snapshot_dir, exist_ok=True)
        if not os.access(config.database.snapshot_dir, os.W_OK):
            errors.append(
                f"database.snapshot_dir not writable: "
                f"{config.database.snapshot_dir}"
            )
    except OSError as e:
        errors.append(
            f"Cannot create database.snapshot_dir "
            f"{config.database.snapshot_dir}: {e}"
        )

    # --- output.reports_dir ---
    try:
        os.makedirs(config.output.reports_dir, exist_ok=True)
        if not os.access(config.output.reports_dir, os.W_OK):
            errors.append(
                f"output.reports_dir not writable: {config.output.reports_dir}"
            )
    except OSError as e:
        errors.append(
            f"Cannot create output.reports_dir {config.output.reports_dir}: {e}"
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
                f"semgrep not found at {config.sast.semgrep.binary} or in PATH. "
                f"Install with: pip install semgrep"
            )
    if config.sast.cflow.enabled:
        if not _find_sast_binary(config.sast.cflow.binary, 'cflow'):
            warnings.append(
                f"cflow not found at {config.sast.cflow.binary} or in PATH. "
                f"Install with: apt install cflow"
            )
    if config.sast.bandit.enabled:
        if not _find_sast_binary(config.sast.bandit.binary, 'bandit'):
            warnings.append(
                f"bandit not found at {config.sast.bandit.binary} or in PATH. "
                f"Install with: pip install bandit"
            )

    # --- Ollama reachability + model availability ---
    try:
        with urlopen(
            f"{config.llm.host.rstrip('/')}/api/tags", timeout=5
        ) as resp:
            import json as _json
            data = _json.loads(resp.read())
            available = {m.get('name', '') for m in data.get('models', [])}
            if config.llm.model not in available:
                errors.append(
                    f"Ollama model {config.llm.model!r} not pulled. "
                    f"Run: ollama pull {config.llm.model}. "
                    f"Available models: {sorted(available)}"
                )
    except URLError as e:
        errors.append(
            f"Cannot reach Ollama at {config.llm.host}: {e}. "
            f"Start it with: systemctl start ollama"
        )
    except Exception as e:
        warnings.append(f"Ollama health check threw {type(e).__name__}: {e}")

    # --- GPU present ---
    try:
        result = subprocess.run(
            ['nvidia-smi', '--query-gpu=name,memory.total',
             '--format=csv,noheader'],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0:
            warnings.append(
                f"nvidia-smi failed (exit {result.returncode}). "
                f"Ollama will fall back to CPU - this will be glacially slow."
            )
    except FileNotFoundError:
        warnings.append(
            "nvidia-smi not in PATH. If you have an NVIDIA GPU, install drivers."
        )
    except subprocess.TimeoutExpired:
        warnings.append("nvidia-smi timed out - GPU may be hung")

    return errors, warnings
