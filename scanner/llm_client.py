"""
llm_client.py - Reliable LLM calls on top of a pluggable backend.

LLMClient wraps one model endpoint (see llm_backends.py for the wire
protocols: Ollama, and OpenAI-compatible servers such as Strata). It adds
what every call site needs and no backend provides:

RETRY STRATEGY (adaptive, based on failure mode):
    - On EMPTY response, or JSON cut off at the output limit: grow the
      output budget (reasoning models that spent it all on thinking),
      then fall back to a minimal prompt. A grown budget that the window
      cannot hold is skipped rather than sent again unchanged.
    - On BAD JSON: up to 3 nudge attempts appending the bad response + a
      "fix it" instruction, then minimal prompt
    - On EXCEPTION: pause and retry (longer pause for GPU OOM)

    Total attempts capped at 8. The ladder is identical for all backends;
    only how a context size is applied differs (below).

CONTEXT SIZING:
    Ollama allocates KV cache sized to num_ctx per parallel slot, so for
    Ollama we round num_ctx up to the next power of two above (input +
    num_predict + margin) - often the difference between fitting on one
    GPU and spilling layers into system RAM.

    OpenAI-compatible servers fix the context at launch. There the
    client instead keeps input + output inside the configured/probed
    window by clamping the output budget.

CIRCUIT BREAKER:
    A scan must neither die on a transient blip nor spend hours marking
    every function 'error' because the model server died overnight.
    Calls that fail without the server producing any content (refused
    connections, 502/503/504 from a proxy, timeouts, other HTTP errors)
    are counted. After UNAVAILABLE_THRESHOLD such calls in a row the
    endpoint is probed (GET models) until it answers or
    llm.outage_grace_seconds pass:
      * it never answers: LLMUnavailableError - the scan stops with a
        report and exit code 7, resumable;
      * it answers: the server is up but slow or erroring; the scan goes
        on, and is stopped only if SYSTEMIC_FAILURE_LIMIT calls in a row
        fail (a server that answers health checks but no request).
    A single call that succeeds resets the count.

CONTEXT OVERFLOW:
    Token counts are estimated (len/4) and real tokenizers cut dense
    code finer, so prompts are sized with a safety factor (see
    context.TOKEN_ESTIMATE_SAFETY) that grows when the server's own
    prompt_tokens show the estimate running low. A request the server
    still rejects as too long is retried with its surrounding context cut
    down ("shrink"), not failed.

ROLE ROUTING:
    LLMRouter maps roles (analysis, judge, harness, crash_triage) to
    clients, so e.g. the judge can run on a different model than the
    finder. Roles that resolve to the same endpoint share one client and
    therefore one concurrency limit.

DEBUG DUMPS:
    When config.debug.dump_llm_responses is true, every LLM exchange is
    written to {debug_dir}/<tag>.txt. Failures are always dumped (under a
    failures/ subdir) regardless of that flag.
"""

from __future__ import annotations
import asyncio
import json
import re
import subprocess
import time
import logging
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from scanner.config import LLMConfig, SamplingConfig, DebugConfig, LLM_ROLES
from scanner.context import TOKEN_ESTIMATE_SAFETY
from scanner.llm_backends import (
    LLMBackend, BackendTimeout, BackendUnavailable, ContextOverflow,
    create_backend,
)


logger = logging.getLogger(__name__)


class LLMUnavailableError(RuntimeError):
    """The model endpoint stayed unreachable; the scan cannot continue."""


# Marker key set on the fallback result when every attempt failed, so
# callers can tell "the model found nothing" from "the model never
# answered".
FAILED_KEY = "_llm_failed"


# Internal markers on a failed result: no attempt got any content from
# the server, and the last error. Removed before the result is returned.
_NO_CONTENT_KEY = "_no_content"
_LAST_ERROR_KEY = "_last_error"


def call_failed(result: Optional[dict]) -> bool:
    """True if `result` is the placeholder returned after all retries failed."""
    return result is None or bool(result.get(FAILED_KEY))


# ─── Stats ───────────────────────────────────────────────────

@dataclass
class LLMStats:
    total_requests: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    empty_responses: int = 0
    json_parse_failures: int = 0
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_duration_seconds: float = 0.0
    start_time: float = 0.0

    def __post_init__(self):
        self.start_time = time.time()

    @property
    def wall_clock_hours(self) -> float:
        return (time.time() - self.start_time) / 3600

    @property
    def requests_per_hour(self) -> float:
        if self.wall_clock_hours == 0:
            return 0
        return self.total_requests / self.wall_clock_hours

    def summary(self) -> str:
        return (
            f"req={self.total_requests} "
            f"ok={self.successful_requests} "
            f"fail={self.failed_requests} "
            f"empty={self.empty_responses} "
            f"jsonerr={self.json_parse_failures} "
            f"in_tok={self.total_input_tokens:,} "
            f"out_tok={self.total_output_tokens:,} "
            f"rate={self.requests_per_hour:.0f}/h "
            f"elapsed={self.wall_clock_hours:.1f}h"
        )


# ─── Attempt record (for consolidated error logging) ─────────

@dataclass
class AttemptRecord:
    """One attempt's outcome. Collected for the summary error log."""
    num: int
    strategy: str
    temperature: float
    num_ctx: int
    num_predict: int
    duration_s: float
    outcome: str            # "ok" | "empty" | "bad_json" | "exception"
    in_tokens: int = 0
    out_tokens: int = 0
    content_preview: str = ""
    exception: str = ""


# ─── num_ctx sizing ──────────────────────────────────────────

# The ladder has two zones:
#   - VRAM-safe zone: [4096, 8192, 16384, 32768]. These all fit on a 32GB
#     card with Q6 + 2 parallel slots (KV = 3.5 GB max).
#   - Overflow zone: [65536]. Only reached when input + num_predict forces
#     it. Uses ~7 GB KV cache → spills 3-5 GB to system RAM. Meant for
#     occasional deep-reasoning calls, not the baseline.
#
# Critical: _CTX_LADDER[-1] (the warmup ceiling) is what determines how
# Ollama allocates KV cache at model load time. That stays small so the
# model fits entirely in VRAM from the start. Ollama expands KV cache
# per-request when bigger num_ctx is requested, but doesn't shrink.
# So if you DON'T ever make a 65K call, you stay at VRAM-fit forever.
_CTX_LADDER = [4096, 8192, 16384, 32768, 65536]

# Warmup loads with this, not _CTX_LADDER[-1]. Keeps initial allocation
# in VRAM. Raised per-request by _compute_num_ctx when actually needed.
_WARMUP_NUM_CTX = 16384


def _compute_num_ctx(input_tokens: int, num_predict: int, margin: int = 512) -> int:
    """
    Round up to the next ladder step above (input + output + margin),
    capped at the last step (see the note above).
    """
    needed = input_tokens + num_predict + margin
    for step in _CTX_LADDER:
        if needed <= step:
            return step
    return _CTX_LADDER[-1]


# Section of the judge's prompt that a trimmed retry must keep.
_FINDING_HEADER = "\n## Finding to Verify"


# ─── Debug dump ──────────────────────────────────────────────

def _write_debug_dump(
    debug_dir: str,
    tag: str,
    system_prompt: str,
    user_prompt: str,
    attempts: list[AttemptRecord],
    final_outcome: str,
    parsed: Optional[dict],
) -> None:
    """Write a human-readable transcript of one analyze() call to disk."""
    try:
        # Sanitize tag into a safe filename (but allow / for subdirs)
        safe_tag = re.sub(r'[^A-Za-z0-9_\-./]', '_', tag)
        out_path = Path(debug_dir) / f"{safe_tag}.txt"
        out_path.parent.mkdir(parents=True, exist_ok=True)

        lines: list[str] = []
        lines.append(f"=== LLM exchange: {tag} ===")
        lines.append(f"Timestamp:     {time.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Final outcome: {final_outcome}")
        lines.append(f"Total attempts: {len(attempts)}")
        lines.append("")
        lines.append("--- SYSTEM PROMPT ---")
        lines.append(system_prompt)
        lines.append("")
        lines.append("--- USER PROMPT ---")
        lines.append(user_prompt)
        lines.append("")
        lines.append("--- ATTEMPTS ---")
        for a in attempts:
            lines.append(
                f"\n[attempt {a.num}] strategy={a.strategy} "
                f"temp={a.temperature} num_ctx={a.num_ctx} "
                f"num_predict={a.num_predict} "
                f"took={a.duration_s:.1f}s -> {a.outcome}"
            )
            if a.in_tokens or a.out_tokens:
                lines.append(f"  tokens: in={a.in_tokens} out={a.out_tokens}")
            if a.content_preview:
                preview = a.content_preview
                if len(preview) > 2000:
                    preview = preview[:2000] + " ... [truncated]"
                lines.append(f"  content: {preview}")
            if a.exception:
                lines.append(f"  exception: {a.exception}")
        lines.append("")
        lines.append("--- PARSED FINDINGS ---")
        if parsed is None:
            lines.append("(none - all attempts failed)")
        else:
            lines.append(json.dumps(parsed, indent=2, default=str))

        out_path.write_text("\n".join(lines), encoding="utf-8")
    except Exception as e:
        # Debug dumps must NEVER crash the scanner
        logger.debug(f"Debug dump failed for {tag}: {e}")


# ─── The client ──────────────────────────────────────────────

class LLMClient:
    """One model endpoint with retries, JSON recovery and statistics."""

    # Consecutive analyze() calls that failed without the server
    # producing any content before the endpoint is health-checked.
    UNAVAILABLE_THRESHOLD = 4
    # Consecutive such failures, with the endpoint answering health
    # checks, after which the scan stops anyway: every call is failing.
    SYSTEMIC_FAILURE_LIMIT = 24
    # Seconds between health probes while waiting out an outage.
    PROBE_INTERVAL_SECONDS = 15

    def __init__(
        self,
        config: LLMConfig,
        debug: Optional[DebugConfig] = None,
        backend: Optional[LLMBackend] = None,
    ):
        self.config = config
        self.debug = debug or DebugConfig()
        self.backend = backend or create_backend(config)
        self.semaphore = asyncio.Semaphore(max(1, config.max_concurrent_requests))
        self.stats = LLMStats()
        # Calls in a row that failed with no content from the server.
        self._failure_streak = 0
        self._next_health_check = self.UNAVAILABLE_THRESHOLD
        self._probe_lock: Optional[asyncio.Lock] = None
        # Real prompt tokens per estimated token, as last observed.
        self._token_ratio = TOKEN_ESTIMATE_SAFETY
        self._ratio_warned = False

    @property
    def model(self) -> str:
        return self.backend.model

    def context_window(self) -> int:
        """
        The window prompts are sized for, in ESTIMATED tokens' terms:
        the server's window, scaled down when its tokenizer has been seen
        to cut prompts finer than the safety factor allows for.
        """
        window = self.backend.context_window()
        if self._token_ratio > TOKEN_ESTIMATE_SAFETY:
            window = int(window * TOKEN_ESTIMATE_SAFETY / self._token_ratio)
        return window

    def _safe_tokens(self, estimated: int) -> int:
        """An estimated token count turned into a safe upper bound."""
        return int(estimated * self._token_ratio)

    def _observe_tokens(self, estimated: int, real: int) -> None:
        """Learn the real/estimated ratio from the server's usage data."""
        if estimated < 500 or real <= 0:
            return
        ratio = min(2.0, real / estimated * 1.05)
        if ratio > self._token_ratio:
            self._token_ratio = ratio
            if not self._ratio_warned and ratio > TOKEN_ESTIMATE_SAFETY:
                self._ratio_warned = True
                logger.info(
                    "%s counts %.2fx the estimated prompt tokens; prompts "
                    "are sized for that from now on.",
                    self.backend.describe(), real / estimated)

    # ── Public API ───────────────────────────────────────────

    async def analyze(
        self,
        system_prompt: str,
        user_prompt: str,
        sampling: Optional[SamplingConfig] = None,
        force_json: bool = True,
        debug_tag: Optional[str] = None,
        minimal_system_prompt: Optional[str] = None,
    ) -> dict:
        """
        Run one call. Returns the parsed JSON object, or with
        force_json=False {"raw": <text>}.

        After all retries fail the result is {"findings": [], FAILED_KEY:
        True}; test with call_failed(). Raises LLMUnavailableError when
        the endpoint has been unreachable for several calls in a row.

        debug_tag: if set and debug.dump_llm_responses is enabled, the
            full exchange is dumped to {debug_dir}/{debug_tag}.txt.
            Use slash-separated segments to organize files into subfolders
            (e.g. "pass4/memory_safety/func_123").
        minimal_system_prompt: system prompt for the last-resort
            "minimal" retry. Defaults to a short findings-schema prompt
            for JSON calls and to `system_prompt` for raw calls; pass one
            for JSON calls whose schema is not {"findings": [...]}.
        """
        sampling = sampling or SamplingConfig()

        sys_tokens = len(system_prompt) // 4
        usr_tokens = len(user_prompt) // 4
        total_tokens = sys_tokens + usr_tokens
        num_predict = sampling.num_predict
        safe_tokens = self._safe_tokens(total_tokens)

        if self.backend.per_request_context:
            num_ctx = _compute_num_ctx(safe_tokens, num_predict)
        else:
            # Fixed window: keep the output budget inside what is left.
            num_ctx = self.backend.context_window()
            room = num_ctx - safe_tokens - 256
            if room < num_predict:
                num_predict = max(512, room)

        logger.debug(
            f"LLM call [{debug_tag or '-'}]: system={sys_tokens}tok "
            f"user={usr_tokens}tok temp={sampling.temperature} "
            f"max_out={num_predict} num_ctx={num_ctx}"
        )

        if safe_tokens > num_ctx - num_predict - 256:
            logger.warning(
                f"LARGE PROMPT [{debug_tag or '-'}]: ~{total_tokens} tokens "
                f"with context {num_ctx}. Response may be truncated."
            )

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        base_options = {
            "temperature": sampling.temperature,
            "num_predict": num_predict,
            "top_p": sampling.top_p,
            "num_ctx": num_ctx,
        }

        for _ in range(2):
            async with self.semaphore:
                result = await self._call_with_recovery(
                    messages=messages,
                    base_options=base_options,
                    force_json=force_json,
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    debug_tag=debug_tag,
                    minimal_system_prompt=minimal_system_prompt,
                )
            if not result.get(_NO_CONTENT_KEY):
                return result
            result.pop(_NO_CONTENT_KEY, None)
            if not await self._after_failed_call(result.pop(_LAST_ERROR_KEY, "")):
                return result
            # The endpoint was down and came back while we waited: this
            # call deserves its answer (one more try, not a loop).
        return result

    async def _after_failed_call(self, last_error: str) -> bool:
        """
        Count a call that got no content from the server; at the
        thresholds, health-check the endpoint (see CIRCUIT BREAKER).
        Returns True if the endpoint was found down and then came back,
        i.e. the failed call is worth repeating. Raises
        LLMUnavailableError when the scan should stop.
        """
        self._failure_streak += 1
        if self._failure_streak < self._next_health_check:
            return False
        if self._probe_lock is None:
            self._probe_lock = asyncio.Lock()
        async with self._probe_lock:
            if self._failure_streak < self._next_health_check:
                return False        # a concurrent call handled it
            streak = self._failure_streak
            up_now = await self._probe()
            came_back = False
            if not up_now:
                grace = max(0, self.config.outage_grace_seconds)
                logger.error(
                    "%s: %d calls in a row failed and it does not answer a "
                    "health check (%s). Waiting up to %ds for it to come back.",
                    self.backend.describe(), streak, last_error[:200], grace)
                deadline = time.monotonic() + grace
                while time.monotonic() < deadline:
                    await asyncio.sleep(min(self.PROBE_INTERVAL_SECONDS,
                                            max(0.0, deadline - time.monotonic())))
                    if await self._probe():
                        came_back = True
                        break
                if not came_back:
                    raise LLMUnavailableError(
                        f"{self.backend.describe()} has been unreachable for "
                        f"{streak} consecutive calls and {grace}s of health "
                        f"checks (last error: {last_error[:300]}). Progress "
                        f"is saved; fix the model server and rerun with "
                        f"--resume.")
                logger.warning("%s answers again; continuing.",
                               self.backend.describe())
                self._failure_streak = 0
                self._next_health_check = self.UNAVAILABLE_THRESHOLD
                return True
            if streak >= self.SYSTEMIC_FAILURE_LIMIT:
                raise LLMUnavailableError(
                    f"{self.backend.describe()} answers health checks, but "
                    f"the last {streak} calls all failed (last error: "
                    f"{last_error[:300]}). Progress is saved; check the "
                    f"server's log (model loaded? out of memory? timeout "
                    f"too short for llm.request_timeout_seconds?) and rerun "
                    f"with --resume.")
            logger.warning(
                "%s: %d calls in a row failed (last error: %s), but it "
                "answers health checks; continuing. The failed items are "
                "retried by --resume.", self.backend.describe(), streak,
                last_error[:200])
            self._next_health_check = streak + self.UNAVAILABLE_THRESHOLD * 2
            return False

    async def _probe(self) -> bool:
        """Does the endpoint answer a cheap request at all?"""
        try:
            await asyncio.to_thread(self.backend.list_models)
            return True
        except Exception:
            return False

    # ── Retry engine ─────────────────────────────────────────

    async def _call_with_recovery(
        self,
        messages: list[dict],
        base_options: dict,
        force_json: bool,
        system_prompt: str,
        user_prompt: str,
        debug_tag: Optional[str],
        minimal_system_prompt: Optional[str] = None,
    ) -> dict:
        """
        Adaptive retry. The next strategy is chosen based on HOW the
        previous attempt failed, not just the attempt number.
        """
        # The default minimal prompt and the JSON nudges speak of a
        # {"findings": [...]} reply; calls with another schema (judge,
        # crash triage, seeds) pass their own minimal prompt.
        findings_schema = force_json and minimal_system_prompt is None
        if minimal_system_prompt is None and not force_json:
            minimal_system_prompt = system_prompt
        MAX_ATTEMPTS = 8

        empty_streak = 0       # consecutive empty responses so far
        json_nudge_count = 0   # nudge attempts made for bad JSON
        overflows = 0          # "prompt too long" rejections so far
        current_messages = list(messages)

        attempts: list[AttemptRecord] = []
        final_outcome = "exhausted"
        final_parsed: Optional[dict] = None

        # Attempt 1 is always "original". Each iteration runs one attempt
        # and decides the NEXT strategy based on this attempt's outcome.
        next_strategy = "original"

        for attempt_num in range(1, MAX_ATTEMPTS + 1):
            strategy = next_strategy

            # Build per-attempt options and messages
            options, attempt_messages = self._build_attempt(
                strategy=strategy,
                base_options=base_options,
                base_messages=messages,
                current_messages=current_messages,
                user_prompt=user_prompt,
                json_nudge_count=json_nudge_count,
                minimal_system_prompt=minimal_system_prompt,
                shrink_level=overflows,
            )
            if strategy.startswith("grow_output") and attempts and \
                    options["num_predict"] <= attempts[-1].num_predict:
                # A fixed window had no room to grow into: this would be
                # the request that just failed, sent again.
                strategy = "minimal"
                options, attempt_messages = self._build_attempt(
                    strategy=strategy,
                    base_options=base_options,
                    base_messages=messages,
                    current_messages=current_messages,
                    user_prompt=user_prompt,
                    json_nudge_count=json_nudge_count,
                    minimal_system_prompt=minimal_system_prompt,
                )

            logger.debug(
                f"  attempt {attempt_num}/{MAX_ATTEMPTS} "
                f"strategy={strategy} "
                f"temp={options['temperature']} "
                f"num_ctx={options['num_ctx']} "
                f"num_predict={options['num_predict']}"
            )

            # Execute
            self.stats.total_requests += 1
            start = time.time()
            record = AttemptRecord(
                num=attempt_num,
                strategy=strategy,
                temperature=options['temperature'],
                num_ctx=options['num_ctx'],
                num_predict=options['num_predict'],
                duration_s=0.0,
                outcome="pending",
            )

            try:
                result = await asyncio.to_thread(
                    self.backend.chat,
                    attempt_messages,
                    temperature=options['temperature'],
                    top_p=options['top_p'],
                    max_tokens=options['num_predict'],
                    want_json=force_json,
                    num_ctx=options['num_ctx'],
                )
                record.duration_s = time.time() - start
                record.in_tokens = result.prompt_tokens
                record.out_tokens = result.completion_tokens
                self._observe_tokens(
                    sum(len(m["content"]) for m in attempt_messages) // 4,
                    result.prompt_tokens)

                self.stats.total_duration_seconds += record.duration_s
                self.stats.total_input_tokens += record.in_tokens
                self.stats.total_output_tokens += record.out_tokens

                content = result.content.strip()
                thinking = result.thinking.strip()
                record.content_preview = content[:500]

                # EMPTY
                if not content:
                    empty_streak += 1
                    self.stats.empty_responses += 1
                    record.outcome = "empty"
                    # If the model produced thinking tokens but no visible
                    # content, our think=False setting was ignored or the
                    # thinking exhausted num_predict. Record this so the
                    # debug dump shows the actual output.
                    if thinking:
                        preview = thinking[:500]
                        record.content_preview = (
                            f"[thinking-only output, {len(thinking)} chars]: "
                            f"{preview}"
                        )
                    attempts.append(record)
                    next_strategy = self._next_on_empty(empty_streak)
                    await asyncio.sleep(1)
                    continue

                # We got content - break the empty streak
                empty_streak = 0

                # RAW MODE - no JSON parse needed
                if not force_json:
                    record.outcome = "ok"
                    attempts.append(record)
                    self.stats.successful_requests += 1
                    final_parsed = {"raw": content}
                    final_outcome = "ok"
                    break

                # PARSE JSON
                parsed = self._extract_json(content)
                if parsed is not None:
                    record.outcome = "ok"
                    attempts.append(record)
                    self.stats.successful_requests += 1
                    final_parsed = parsed
                    final_outcome = "ok"
                    break

                # BAD JSON
                self.stats.json_parse_failures += 1
                record.outcome = "bad_json"
                attempts.append(record)

                if result.finish_reason == "length":
                    # Cut off at the output limit, not malformed: asking
                    # it to fix the JSON gets the same truncation again.
                    empty_streak += 1
                    next_strategy = self._next_on_empty(empty_streak)
                    continue

                # Append bad response + nudge instruction for the next attempt
                current_messages = list(messages) + [
                    {"role": "assistant", "content": content},
                    {"role": "user", "content": self._json_nudge_text(
                        json_nudge_count, findings_schema
                    )},
                ]
                json_nudge_count += 1
                next_strategy = self._next_on_bad_json(json_nudge_count)
                continue

            except Exception as e:
                record.duration_s = time.time() - start
                record.outcome = (
                    "overflow" if isinstance(e, ContextOverflow)
                    else "timeout" if isinstance(e, BackendTimeout)
                    else "unavailable" if isinstance(e, BackendUnavailable)
                    else "exception"
                )
                record.exception = f"{type(e).__name__}: {e!r}"
                attempts.append(record)

                if record.outcome == "overflow":
                    # Too long for the window after all: cut the
                    # surrounding context down and send it again.
                    overflows += 1
                    if not self.backend.per_request_context:
                        # The prompt was at least window - output tokens
                        # long: the estimate ran low, so learn from it.
                        self._observe_tokens(
                            sum(len(m["content"]) for m in attempt_messages) // 4,
                            options["num_ctx"] - options["num_predict"])
                    next_strategy = "shrink" if overflows <= 2 else "minimal"
                    continue

                err_str = str(e).lower()
                is_oom = "out of memory" in err_str or "cuda" in err_str
                if is_oom:
                    logger.error(
                        f"  GPU OOM on attempt {attempt_num}, pausing 30s..."
                    )
                    await asyncio.sleep(30)
                else:
                    # Normal backoff
                    idx = min(
                        attempt_num - 1,
                        len(self.config.retry_backoff_seconds) - 1,
                    )
                    await asyncio.sleep(
                        self.config.retry_backoff_seconds[idx]
                    )

                # A dead endpoint will not come back within one ladder:
                # three transport failures in a row end this call (the
                # circuit breaker in analyze() takes it from there).
                transport = ("unavailable", "timeout")
                if (len(attempts) >= 3 and
                        all(a.outcome in transport for a in attempts[-3:])):
                    break

                # Treat exceptions like empties for strategy selection,
                # but retry the same request after a pure transport error,
                # and a smaller one after a second timeout in a row.
                if record.outcome == "unavailable":
                    next_strategy = strategy
                elif record.outcome == "timeout":
                    repeated = len(attempts) >= 2 and attempts[-2].outcome == "timeout"
                    next_strategy = "minimal" if repeated else strategy
                else:
                    next_strategy = self._next_on_empty(empty_streak + 1)
                continue

        # Loop exited. Either we broke (success) or ran out of attempts.
        no_content = False
        if final_parsed is None:
            self.stats.failed_requests += 1
            final_outcome = self._classify_final(attempts)
            self._log_final_failure(debug_tag, attempts, final_outcome)
            final_parsed = {"findings": [], FAILED_KEY: True}
            # Not one attempt got an answer from the model: a server or
            # transport problem, which the circuit breaker counts.
            no_content = all(a.outcome in ("unavailable", "timeout", "exception")
                             for a in attempts)
        else:
            self._failure_streak = 0
            self._next_health_check = self.UNAVAILABLE_THRESHOLD

        # Debug dump (regardless of success/fail, if enabled)
        if self.debug.dump_llm_responses and debug_tag:
            _write_debug_dump(
                debug_dir=self.debug.debug_dir,
                tag=debug_tag,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                attempts=attempts,
                final_outcome=final_outcome,
                parsed=final_parsed if final_outcome == "ok" else None,
            )
        elif self.debug.dump_failures_only and debug_tag \
                and final_outcome != "ok":
            # Always dump failures even if full dumping is off
            _write_debug_dump(
                debug_dir=self.debug.debug_dir,
                tag=f"failures/{debug_tag}",
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                attempts=attempts,
                final_outcome=final_outcome,
                parsed=None,
            )

        if no_content:
            final_parsed[_NO_CONTENT_KEY] = True
            final_parsed[_LAST_ERROR_KEY] = attempts[-1].exception if attempts else ""
        return final_parsed

    # ── Strategy picking ─────────────────────────────────────

    @staticmethod
    def _next_on_empty(empty_streak: int) -> str:
        """
        Choose the next strategy after an empty response.

        For reasoning models (think=True), empty responses usually mean
        the model exhausted num_predict on its thinking chain before
        emitting the JSON. The fix is MORE tokens, not fewer.
        So the ladder progression is:
          1. grow_output  - 2x num_predict (may push num_ctx up a step)
          2. grow_output_2 - 4x num_predict (last VRAM-safe step)
          3. minimal      - drop reasoning, short prompt, fits anywhere
        """
        if empty_streak == 1:
            return "grow_output"      # 2x num_predict
        if empty_streak == 2:
            return "grow_output_2"    # 4x num_predict
        return "minimal"              # give up on reasoning, small prompt

    @staticmethod
    def _next_on_bad_json(nudges_done: int) -> str:
        """
        Choose the next strategy after a bad-JSON response.

        Three nudge attempts at increasing firmness, then minimal prompt.
        """
        if nudges_done <= 3:
            return f"json_nudge_{nudges_done}"
        return "minimal"

    def _build_attempt(
        self,
        strategy: str,
        base_options: dict,
        base_messages: list[dict],
        current_messages: list[dict],
        user_prompt: str,
        json_nudge_count: int,
        minimal_system_prompt: Optional[str] = None,
        shrink_level: int = 0,
    ) -> tuple[dict, list[dict]]:
        """Return (options, messages) for the given strategy."""
        options = dict(base_options)
        fixed_window = not self.backend.per_request_context

        if strategy == "original":
            return options, list(base_messages)

        if strategy == "shrink":
            # The server said the prompt does not fit: keep the target
            # and the task, cut the surrounding context to 60% per try.
            target = int(len(user_prompt) * (0.6 ** max(1, shrink_level)))
            messages = [dict(m) for m in base_messages]
            messages[-1]["content"] = self._shrink_user_prompt(user_prompt, target)
            self._fit_context(options, messages, fixed_window)
            return options, messages

        if strategy == "grow_output":
            # Give the model more room for thinking + answer. Recompute
            # num_ctx based on the new num_predict; may cross a ladder step.
            options["num_predict"] = options["num_predict"] * 2
            self._fit_context(options, base_messages, fixed_window)
            return options, list(base_messages)

        if strategy == "grow_output_2":
            # Final reasoning-room attempt before falling back to minimal.
            # 4x the original num_predict lands us in the 65K overflow zone
            # for typical prompts - intentional, as a last resort before
            # abandoning the reasoning chain entirely.
            options["num_predict"] = options["num_predict"] * 4
            self._fit_context(options, base_messages, fixed_window)
            return options, list(base_messages)

        if strategy.startswith("json_nudge_"):
            # current_messages already has the bad response + nudge appended
            options["temperature"] = min(
                0.5, 0.2 + 0.1 * (json_nudge_count - 1)
            )
            return options, list(current_messages)

        if strategy == "minimal":
            short_system = (
                "You are a security auditor. Analyze code for "
                "vulnerabilities. Respond ONLY with JSON: "
                '{"findings": []} if none, or '
                '{"findings": [{"cwe_id":"CWE-XXX","severity":"HIGH",'
                '"description":"...","exploit_scenario":"...",'
                '"affected_lines":"1:5","confidence":0.8,'
                '"suggested_fix":"..."}]} if found.'
            )
            if minimal_system_prompt is not None:
                short_system = minimal_system_prompt
            trimmed_user = self._trim_user_prompt(user_prompt, max_chars=6000)
            options["temperature"] = 0.3
            if not fixed_window:
                options["num_ctx"] = max(4096, min(options["num_ctx"], 8192))
            options["num_predict"] = min(options["num_predict"], 2048)
            return options, [
                {"role": "system", "content": short_system},
                {"role": "user", "content": trimmed_user},
            ]

        # Unknown strategy - fall through to original
        return options, list(base_messages)

    def _fit_context(self, options: dict, messages: list[dict], fixed_window: bool) -> None:
        """
        After changing num_predict: for Ollama pick the ladder step that
        fits; for a fixed-window server shrink the output budget to fit.
        """
        input_tokens = self._safe_tokens(sum(len(m["content"]) // 4 for m in messages))
        if fixed_window:
            room = options["num_ctx"] - input_tokens - 256
            options["num_predict"] = max(512, min(options["num_predict"], room))
        else:
            options["num_ctx"] = _compute_num_ctx(
                input_tokens, options["num_predict"]
            )

    @staticmethod
    def _shrink_user_prompt(user_prompt: str, max_chars: int) -> str:
        """
        Cut a rich prompt down to about `max_chars` by shortening the
        surrounding-context section at its front, keeping the target,
        the finding (for a judge) and the task intact. Falls back to
        _trim_user_prompt when there is no such section.
        """
        if len(user_prompt) <= max_chars:
            return user_prompt
        starts = [p for p in (user_prompt.find(m) for m in (
            "\n## Target Function", "\n## Code Context", "## Function Body"))
            if p > 0]
        if not starts:
            return LLMClient._trim_user_prompt(user_prompt, max_chars)
        boundary = min(starts)
        head, tail = user_prompt[:boundary], user_prompt[boundary:]
        room = max_chars - len(tail) - 120
        if room < 200:
            return LLMClient._trim_user_prompt(user_prompt, max_chars)
        cut = head.rfind("\n", 0, room)
        head = head[:cut if cut > 0 else room]
        if head.count("```") % 2:
            head += "\n```"
        return (head + "\n[... surrounding context cut to fit the model's "
                "context window ...]\n" + tail)

    @staticmethod
    def _trim_user_prompt(user_prompt: str, max_chars: int) -> str:
        """
        Trim a user prompt for a retry with a small budget, keeping what
        matters most: the code under analysis, and for the judge the
        finding being judged.

        The prompt builders mark the target code with a "## Function
        Body" header. Context placed before it (file, headers, callers)
        is dropped first; if the remainder is still too long, the long
        per-lens instructions after the code are replaced by a one-line
        task, and only then is the code itself cut.
        """
        if len(user_prompt) <= max_chars:
            return user_prompt

        body_start = user_prompt.find("## Function Body")
        if body_start == -1:
            return user_prompt[:max_chars] + "\n[... truncated for retry ...]"

        tail = user_prompt[body_start:]
        if len(tail) <= max_chars:
            return tail

        # Cut at the first section after the code.
        body_end = len(tail)
        for marker in ("\n## Findings From Previous", "\n## Your Task",
                       "\n## Functions That Call", "\n## Functions This One Calls",
                       _FINDING_HEADER):
            pos = tail.find(marker)
            if pos != -1:
                body_end = min(body_end, pos)
        finding = ""
        pos = tail.find(_FINDING_HEADER)
        if pos != -1:
            end = min((p for p in (tail.find(m, pos + 1) for m in (
                "\n## Other Findings", "\n## Your Task")) if p != -1),
                default=len(tail))
            finding = tail[pos:end][:max_chars // 3]
        task = ("\n\n## Your Task\nAnalyze the function above and respond "
                "with the JSON object described in the system prompt.")
        body = tail[:body_end]
        room = max_chars - len(task) - len(finding)
        if len(body) > room:
            body = body[:room] + "\n[... truncated for retry ...]\n```"
        return body + finding + task

    @staticmethod
    def _json_nudge_text(nudge_index: int, findings_schema: bool = True) -> str:
        """Escalating firmness for successive JSON nudges."""
        if nudge_index == 0:
            return (
                "That response was not valid JSON. Respond ONLY with a JSON "
                'object. Start with { and end with }. No markdown fences, '
                "no prose, no explanation."
            )
        if not findings_schema:
            # Not a findings reply: an empty findings list would parse
            # and then be useless (a judge reply without a verdict).
            return (
                "Still not valid JSON. Reply with ONLY the JSON object your "
                "instructions describe, with every field they require. Do "
                "not wrap it in code fences. Do not explain."
            )
        if nudge_index == 1:
            return (
                "Still not valid JSON. You MUST respond with only a JSON "
                'object of the form {"findings": [...]}. No other text. '
                "If you found no vulnerabilities, the correct response is "
                'exactly: {"findings": []}'
            )
        return (
            "Your previous responses have not been parseable JSON. "
            "Ignore everything else and reply with ONLY this literal text "
            'if there are no findings: {"findings": []}  '
            "Otherwise reply with one JSON object containing a findings "
            "array. Do not wrap it in code fences. Do not explain."
        )

    # ── Final-failure reporting ──────────────────────────────

    @staticmethod
    def _classify_final(attempts: list[AttemptRecord]) -> str:
        """Summarize why we ended up giving up."""
        outcomes = [a.outcome for a in attempts]
        if not outcomes:
            return "no_attempts"
        if all(o == "empty" for o in outcomes):
            return "all_empty"
        if all(o == "unavailable" for o in outcomes):
            return "unavailable"
        if all(o in ("unavailable", "timeout") for o in outcomes):
            return "unreachable_or_timeout"
        if all(o in ("exception", "unavailable", "timeout", "overflow") for o in outcomes):
            return "all_exceptions"
        if outcomes.count("bad_json") >= 3:
            return "json_unparseable"
        return "mixed_failures"

    def _log_final_failure(
        self,
        debug_tag: Optional[str],
        attempts: list[AttemptRecord],
        final_outcome: str,
    ) -> None:
        """
        ONE consolidated error line per failed analyze() call. The per-attempt
        log lines were DEBUG (not ERROR), and the full transcript is in the
        .txt dump under failures/.
        """
        empties = sum(1 for a in attempts if a.outcome == "empty")
        bad_json = sum(1 for a in attempts if a.outcome == "bad_json")
        excs = sum(
            1 for a in attempts
            if a.outcome in ("exception", "unavailable", "timeout", "overflow")
        )

        tag_part = f" [{debug_tag}]" if debug_tag else ""

        # Show the last non-empty content we saw, if any
        last_content = ""
        for a in reversed(attempts):
            if a.content_preview:
                last_content = a.content_preview[:120]
                break

        if last_content:
            logger.error(
                f"LLM gave up after {len(attempts)} attempts{tag_part}: "
                f"reason={final_outcome} "
                f"(empty={empties} bad_json={bad_json} exc={excs}). "
                f"Last content: {last_content!r}"
            )
        else:
            logger.error(
                f"LLM gave up after {len(attempts)} attempts{tag_part}: "
                f"reason={final_outcome} "
                f"(empty={empties} bad_json={bad_json} exc={excs}). "
                f"No content received in any attempt. "
                + (
                    f"Endpoint unreachable: {attempts[-1].exception[:200]}"
                    if final_outcome in ("unavailable", "unreachable_or_timeout") else
                    "Likely CPU offload, OOM, or reasoning that exhausted "
                    "the output budget. Check the model server's logs."
                )
            )

        if self.debug.debug_dir and debug_tag and \
                (self.debug.dump_llm_responses or self.debug.dump_failures_only):
            logger.error(
                f"  -> debug dump: "
                f"{Path(self.debug.debug_dir) / 'failures' / debug_tag}.txt"
            )

    # ── JSON extraction ──────────────────────────────────────

    @staticmethod
    def _extract_json(text: str) -> Optional[dict]:
        """
        The JSON object in a model reply, or None. Always a dict: callers
        do result.get(...), so a reply that parses as a list, a string or
        a number is not an answer (a bare list of finding objects is
        taken as the findings list it evidently is).
        """
        parsed = LLMClient._extract_json_value(text)
        if isinstance(parsed, dict):
            return parsed
        if isinstance(parsed, list) and parsed and all(isinstance(x, dict) for x in parsed):
            return {"findings": parsed}
        if isinstance(parsed, list) and not parsed:
            return {"findings": []}
        return None

    @staticmethod
    def _extract_json_value(text: str):
        if not text:
            return None

        text = text.strip()

        # Direct parse
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass

        # Strip code fences
        if text.startswith("```"):
            lines = text.split("\n")
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            stripped = "\n".join(lines).strip()
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                pass

        # Find outermost braces
        first = text.find("{")
        last = text.rfind("}")
        if first != -1 and last > first:
            try:
                return json.loads(text[first:last + 1])
            except json.JSONDecodeError:
                pass

        # Regex for findings block
        match = re.search(
            r'\{\s*"findings"\s*:\s*\[.*?\]\s*\}',
            text,
            re.DOTALL,
        )
        if match:
            try:
                return json.loads(match.group())
            except json.JSONDecodeError:
                pass

        return None

    # ── Health / warmup / GPU placement ──────────────────────

    async def warmup(self) -> bool:
        """
        Load the model with one tiny request.

        For Ollama this must pass num_ctx: otherwise Ollama loads the
        model with its default context length (131072 for Gemma), which
        pre-allocates KV cache for 128K+ tokens across
        OLLAMA_NUM_PARALLEL slots and forces CPU offload for the rest of
        the process lifetime. Fixed-window servers ignore num_ctx.
        """
        logger.info(f"Warming up {self.backend.describe()}...")
        try:
            result = await asyncio.to_thread(
                self.backend.chat,
                [{"role": "user",
                  "content": 'Say the word "ready" and nothing else.'}],
                temperature=0.3,
                top_p=0.9,
                # Room for a reasoning model to think briefly first.
                max_tokens=64,
                want_json=False,
                num_ctx=_WARMUP_NUM_CTX,
            )
            logger.info(
                f"Model loaded. Response: {result.content.strip()[:80]!r} "
                f"(context window: {self.context_window()} tokens)"
            )
            return True
        except Exception as e:
            logger.error(
                f"Model warmup failed: {type(e).__name__}: {e}\n"
                f"{traceback.format_exc()}"
            )
            return False

    async def health_check(self) -> bool:
        """Check the endpoint is up and settle the model name."""
        try:
            await asyncio.to_thread(self.backend.resolve_model)
            return True
        except Exception as e:
            logger.error(f"LLM health check failed: {e}")
            return False

    async def check_gpu_placement(self) -> None:
        """
        Parse `ollama ps` to detect CPU offload. Logs a prominent ERROR
        if the model isn't 100% on GPU. This is the diagnostic you want
        after any model or quantization change. Ollama only: other
        servers have no comparable command, so check their own status
        output (e.g. `strata launch --status`).
        """
        if self.backend.name != "ollama":
            return
        try:
            result = await asyncio.to_thread(
                subprocess.run,
                ["ollama", "ps"],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except OSError:
            logger.warning(
                "`ollama` CLI could not be run, can't verify GPU placement."
            )
            return
        except subprocess.TimeoutExpired:
            logger.warning("`ollama ps` timed out after 10s.")
            return
        except Exception as e:
            logger.warning(
                f"Could not run `ollama ps`: {type(e).__name__}: {e}"
            )
            return

        if result.returncode != 0:
            logger.warning(
                f"`ollama ps` exited {result.returncode}: "
                f"{result.stderr.strip()[:200]}"
            )
            return

        # Parse: header row then one row per loaded model
        lines = [ln for ln in result.stdout.splitlines() if ln.strip()]
        model_line = next(
            (ln for ln in lines[1:] if self.model in ln),
            None,
        )

        if not model_line:
            logger.warning(
                f"Model {self.model!r} not listed in `ollama ps`. "
                f"It may have unloaded between warmup and this check, "
                f"or the model name may not match exactly."
            )
            return

        # Ollama prints 'PROCESSOR' like '100% GPU' or '50%/50% CPU/GPU'
        # or '100% CPU'
        if "100% GPU" in model_line and "CPU" not in model_line:
            logger.info(f"GPU placement OK (100% GPU): {model_line.strip()}")
            return

        if "CPU" in model_line and "GPU" in model_line:
            bar = "=" * 72
            logger.error(bar)
            logger.error(
                "  MODEL IS SPLIT BETWEEN CPU AND GPU - THIS IS WHY IT'S SLOW"
            )
            logger.error(f"  ollama ps: {model_line.strip()}")
            logger.error(
                "  Each layer on CPU is roughly 50-100x slower than a GPU "
                "layer. Long prompts will frequently time out empty."
            )
            logger.error("  FIXES (in order of impact):")
            logger.error(
                "    1. Use a smaller quant: `ollama pull gemma4:31b` "
                "(Q4_K_M ~18GB) vs Q6 (~26GB)"
            )
            logger.error(
                "    2. Reduce OLLAMA_NUM_PARALLEL in "
                "/etc/systemd/system/ollama.service.d/override.conf "
                "(each slot duplicates KV cache)"
            )
            logger.error(
                "    3. We now adapt num_ctx per-request; very long prompts "
                "still reserve more, so consider tightening max_group_tokens"
            )
            logger.error(bar)
            return

        if "100% CPU" in model_line or (
            "CPU" in model_line and "GPU" not in model_line
        ):
            bar = "=" * 72
            logger.error(bar)
            logger.error(
                "  MODEL IS RUNNING ENTIRELY ON CPU."
            )
            logger.error(f"  ollama ps: {model_line.strip()}")
            logger.error("")
            logger.error(
                "  This means OLLAMA ISN'T USING THE GPU AT ALL, which is"
            )
            logger.error(
                "  different from a partial CPU/GPU split. Common causes:"
            )
            logger.error("")
            logger.error(
                "  1. OLLAMA VERSION too old for your GPU architecture."
            )
            logger.error(
                "     RTX 50-series (Blackwell) needs Ollama >= 0.5.7."
            )
            logger.error("     Upgrade:  curl -fsSL https://ollama.com/install.sh | sh")
            logger.error("               sudo systemctl restart ollama")
            logger.error("")
            logger.error(
                "  2. OLLAMA CAN'T FIND CUDA LIBRARIES. Check startup logs:"
            )
            logger.error(
                "     sudo journalctl -u ollama -b | grep -iE 'gpu|cuda|library'"
            )
            logger.error(
                "     Look for 'no compatible GPUs', 'CUDA ... init failure',"
            )
            logger.error(
                "     or 'could not load libcudart'."
            )
            logger.error("")
            logger.error(
                "  3. DRIVER/RUNTIME MISMATCH. Verify `nvidia-smi` works and"
            )
            logger.error(
                "     Ollama's service user can access the GPU:"
            )
            logger.error(
                "     sudo -u $(systemctl show -p User ollama --value) nvidia-smi"
            )
            logger.error(bar)
            return

        # Unknown format - log it so we can debug later
        logger.warning(
            f"Could not parse PROCESSOR column from `ollama ps`: "
            f"{model_line.strip()}"
        )


# ─── Role routing ────────────────────────────────────────────

class LLMRouter:
    """
    Maps roles to clients.

    Roles (config.LLM_ROLES):
        analysis      - Passes 4-6 and variant analysis
        judge         - Pass 7 verification
        harness       - fuzz harness writing, compile fixes, seeds
        crash_triage  - root-causing sanitizer crashes

    Roles whose resolved (backend, endpoint, model) are identical share
    one LLMClient, and with it one semaphore: the concurrency limit is a
    property of the server, not of the role.
    """

    def __init__(self, config: LLMConfig, debug: Optional[DebugConfig] = None):
        self._clients: dict[tuple, LLMClient] = {}
        self._by_role: dict[str, LLMClient] = {}
        for role in LLM_ROLES:
            resolved = config.for_role(role)
            key = (resolved.backend, resolved.endpoint, resolved.model)
            if key not in self._clients:
                self._clients[key] = LLMClient(resolved, debug=debug)
            self._by_role[role] = self._clients[key]

    @classmethod
    def single(cls, client: LLMClient) -> "LLMRouter":
        """A router that sends every role to one existing client."""
        router = cls.__new__(cls)
        router._clients = {("single",): client}
        router._by_role = {role: client for role in LLM_ROLES}
        return router

    def client(self, role: str) -> LLMClient:
        return self._by_role[role]

    def clients(self) -> list[LLMClient]:
        return list(self._clients.values())

    def judge_is_independent(self) -> bool:
        """True if the judge runs on a different model than the finder."""
        return self._by_role["judge"] is not self._by_role["analysis"]

    async def startup(self) -> Optional[str]:
        """
        Health-check and warm up every distinct endpoint.
        Returns None on success, or an error message.
        """
        for client in self.clients():
            if not await client.health_check():
                return f"health check failed for {client.backend.describe()}"
            if not await client.warmup():
                return f"warmup failed for {client.backend.describe()}"
            await client.check_gpu_placement()
        return None

    def describe(self) -> str:
        parts = []
        for role in LLM_ROLES:
            parts.append(f"{role}={self._by_role[role].backend.describe()}")
        return "; ".join(parts)

    def stats_summary(self) -> str:
        return " | ".join(
            f"[{c.model}] {c.stats.summary()}" for c in self.clients()
        )
