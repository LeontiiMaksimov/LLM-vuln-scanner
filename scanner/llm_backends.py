"""
llm_backends.py - Wire protocols for the model servers the scanner can use.

A backend does exactly one thing: turn (messages, sampling) into a
ChatResult. Everything that makes LLM calls reliable - the retry ladder,
JSON recovery, debug dumps, statistics - lives one layer up in
llm_client.py and is shared by all backends.

Two backends are implemented:

OllamaBackend
    The Ollama native API through the `ollama` Python package. Supports
    per-request num_ctx (the adaptive KV-cache sizing in llm_client.py)
    and the `think` switch.

OpenAICompatBackend
    Any server that speaks the OpenAI chat-completions protocol under
    /v1: Strata, llama.cpp server, vLLM, LM Studio, hosted endpoints.
    Implemented on the standard library (urllib) - the protocol is one
    POST and one GET, which does not justify a dependency.

    Things that vary between such servers are handled by trying the
    capable form first and remembering when the server rejects it:
      * response_format={"type": "json_object"}  (llm.json_mode)
      * max_tokens vs max_completion_tokens
    Reasoning text is read from `reasoning_content` (Strata, llama.cpp,
    vLLM), `reasoning`, or an inline <think>...</think> block.

All backend methods are synchronous and are called through
asyncio.to_thread by the client.
"""

from __future__ import annotations
import inspect
import json
import logging
import re
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

from scanner.config import DEFAULT_BASE_URLS, LLMConfig


logger = logging.getLogger(__name__)

# Used when an OpenAI-compatible server does not say how large its
# context is and the config does not either. Deliberately conservative:
# under-using a large window costs some context, overrunning a small one
# costs the whole request.
FALLBACK_CONTEXT_WINDOW = 32768

# What the Ollama backend assumes when llm.context_window is 0: the
# VRAM-safe ceiling of the adaptive num_ctx ladder.
OLLAMA_DEFAULT_CONTEXT_WINDOW = 16384


@dataclass
class ChatResult:
    content: str
    thinking: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    finish_reason: str = ""


class BackendError(Exception):
    """A request the server answered with an error status."""

    def __init__(self, message: str, status: Optional[int] = None, body: str = ""):
        super().__init__(message)
        self.status = status
        self.body = body


class BackendUnavailable(BackendError):
    """
    The model server could not be reached: connection refused or reset,
    DNS failure, or a gateway in front of it answering 502/503/504.
    """


class BackendTimeout(BackendUnavailable):
    """
    The server accepted the request but did not answer within
    llm.request_timeout_seconds. Unlike a refused connection this does
    not mean it is down: it may be busy or the request may be very long.
    """


class ContextOverflow(BackendError):
    """The server rejected the request as larger than its context window."""


# HTTP statuses that mean "nothing is serving behind this address right
# now", typically from a proxy or load balancer in front of the model.
_GATEWAY_STATUSES = (502, 503, 504)

# How servers word "the prompt does not fit": llama.cpp ("exceeds the
# available context size", "n_ctx"), vLLM/OpenAI ("maximum context
# length", "reduce the length"), others ("prompt is too long", "too many
# tokens"). Matched case-insensitively against the error body.
_OVERFLOW_TEXT = re.compile(
    r'context (?:size|length|window)|maximum context|n_ctx|'
    r'too (?:long|many tokens)|exceeds? (?:the )?(?:available |max)|'
    r'reduce the length|input is too large|prompt.{0,40}too (?:long|large)',
    re.IGNORECASE)


def is_context_overflow(status: Optional[int], body: str) -> bool:
    """True if an error response says the request exceeded the window."""
    return status in (400, 413, 422, 500) and bool(_OVERFLOW_TEXT.search(body or ""))


_THINK_BLOCK = re.compile(r'^\s*<think>(.*?)</think>\s*', re.DOTALL)


def split_inline_thinking(content: str) -> tuple[str, str]:
    """
    Separate a leading <think>...</think> block from the answer.

    Servers without a reasoning parser return the model's reasoning
    inline. Returns (answer, thinking). An unterminated <think> means the
    token budget ran out mid-thought: the answer is then empty.
    """
    m = _THINK_BLOCK.match(content)
    if m:
        return content[m.end():], m.group(1).strip()
    stripped = content.lstrip()
    if stripped.startswith("<think>"):
        return "", stripped[len("<think>"):].strip()
    return content, ""


# ─── Base class ──────────────────────────────────────────────

class LLMBackend:
    """Interface every backend implements."""

    name = "base"
    # True if the backend sizes the context per request (Ollama num_ctx).
    per_request_context = False

    def __init__(self, config: LLMConfig):
        self.config = config
        self.model = config.model

    def chat(
        self,
        messages: list[dict],
        *,
        temperature: float,
        top_p: float,
        max_tokens: int,
        want_json: bool,
        num_ctx: Optional[int] = None,
    ) -> ChatResult:
        raise NotImplementedError

    def list_models(self) -> list[str]:
        raise NotImplementedError

    def context_window(self) -> int:
        raise NotImplementedError

    def resolve_model(self) -> str:
        """
        Settle which model to use and check that the server has it.
        Raises BackendError with an actionable message otherwise.
        """
        raise NotImplementedError

    def describe(self) -> str:
        return f"{self.name}:{self.model or '<server default>'} @ {self.config.endpoint}"


# ─── Ollama ──────────────────────────────────────────────────

def ollama_model_pulled(model: str, available) -> bool:
    """Ollama runs "gemma3" as "gemma3:latest", and lists it that way."""
    names = set(available)
    return model in names or (':' not in model and f"{model}:latest" in names)


class OllamaBackend(LLMBackend):
    name = "ollama"
    per_request_context = True

    def __init__(self, config: LLMConfig):
        super().__init__(config)
        self._client = None
        self._supports_think = False

    def _get_client(self):
        """
        Import and construct lazily so that OpenAI-compatible-only
        installs neither need the `ollama` package nor pay for it.
        """
        if self._client is None:
            try:
                import ollama
            except ImportError as e:
                raise BackendError(
                    "llm.backend is 'ollama' but the `ollama` Python "
                    "package is not installed. Run: pip install ollama"
                ) from e
            self._client = ollama.Client(
                host=self.config.host,
                timeout=self.config.request_timeout_seconds,
            )
            try:
                self._supports_think = (
                    'think' in inspect.signature(self._client.chat).parameters
                )
            except (ValueError, TypeError):
                self._supports_think = False
            if not self._supports_think:
                logger.warning(
                    "Installed ollama Python client does not support the "
                    "'think' parameter. Reasoning models may return empty "
                    "content because reasoning consumes the token budget. "
                    "Upgrade with: pip install -U ollama"
                )
        return self._client

    def chat(self, messages, *, temperature, top_p, max_tokens, want_json,
             num_ctx=None) -> ChatResult:
        options = {
            "temperature": temperature,
            "top_p": top_p,
            "num_predict": max_tokens,
        }
        if num_ctx:
            options["num_ctx"] = num_ctx
        kwargs = {
            "model": self.model,
            "messages": messages,
            "options": options,
            "keep_alive": self.config.keep_alive,
        }
        client = self._get_client()
        if self._supports_think:
            kwargs["think"] = self.config.think
        try:
            response = client.chat(**kwargs)
        except TimeoutError as e:
            raise BackendTimeout(
                f"Ollama at {self.config.host} did not answer within "
                f"{self.config.request_timeout_seconds}s: {e}") from e
        except (ConnectionError, OSError) as e:
            raise BackendUnavailable(
                f"Cannot reach Ollama at {self.config.host}: {e}"
            ) from e
        except Exception as e:
            # httpx transport errors are not OSError subclasses; classify
            # them by name so the dependency stays optional here.
            kind = type(e).__name__
            if kind in ("ReadTimeout", "WriteTimeout", "PoolTimeout"):
                raise BackendTimeout(
                    f"Ollama at {self.config.host} did not answer within "
                    f"{self.config.request_timeout_seconds}s: {e!r}") from e
            if kind in ("ConnectError", "ConnectTimeout", "RemoteProtocolError",
                        "ReadError"):
                raise BackendUnavailable(
                    f"Cannot reach Ollama at {self.config.host}: {e!r}"
                ) from e
            status = getattr(e, "status_code", None)
            text = str(getattr(e, "error", "") or e)
            if status in _GATEWAY_STATUSES:
                raise BackendUnavailable(
                    f"Ollama at {self.config.host} answered HTTP {status}: "
                    f"{text[:300]}", status=status, body=text) from e
            if isinstance(status, int):
                raise BackendError(
                    f"Ollama at {self.config.host} answered HTTP {status}: "
                    f"{text[:300]}", status=status, body=text) from e
            raise
        message = response.message
        return ChatResult(
            content=message.content or "",
            thinking=getattr(message, 'thinking', None) or "",
            prompt_tokens=getattr(response, 'prompt_eval_count', 0) or 0,
            completion_tokens=getattr(response, 'eval_count', 0) or 0,
            finish_reason=getattr(response, 'done_reason', "") or "",
        )

    def list_models(self) -> list[str]:
        try:
            listing = self._get_client().list()
        except BackendError:
            raise
        except Exception as e:
            raise BackendUnavailable(
                f"Cannot reach Ollama at {self.config.host}: {e!r}. "
                f"Start it with: systemctl start ollama"
            ) from e
        return [m.model for m in listing.models]

    def resolve_model(self) -> str:
        available = self.list_models()
        if not ollama_model_pulled(self.model, available):
            raise BackendError(
                f"Ollama model {self.model!r} is not pulled. "
                f"Run: ollama pull {self.model}. Available: {sorted(available)}"
            )
        return self.model

    def context_window(self) -> int:
        return self.config.context_window or OLLAMA_DEFAULT_CONTEXT_WINDOW


# ─── OpenAI-compatible (Strata, llama.cpp, vLLM, LM Studio, ...) ─

class OpenAICompatBackend(LLMBackend):
    name = "openai"

    # Status codes that mean "I do not understand this request field",
    # as opposed to "the request failed".
    _REJECTED_FIELD_STATUSES = (400, 404, 415, 422, 501)

    def __init__(self, config: LLMConfig):
        super().__init__(config)
        self.name = config.backend
        base = (config.base_url or DEFAULT_BASE_URLS[config.backend]).rstrip('/')
        # Accept both http://host:port and http://host:port/v1.
        self.api_root = base if re.search(r'/v\d+$', base) else base + '/v1'
        self.server_root = re.sub(r'/v\d+$', '', self.api_root)
        self._opener = self._build_opener(self.api_root)
        self._lock = threading.Lock()
        # None = not yet known; True/False = learned from the server.
        self._json_mode_ok: Optional[bool] = None
        self._max_tokens_field = "max_tokens"
        self._context_window: Optional[int] = None

    @staticmethod
    def _build_opener(url: str):
        """
        Never send loopback traffic through an HTTP(S)_PROXY from the
        environment: the proxy cannot reach this machine's localhost.
        """
        host = (urlsplit(url).hostname or "").lower()
        if host in ("127.0.0.1", "localhost", "::1"):
            return urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return urllib.request.build_opener()

    # ── HTTP plumbing ────────────────────────────────────────

    def _request(self, method: str, url: str, payload: Optional[dict] = None,
                 timeout: Optional[float] = None) -> dict:
        headers = {"Accept": "application/json"}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        api_key = self.config.api_key
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(
                req, timeout=timeout or self.config.request_timeout_seconds
            ) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")[:2000]
            hint = ""
            if e.code in (401, 403):
                hint = (
                    " Set llm.api_key_env to the name of an environment "
                    "variable holding the key."
                    if not api_key else " The configured API key was rejected."
                )
            error = (BackendUnavailable if e.code in _GATEWAY_STATUSES
                     else BackendError)
            raise error(
                f"{method} {url} -> HTTP {e.code}: {body[:300]}{hint}",
                status=e.code, body=body,
            ) from e
        except TimeoutError as e:
            # Raised while waiting for the answer (a connect timeout
            # arrives wrapped in URLError, below).
            raise BackendTimeout(
                f"{url} did not answer within "
                f"{timeout or self.config.request_timeout_seconds}s") from e
        except (urllib.error.URLError, ConnectionError, OSError) as e:
            raise BackendUnavailable(f"Cannot reach {url}: {e}") from e
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise BackendError(
                f"{method} {url} returned non-JSON: {raw[:200]!r}"
            ) from e
        if isinstance(data, list) and url.endswith("/models"):
            # Some servers list their models as a bare array.
            data = {"data": data}
        if not isinstance(data, dict):
            raise BackendError(
                f"{method} {url} returned JSON that is not an object: {raw[:200]!r}")
        return data

    # ── Chat ─────────────────────────────────────────────────

    def chat(self, messages, *, temperature, top_p, max_tokens, want_json,
             num_ctx=None) -> ChatResult:
        send_json_mode = want_json and (
            self.config.json_mode == "on"
            or (self.config.json_mode == "auto" and self._json_mode_ok is not False)
        )
        # At most three sends: the capable form, then one retry per
        # rejected optional field.
        for _ in range(3):
            payload = {
                "model": self.model,
                "messages": messages,
                "temperature": temperature,
                "top_p": top_p,
                self._max_tokens_field: max_tokens,
                "stream": False,
            }
            if send_json_mode:
                payload["response_format"] = {"type": "json_object"}
            payload.update(self.config.extra_body or {})

            try:
                data = self._request(
                    "POST", f"{self.api_root}/chat/completions", payload
                )
            except BackendError as e:
                if isinstance(e, BackendUnavailable):
                    raise
                if is_context_overflow(e.status, e.body):
                    # Not a field the server does not know: retrying
                    # without JSON mode would only fail the same way.
                    raise ContextOverflow(str(e), status=e.status, body=e.body) from e
                if e.status not in self._REJECTED_FIELD_STATUSES:
                    raise
                body = e.body.lower()
                if ("max_completion_tokens" in body
                        and self._max_tokens_field == "max_tokens"):
                    self._max_tokens_field = "max_completion_tokens"
                    continue
                if send_json_mode and self.config.json_mode == "auto":
                    # The server may not support response_format. Retry
                    # without it; only remember that if the retry works,
                    # so an unrelated 400 is not blamed on JSON mode.
                    send_json_mode = False
                    try:
                        result = self.chat(
                            messages, temperature=temperature, top_p=top_p,
                            max_tokens=max_tokens, want_json=False,
                        )
                    except BackendError:
                        raise e
                    with self._lock:
                        if self._json_mode_ok is not False:
                            self._json_mode_ok = False
                            logger.warning(
                                "%s rejected response_format=json_object "
                                "(HTTP %s). Continuing without JSON mode; "
                                "output is parsed with the recovery ladder. "
                                "Set llm.json_mode: off to silence this.",
                                self.api_root, e.status,
                            )
                    return result
                raise

            if send_json_mode and self._json_mode_ok is None:
                self._json_mode_ok = True
            return self._parse_chat_response(data)

        raise BackendError("Server kept rejecting request fields")

    @staticmethod
    def _parse_chat_response(data: dict) -> ChatResult:
        choices = data.get("choices") or []
        if not choices:
            err = data.get("error")
            raise BackendError(f"Response has no choices: {str(err or data)[:300]}")
        choice = choices[0] if isinstance(choices, list) else None
        if not isinstance(choice, dict):
            raise BackendError(f"Malformed choices in response: {str(choices)[:300]}")
        message = choice.get("message") or {}
        if not isinstance(message, dict):
            raise BackendError(f"Malformed message in response: {str(message)[:300]}")
        content = message.get("content")
        if isinstance(content, list):
            # Content-parts form: [{"type": "text", "text": "..."}]
            content = "".join(
                part.get("text", "") for part in content if isinstance(part, dict)
            )
        content = content or ""
        thinking = message.get("reasoning_content") or message.get("reasoning") or ""
        if not isinstance(thinking, str):
            thinking = str(thinking)
        if not thinking:
            content, thinking = split_inline_thinking(content)
        usage = data.get("usage") or {}
        return ChatResult(
            content=content,
            thinking=thinking,
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            finish_reason=str(choice.get("finish_reason") or ""),
        )

    # ── Discovery ────────────────────────────────────────────

    def _models_payload(self) -> list[dict]:
        data = self._request("GET", f"{self.api_root}/models", timeout=10)
        entries = data.get("data")
        if entries is None:
            entries = data.get("models") or []
        if not isinstance(entries, list):
            return []
        return [e for e in entries if isinstance(e, dict)]

    def list_models(self) -> list[str]:
        return [
            str(e.get("id") or e.get("name") or e.get("model"))
            for e in self._models_payload()
            if e.get("id") or e.get("name") or e.get("model")
        ]

    def resolve_model(self) -> str:
        available = self.list_models()
        if not self.model:
            if not available:
                raise BackendError(
                    f"{self.api_root}/models lists no models and llm.model "
                    f"is blank. Set llm.model to the name your server expects."
                )
            chat_models = [m for m in available if not _looks_like_embedding_model(m)]
            if len(chat_models) > 1:
                # Guessing could pick a draft, a reranker or another model
                # entirely, and a whole scan would run on it.
                raise BackendError(
                    f"llm.model is blank and {self.api_root} serves "
                    f"{len(available)} models: {available}. Set llm.model "
                    f"(or --model) to the one to scan with."
                )
            if not chat_models:
                raise BackendError(
                    f"llm.model is blank and every model {self.api_root} "
                    f"serves looks like an embedding model: {available}. "
                    f"Set llm.model to a chat model."
                )
            self.model = chat_models[0]
            if len(available) == 1:
                logger.info("llm.model is blank; using %s, the only model "
                            "served by %s.", self.model, self.api_root)
            else:
                logger.warning(
                    "llm.model is blank; using %s, the only chat model "
                    "served by %s (also served: %s).", self.model,
                    self.api_root, [m for m in available if m != self.model])
        elif available and self.model not in available:
            raise BackendError(
                f"Model {self.model!r} is not served by {self.api_root}. "
                f"Served models: {available}. Set llm.model to one of "
                f"them (blank works when the server serves exactly one)."
            )
        return self.model

    def context_window(self) -> int:
        """
        Tokens one request may use (prompt + output).

        llm.context_window wins, except when the server itself reports a
        smaller per-request window: llama.cpp-based servers may divide
        `--context` across `--parallel` slots, and prompts sized for the
        larger number would all be rejected or truncated.
        """
        if self._context_window is None:
            configured = self.config.context_window
            probed = self.probe_context_window()
            if configured and probed and probed < configured:
                logger.info(
                    "llm.context_window is %d but %s reports %d tokens per "
                    "request; sizing prompts for %d. (A llama.cpp-based "
                    "server may split its --context across --parallel "
                    "slots.)", configured, self.api_root, probed, probed,
                )
                self._context_window = probed
            elif configured:
                self._context_window = configured
            else:
                if probed is None:
                    logger.info(
                        "Context window of %s unknown; assuming %d tokens.",
                        self.api_root, FALLBACK_CONTEXT_WINDOW,
                    )
                self._context_window = probed or FALLBACK_CONTEXT_WINDOW
        return self._context_window

    def probe_parallel_slots(self) -> Optional[int]:
        """Requests the server processes at once, if it says (llama.cpp
        and derivatives report `total_slots` in /props)."""
        try:
            props = self._request("GET", f"{self.server_root}/props", timeout=5)
        except BackendError:
            return None
        slots = props.get("total_slots")
        return slots if isinstance(slots, int) and slots > 0 else None

    def probe_context_window(self) -> Optional[int]:
        """
        Best effort: ask the server how large its context is. There is no
        standard field for this, so look where the common servers put it.
        Returns None when the server does not say.
        """
        # llama.cpp-derived servers report the launched per-slot context.
        try:
            props = self._request("GET", f"{self.server_root}/props", timeout=5)
            n_ctx = (props.get("default_generation_settings") or {}).get("n_ctx")
            if isinstance(n_ctx, int) and n_ctx > 0:
                return n_ctx
        except BackendError:
            pass
        try:
            for entry in self._models_payload():
                name = entry.get("id") or entry.get("name")
                if self.model and name != self.model:
                    continue
                meta = entry.get("meta") if isinstance(entry.get("meta"), dict) else {}
                for value in (
                    entry.get("max_model_len"),          # vLLM
                    entry.get("context_length"),
                    entry.get("context_window"),
                    entry.get("max_context_length"),
                    meta.get("n_ctx"),
                    # Not meta.n_ctx_train: that is the model's training
                    # context, not what the server was launched with.
                ):
                    if isinstance(value, int) and value > 0:
                        return value
        except BackendError:
            pass
        return None


def _looks_like_embedding_model(name: str) -> bool:
    return bool(re.search(r'embed|rerank|bge-|e5-|minilm|nomic-bert', name, re.IGNORECASE))


# ─── Factory + preflight ─────────────────────────────────────

def create_backend(config: LLMConfig) -> LLMBackend:
    """Build the backend for an already role-resolved LLMConfig."""
    if config.backend == "ollama":
        return OllamaBackend(config)
    return OpenAICompatBackend(config)


def _start_hint(config: LLMConfig) -> str:
    """What to do when an endpoint does not answer."""
    if config.backend == "ollama":
        return ("Start it with: systemctl start ollama (or `ollama serve`), "
                "or fix llm.host / --base-url.")
    if config.backend == "strata":
        port = urlsplit(config.endpoint).port or 8080
        return (f"Start it with e.g.: strata launch --family qwen --model "
                f"iq3_s --context 128k --parallel 4 --port {port} --yes "
                f"--no-tui   (check with: strata launch --status). If it "
                f"runs on another port, set llm.base_url (or --base-url) "
                f"to http://127.0.0.1:<port>/v1.")
    return "Start your OpenAI-compatible server, or fix llm.base_url (or --base-url)."


def check_endpoint(config: LLMConfig) -> tuple[list[str], list[str]]:
    """
    Preflight for one resolved endpoint: is it up, does it serve the
    model? Returns (errors, warnings) with messages that say what to do.
    Used by validate_environment() before any scan work starts.
    """
    errors: list[str] = []
    warnings: list[str] = []

    if config.backend == "ollama":
        # Plain HTTP so this works even before the ollama package is
        # imported (and reports a missing package separately, later).
        url = f"{config.host.rstrip('/')}/api/tags"
        try:
            opener = OpenAICompatBackend._build_opener(url)
            with opener.open(url, timeout=5) as resp:
                data = json.loads(resp.read())
        except Exception as e:
            errors.append(
                f"Cannot reach Ollama at {config.host}: {e}. "
                f"{_start_hint(config)}"
            )
            return errors, warnings
        available = {m.get('name', '') for m in data.get('models', [])}
        if not ollama_model_pulled(config.model, available):
            errors.append(
                f"Ollama model {config.model!r} not pulled. "
                f"Run: ollama pull {config.model}. "
                f"Available models: {sorted(available)}"
            )
        return errors, warnings

    backend = OpenAICompatBackend(config)
    try:
        backend.resolve_model()
    except BackendUnavailable as e:
        errors.append(f"{e}. {_start_hint(config)}")
    except BackendError as e:
        errors.append(str(e))
    else:
        probed = backend.probe_context_window()
        if config.context_window and probed and probed < config.context_window:
            warnings.append(
                f"llm.context_window is {config.context_window} but "
                f"{backend.api_root} reports {probed} tokens per request "
                f"(a llama.cpp-based server may split --context across "
                f"--parallel slots). Prompts will be sized for {probed}. "
                f"Relaunch with a larger --context or fewer --parallel "
                f"slots if you want more context per call."
            )
        slots = backend.probe_parallel_slots()
        if slots and config.max_concurrent_requests > slots:
            warnings.append(
                f"llm.max_concurrent_requests is {config.max_concurrent_requests} "
                f"but {backend.api_root} processes {slots} request(s) at a "
                f"time. The rest wait in the server's queue, and their "
                f"llm.request_timeout_seconds runs while they wait: long "
                f"prompts then time out for no fault of their own. Set "
                f"max_concurrent_requests to {slots}, or relaunch the server "
                f"with more parallel slots.")
        elif slots and config.max_concurrent_requests < slots:
            warnings.append(
                f"{backend.api_root} has {slots} parallel slots but "
                f"llm.max_concurrent_requests is {config.max_concurrent_requests}: "
                f"{slots - config.max_concurrent_requests} slot(s) stay idle. "
                f"Raise it to {slots} for throughput.")
        if not config.context_window and probed is None:
            warnings.append(
                f"{backend.api_root} does not report its context window "
                f"and llm.context_window is not set; assuming "
                f"{FALLBACK_CONTEXT_WINDOW} tokens. Set llm.context_window "
                f"to the value the server was launched with (e.g. 131072 "
                f"for `strata launch --context 128k`) so prompts can use it."
            )
    return errors, warnings
