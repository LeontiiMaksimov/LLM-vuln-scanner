"""
fake_llm.py - A scripted model server for tests. No GPU, no network.

FakeLLMServer speaks just enough of two protocols on 127.0.0.1:

    OpenAI-compatible   GET /v1/models, POST /v1/chat/completions,
                        GET /props (llama.cpp-style context size)
    Ollama              GET /api/tags, POST /api/chat, GET /api/ps

What it answers is decided by a `script`: a callable taking the parsed
request body and returning the assistant's text (or a dict to control
the whole message, or an Exception subclass instance to fail the call).

VulnparseScript is the script used by the end-to-end test: it plays a
model that has read tests/fixtures/vulnparse and behaves the way real
models do - it finds the planted bugs, raises a false alarm on a safe
decoy, hallucinates code once, writes a harness that does not compile,
writes harnesses that are themselves buggy, and tries to refute a real
bug by quoting a guard that does not exist.
"""

from __future__ import annotations
import json
import re
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Optional


class HTTPFailure(Exception):
    """Raise/return from a script to make the server answer with an HTTP error."""

    def __init__(self, status: int, message: str = "scripted failure"):
        super().__init__(message)
        self.status = status
        self.message = message


class FakeLLMServer:
    """
    Usage:
        with FakeLLMServer(script) as server:
            base_url = server.base_url        # http://127.0.0.1:PORT/v1
            ollama_host = server.ollama_host  # http://127.0.0.1:PORT

    Options:
        models                  names listed by /v1/models and /api/tags
        context_window          reported by /props; None = /props is a 404
        parallel_slots          reported by /props as total_slots (0 = not reported)
        supports_response_format  False: any request carrying
                                response_format gets HTTP 400
        require_max_completion_tokens  True: "max_tokens" is rejected the
                                way newer OpenAI-style servers reject it
        reasoning               text returned as reasoning_content
        api_key                 if set, requests must carry it as a Bearer token
    """

    def __init__(
        self,
        script: Optional[Callable[[dict], object]] = None,
        models: tuple[str, ...] = ("fake-model",),
        context_window: Optional[int] = 32768,
        supports_response_format: bool = True,
        require_max_completion_tokens: bool = False,
        reasoning: str = "",
        api_key: str = "",
        parallel_slots: int = 0,
    ):
        self.script = script or (lambda request: '{"findings": []}')
        self.parallel_slots = parallel_slots
        self.models = models
        self.context_window = context_window
        self.supports_response_format = supports_response_format
        self.require_max_completion_tokens = require_max_completion_tokens
        self.reasoning = reasoning
        self.api_key = api_key
        self.requests: list[dict] = []         # every chat request body
        self.paths: list[str] = []             # every path hit
        self._lock = threading.Lock()
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), self._handler_class())
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    # ── Lifecycle ────────────────────────────────────────────

    @property
    def port(self) -> int:
        return self._httpd.server_address[1]

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    @property
    def ollama_host(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "FakeLLMServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()

    def __enter__(self) -> "FakeLLMServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # ── Request handling ─────────────────────────────────────

    def _answer(self, request: dict) -> tuple[int, dict]:
        """Shared by both protocols: returns (status, {"content", "reasoning",
        "finish_reason"})."""
        with self._lock:
            self.requests.append(request)
        try:
            reply = self.script(request)
        except HTTPFailure as failure:
            reply = failure
        if isinstance(reply, HTTPFailure):
            return reply.status, {"error": {"message": reply.message}}
        if isinstance(reply, dict):
            return 200, {"content": reply.get("content", ""),
                         "reasoning": reply.get("reasoning", self.reasoning),
                         "finish_reason": reply.get("finish_reason", "stop")}
        return 200, {"content": str(reply), "reasoning": self.reasoning,
                     "finish_reason": "stop"}

    def _handler_class(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args) -> None:      # keep test output clean
                pass

            def _send(self, status: int, payload: dict) -> None:
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _authorized(self) -> bool:
                if not server.api_key:
                    return True
                return self.headers.get("Authorization") == f"Bearer {server.api_key}"

            def do_GET(self) -> None:
                server.paths.append(self.path)
                if not self._authorized():
                    return self._send(401, {"error": {"message": "invalid api key"}})
                if self.path == "/v1/models":
                    return self._send(200, {"object": "list", "data": [
                        {"id": name, "object": "model"} for name in server.models]})
                if self.path == "/props" and server.context_window:
                    props = {"default_generation_settings": {
                        "n_ctx": server.context_window}}
                    if server.parallel_slots:
                        props["total_slots"] = server.parallel_slots
                    return self._send(200, props)
                if self.path == "/api/tags":
                    return self._send(200, {"models": [
                        {"name": name, "model": name} for name in server.models]})
                if self.path == "/api/ps":
                    return self._send(200, {"models": []})
                self._send(404, {"error": {"message": f"no route {self.path}"}})

            def do_POST(self) -> None:
                server.paths.append(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                try:
                    request = json.loads(self.rfile.read(length) or b"{}")
                except json.JSONDecodeError:
                    return self._send(400, {"error": {"message": "bad JSON"}})
                if not self._authorized():
                    return self._send(401, {"error": {"message": "invalid api key"}})

                if self.path == "/v1/chat/completions":
                    if "response_format" in request and not server.supports_response_format:
                        return self._send(400, {"error": {
                            "message": "unknown field: response_format"}})
                    if server.require_max_completion_tokens and "max_tokens" in request:
                        return self._send(400, {"error": {"message": (
                            "Unsupported parameter: 'max_tokens'. Use "
                            "'max_completion_tokens' instead.")}})
                    status, reply = server._answer(request)
                    if status != 200:
                        return self._send(status, reply)
                    message = {"role": "assistant", "content": reply["content"]}
                    if reply["reasoning"]:
                        message["reasoning_content"] = reply["reasoning"]
                    return self._send(200, {
                        "id": "chatcmpl-fake", "object": "chat.completion",
                        "model": request.get("model"),
                        "choices": [{"index": 0, "message": message,
                                     "finish_reason": reply["finish_reason"]}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 5,
                                  "total_tokens": 15},
                    })

                if self.path == "/api/chat":
                    status, reply = server._answer(request)
                    if status != 200:
                        return self._send(status, {"error": reply["error"]["message"]})
                    message = {"role": "assistant", "content": reply["content"]}
                    if reply["reasoning"]:
                        message["thinking"] = reply["reasoning"]
                    return self._send(200, {
                        "model": request.get("model"),
                        "created_at": "2026-01-01T00:00:00Z",
                        "message": message, "done": True, "done_reason": "stop",
                        "prompt_eval_count": 10, "eval_count": 5,
                    })

                self._send(404, {"error": {"message": f"no route {self.path}"}})

        return Handler


# ─── Reading the scanner's prompts ───────────────────────────

def system_of(request: dict) -> str:
    return "\n".join(m.get("content", "") for m in request.get("messages", [])
                     if m.get("role") == "system")


def user_of(request: dict) -> str:
    return "\n".join(m.get("content", "") for m in request.get("messages", [])
                     if m.get("role") == "user")


def call_kind(request: dict) -> str:
    """Which of the scanner's prompts is this?"""
    system = system_of(request)
    if "triaging a crash" in system or "triage a fuzzer crash" in system:
        return "triage"
    if "reviewing a vulnerability" in system or "verify a vulnerability report" in system:
        return "judge"
    if "VARIANT ANALYSIS" in system:
        return "variant"
    if "expert in fuzzing C and C++ with libFuzzer" in system:
        return "harness"
    if "suspected vulnerability into concrete test" in system:
        return "seeds"
    if "analyzing a CHAIN" in system:
        return "grouped"
    if "security architect" in system:
        return "architecture"
    if not system:
        return "warmup"
    return "analysis"


_TARGET = re.compile(r"## Target Function\n(?:.*\n)*?Function: `(\w+)")


def target_function(request: dict) -> str:
    """Name of the function a prompt is about (the last target header)."""
    names = _TARGET.findall(user_of(request))
    return names[-1] if names else ""


def lens_of(request: dict) -> str:
    text = system_of(request) + user_of(request)
    if "finding memory safety bugs in security-critical C and C++" in text:
        return "memory_safety"
    if "input validation, injection attacks, and parser security" in text:
        return "input_validation"
    return "other"


def _findings(*findings: dict) -> str:
    return json.dumps({"findings": list(findings)})


# ─── The model for tests/fixtures/vulnparse ──────────────────

_GOOD_HARNESS = '''#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "vp.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct vp_msg msg;
    memset(&msg, 0, sizeof(msg));
    %(call)s
    vp_msg_free(&msg);
    return 0;
}
'''

_CALLS = {
    "vp_parse_message": "vp_parse_message(data, size, &msg);",
    "vp_checksum": "msg.blob_sum = vp_checksum(data, size);",
    "vp_read_u16": "if (size >= 2) msg.count = vp_read_u16(data);",
    "vp_read_u32": "if (size >= 4) msg.count = vp_read_u32(data);",
    # Correct use of vp_copy_bounded: a NUL-terminated copy of the input.
    "vp_copy_bounded": (
        "char dst[64]; char *src = malloc(size + 1);\n"
        "    if (src == NULL) return 0;\n"
        "    memcpy(src, data, size); src[size] = '\\0';\n"
        "    vp_copy_bounded(dst, sizeof(dst), src);\n"
        "    free(src);"),
}

# Does not compile: the header does not exist.
_BROKEN_HARNESS = '''#include <stdint.h>
#include <stddef.h>
#include "vp_internal_does_not_exist.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct vp_msg msg;
    vp_parse_name(data, size, &msg);
    return 0;
}
'''

# Compiles, but overflows its own 4-byte buffer: the fault is in the
# harness, which the stack trace alone shows.
_SELF_CRASHING_HARNESS = '''#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "vp.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct vp_msg msg;
    char scratch[4];
    memset(&msg, 0, sizeof(msg));
    memcpy(scratch, data, size);
    vp_parse_label((const uint8_t *)scratch, size, &msg);
    vp_msg_free(&msg);
    return 0;
}
'''

# Compiles, and the fault lands in TARGET code (strlen inside
# vp_copy_bounded) - but only because the harness breaks the contract:
# the string it passes is not NUL-terminated. Only a review of the
# harness can tell.
_CONTRACT_BREAKING_HARNESS = '''#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "vp.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char dst[64];
    char *src = malloc(size);
    if (src == NULL || size == 0) { free(src); return 0; }
    memcpy(src, data, size);
    vp_copy_bounded(dst, sizeof(dst), src);
    free(src);
    return 0;
}
'''


class VulnparseScript:
    """
    Scripted answers for the vulnparse fixture. Counters record what the
    scanner asked for, so tests can assert that a path was exercised.
    """

    def __init__(self, misbehave: bool = True):
        # misbehave=False: every harness is correct on the first try.
        self.misbehave = misbehave
        self.kinds: Counter = Counter()
        self.harness_requests: Counter = Counter()     # function -> requests
        self.compile_fix_requests = 0
        self.harness_repair_requests = 0
        self.triage_requests: list[str] = []           # target function names
        self._lock = threading.Lock()

    def __call__(self, request: dict) -> str:
        kind = call_kind(request)
        with self._lock:
            self.kinds[kind] += 1
        handler = getattr(self, f"_{kind}", None)
        return handler(request) if handler else _findings()

    # ── Passes 4/5/6 ─────────────────────────────────────────

    def _warmup(self, request: dict) -> str:
        return "ready"

    def _analysis(self, request: dict) -> str:
        name, lens = target_function(request), lens_of(request)
        if lens == "memory_safety":
            if name == "vp_parse_name":
                return _findings({
                    "cwe_id": "CWE-122", "severity": "CRITICAL", "confidence": 0.9,
                    "description": "NAME record length is attacker-controlled and "
                                   "never compared with VP_NAME_MAX before memcpy "
                                   "into a 32-byte heap buffer.",
                    "vulnerable_code": "memcpy(name, val, len);",
                    "exploit_scenario": "vp_parse_message passes rlen (up to 65535) "
                                        "straight through; a NAME record longer than "
                                        "32 bytes overflows the heap buffer.",
                    "trigger": "a NAME value of 40 bytes",
                    "affected_lines": "13:13",
                    "suggested_fix": "Reject len >= VP_NAME_MAX.",
                })
            if name == "vp_parse_label":           # false alarm on the safe decoy
                return _findings({
                    "cwe_id": "CWE-120", "severity": "HIGH", "confidence": 0.75,
                    "description": "memcpy into the fixed-size label buffer with an "
                                   "attacker-controlled length.",
                    "vulnerable_code": "memcpy(msg->label, val, len);",
                    "exploit_scenario": "A long LABEL record overflows msg->label.",
                    "trigger": "a LABEL value of 64 bytes",
                    "affected_lines": "27:27",
                    "suggested_fix": "Check len against VP_LABEL_MAX.",
                })
            if name == "vp_parse_blob":
                return _findings({
                    "cwe_id": "CWE-191", "severity": "HIGH", "confidence": 0.8,
                    "description": "len - VP_BLOB_HEADER underflows when the BLOB "
                                   "record is shorter than 4 bytes; vp_checksum then "
                                   "reads far past the end of the input.",
                    "vulnerable_code": "size_t payload = len - VP_BLOB_HEADER;",
                    "exploit_scenario": "A BLOB record of length 0 makes payload "
                                        "SIZE_MAX - 3.",
                    "trigger": "a BLOB value of 2 bytes",
                    "affected_lines": "48:50",
                    "suggested_fix": "Reject len < VP_BLOB_HEADER.",
                })
            if name == "vp_copy_bounded":          # hallucinated code
                return _findings({
                    "cwe_id": "CWE-120", "severity": "HIGH", "confidence": 0.8,
                    "description": "strcpy with an attacker-controlled offset.",
                    "vulnerable_code": "strcpy(dst + offset, src);",
                    "exploit_scenario": "A long file name overflows dst.",
                    "trigger": "a 300-byte string",
                    "affected_lines": "36:36",
                    "suggested_fix": "Use strlcpy.",
                })
        if lens == "input_validation" and name == "vp_parse_name":
            # The same bug, rediscovered by a second lens.
            return _findings({
                "cwe_id": "CWE-787", "severity": "HIGH", "confidence": 0.8,
                "description": "Missing length validation of the NAME record.",
                "vulnerable_code": "memcpy(name, val, len);",
                "exploit_scenario": "Oversized NAME record.",
                "trigger": "a NAME value of 100 bytes",
                "affected_lines": "13:13",
                "suggested_fix": "Validate len.",
            })
        return _findings()

    def _variant(self, request: dict) -> str:
        if target_function(request) == "vp_parse_tag":
            return _findings({
                "cwe_id": "CWE-193", "severity": "HIGH", "confidence": 0.8,
                "description": "Off-by-one: len == sizeof(tag) passes the check, "
                               "then tag[len] writes one byte past the buffer.",
                "vulnerable_code": "tag[len] = '\\0';",
                "exploit_scenario": "A TAG record of exactly 8 bytes.",
                "trigger": "a TAG value of exactly 8 bytes",
                "affected_lines": "39:39",
                "suggested_fix": "Use len >= sizeof(tag).",
            })
        return _findings()

    def _judge(self, request: dict) -> str:
        user = user_of(request)
        m = re.search(r"## Code Context\nFile: `[^`]*`\nFunction: `(\w+)`", user)
        name = m.group(1) if m else ""
        if name == "vp_parse_name":
            return json.dumps({
                "verdict": "CONFIRMED", "refuting_code": "",
                "reasoning": "No bounds check on len in the function or in "
                             "vp_parse_message, which only bounds rlen by the input.",
                "adjusted_severity": "CRITICAL", "adjusted_confidence": 0.95})
        if name == "vp_parse_label":               # refuted, with the real guard
            return json.dumps({
                "verdict": "FALSE_POSITIVE",
                "refuting_code": "if (len >= VP_LABEL_MAX)\n        return -1;",
                "reasoning": "The length is checked before the copy.",
                "adjusted_severity": "LOW", "adjusted_confidence": 0.05})
        if name == "vp_parse_blob":                # "refuted" with an invented guard
            return json.dumps({
                "verdict": "FALSE_POSITIVE",
                "refuting_code": "if (len < VP_BLOB_HEADER) return -1;",
                "reasoning": "The function rejects short blobs.",
                "adjusted_severity": "LOW", "adjusted_confidence": 0.1})
        if name == "vp_copy_bounded":
            return json.dumps({
                "verdict": "FALSE_POSITIVE", "refuting_code": "",
                "reasoning": "The reported statement does not exist in the function.",
                "adjusted_severity": "LOW", "adjusted_confidence": 0.0})
        if name == "vp_parse_tag":
            return json.dumps({
                "verdict": "LIKELY_TRUE", "refuting_code": "",
                "reasoning": "len == 8 is accepted and tag[8] is written.",
                "adjusted_severity": "HIGH", "adjusted_confidence": 0.8})
        return json.dumps({"verdict": "UNCERTAIN", "reasoning": "unknown finding",
                           "refuting_code": "", "adjusted_severity": "MEDIUM",
                           "adjusted_confidence": 0.5})

    # ── Fuzzing lane ─────────────────────────────────────────

    def _harness(self, request: dict) -> str:
        name = target_function(request)
        system, user = system_of(request), user_of(request)
        fixing = "failed to build" in system
        repairing = "Your previous harness was faulty" in user
        with self._lock:
            self.harness_requests[name] += 1
            first = self.harness_requests[name] == 1
            if fixing:
                self.compile_fix_requests += 1
            if repairing:
                self.harness_repair_requests += 1

        source = _GOOD_HARNESS % {"call": _CALLS.get(
            name, f"{name}(data, size, &msg);")}
        if self.misbehave and first and not fixing and not repairing:
            if name == "vp_parse_name":
                source = _BROKEN_HARNESS
            elif name == "vp_parse_label":
                source = _SELF_CRASHING_HARNESS
        if self.misbehave and name == "vp_copy_bounded" and not repairing:
            source = _CONTRACT_BREAKING_HARNESS

        seeds = ["hex:68656c6c6f"]
        if "## HYPOTHESIS" in user:
            if name == "vp_parse_name":
                seeds.append("hex:" + "41" * 40)        # 40 bytes > VP_NAME_MAX
            elif name == "vp_parse_blob":
                seeds.append("hex:0102")                # shorter than the header
            elif name == "vp_parse_label":
                seeds.append("hex:" + "42" * 64)
        meta = {"language": "c", "includes_sources": [], "extra_sources": [],
                "seeds": seeds, "dictionary": ["VP", "hex:5650"],
                "notes": f"calls {name} with the fuzz buffer"}
        return f"```c\n{source}```\n\n```json\n{json.dumps(meta)}\n```\n"

    def _seeds(self, request: dict) -> str:
        name = target_function(request)
        seeds = {"vp_parse_name": ["hex:" + "41" * 48],
                 "vp_parse_tag": ["hex:" + "43" * 8],
                 "vp_parse_blob": ["hex:01"]}.get(name, [])
        return json.dumps({"reachable": bool(seeds), "seeds": seeds,
                           "dictionary": [], "reasoning": "direct call"})

    def _triage(self, request: dict) -> str:
        user = user_of(request)
        report = user.split("## CRASHING INPUT")[0]
        if "vp_copy_bounded" in report:
            with self._lock:
                self.triage_requests.append("vp_copy_bounded")
            return json.dumps({
                "verdict": "harness_bug",
                "reasoning": "The harness passes a buffer that is not "
                             "NUL-terminated; main() only ever passes argv[1].",
                "cwe_id": "", "severity": "LOW", "description": "",
                "vulnerable_code": "", "suggested_fix": ""})
        for name, cwe, severity, description, code, fix in (
            ("vp_parse_name", "CWE-122", "CRITICAL",
             "NAME length is never compared with VP_NAME_MAX; memcpy overflows "
             "the 32-byte heap buffer.", "memcpy(name, val, len);",
             "Reject len >= VP_NAME_MAX."),
            ("vp_parse_tag", "CWE-193", "HIGH",
             "Off-by-one: a TAG of exactly VP_TAG_MAX bytes writes tag[8].",
             "tag[len] = '\\0';", "Use len >= sizeof(tag)."),
            ("vp_checksum", "CWE-191", "HIGH",
             "vp_parse_blob computes len - VP_BLOB_HEADER without checking "
             "len >= 4; the underflowed size makes vp_checksum read out of bounds.",
             "size_t payload = len - VP_BLOB_HEADER;",
             "Reject len < VP_BLOB_HEADER."),
        ):
            if name in report:
                with self._lock:
                    self.triage_requests.append(name)
                return json.dumps({
                    "verdict": "target_bug",
                    "reasoning": "The harness passes exactly the fuzz buffer and "
                                 "its size, as vp_parse_message does.",
                    "cwe_id": cwe, "severity": severity, "description": description,
                    "vulnerable_code": code, "suggested_fix": fix})
        return json.dumps({"verdict": "unclear", "reasoning": "not recognised"})
