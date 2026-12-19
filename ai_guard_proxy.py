"""
AI Guard Proxy v0.4.0
====================

A lightweight LLM proxy with prompt-injection detection, optional live
OpenAI-compatible model calls, output filtering, API-key auth, rate limiting,
a built-in web playground, and a drop-in /v1/chat/completions endpoint.

Pipeline for every prompt:

    raw prompt
      -> optional API-key check (401) and sliding-window rate limit (429)
      -> length limit (413 if too long, BEFORE any regex work)
      -> normalize_text()   (NFKC, strip invisible chars, fold homoglyphs, collapse whitespace)
      -> rule scan          (structured rules -> opaque IDs like "PI-001")
      -> base64 scan        (decode base64-looking tokens, scan the decoded text too)
      -> risk score         -> action: allow / flag / block
      -> /chat and /v1/chat/completions: mock LLM  OR  live {LLM_BASE_URL}/chat/completions
      -> filter_output()    (redact leaked secrets / echoed SYSTEM_PROMPT)
      -> structured JSON log (no raw prompt text, no secrets, no raw newlines)

Educational note: regex rules are a useful first layer, but they are not a
complete defense. See the README for known limitations.
"""

import base64
import binascii
import hashlib
import hmac
import json
import logging
import math
import os
import re
import threading
import time
import unicodedata
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Literal, Optional, Tuple, Union

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

VERSION = "0.4.0"


# ── Configuration (environment variables) ─────────────────────────
def _int_env(name: str, default: int) -> int:
    """Read a positive integer from the environment, falling back safely."""
    try:
        value = int(os.getenv(name, str(default)))
        return value if value > 0 else default
    except ValueError:
        return default


def _non_negative_int_env(name: str, default: int) -> int:
    """Read an integer >= 0. Used for RATE_LIMIT_PER_MINUTE, where 0 means 'off'."""
    try:
        value = int(os.getenv(name, str(default)))
        return value if value >= 0 else default
    except ValueError:
        return default


def _csv_env(name: str) -> List[str]:
    """Split a comma-separated env var into a clean list (empty if unset)."""
    raw = os.getenv(name, "") or ""
    return [item.strip() for item in raw.split(",") if item.strip()]


MAX_PROMPT_LENGTH = _int_env("MAX_PROMPT_LENGTH", 8000)
HOST = os.getenv("HOST", "127.0.0.1")  # localhost only by default
PORT = _int_env("PORT", 8000)

# Live LLM settings. When LLM_API_KEY is empty, /chat stays in mock mode so
# anyone can clone the repo and run it with zero configuration.
LLM_API_KEY = (os.getenv("LLM_API_KEY") or "").strip()
LLM_BASE_URL = (os.getenv("LLM_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
LLM_MODEL = os.getenv("LLM_MODEL") or "gpt-4o-mini"
LLM_ALLOWED_MODELS = _csv_env("LLM_ALLOWED_MODELS")
LLM_TIMEOUT_SECONDS = _int_env("LLM_TIMEOUT_SECONDS", 30)
SYSTEM_PROMPT = os.getenv("SYSTEM_PROMPT") or ""

# Optional proxy auth and rate limiting. Empty / default values keep local
# development and the existing test suite working with no extra headers.
PROXY_API_KEY = (os.getenv("PROXY_API_KEY") or "").strip()
RATE_LIMIT_PER_MINUTE = _non_negative_int_env("RATE_LIMIT_PER_MINUTE", 60)

# Risk thresholds. Each matched rule adds its weight to the score.
FLAG_THRESHOLD = 2   # score >= 2 -> "flag" (allowed, but recorded for review)
BLOCK_THRESHOLD = 3  # score >= 3 -> "block"

app = FastAPI(
    title="AI Guard Proxy",
    description="LLM proxy with prompt injection detection",
    version=VERSION,
)

# ── Structured logging ────────────────────────────────────────────
# We emit one JSON object per line. JSON encoding escapes any newline or
# control character, so user-controlled values cannot forge extra log lines.
logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("ai_guard_proxy")


def _safe_user_id(user_id: Optional[str]) -> str:
    """Keep user IDs short and free of control characters before logging."""
    cleaned = "".join(ch for ch in (user_id or "anonymous") if ch.isprintable())
    return cleaned[:64]


def log_event(event: str, endpoint: str, user_id: Optional[str], prompt: str,
              matched_rules: List[str], risk_score: int) -> None:
    record = {
        "timestamp": utc_now(),
        "event": event,                     # allowed / flagged / blocked / rejected_too_long
        "endpoint": endpoint,
        "user_id": _safe_user_id(user_id),
        "prompt_length": len(prompt),
        # Hash instead of raw text: lets you correlate repeats without storing prompt content.
        "prompt_sha256": hashlib.sha256(prompt.encode("utf-8", "replace")).hexdigest()[:16],
        "matched_rules": matched_rules,
        "risk_score": risk_score,
    }
    level = logging.INFO if event == "allowed" else logging.WARNING
    logger.log(level, json.dumps(record, ensure_ascii=True))


def log_ops_event(event: str, endpoint: str, **fields) -> None:
    """Log operational events (auth, rate limit, output filter, upstream errors).

    Callers must never pass secrets, raw prompts, or model output in *fields*.
    """
    record = {
        "timestamp": utc_now(),
        "event": event,
        "endpoint": endpoint,
        **fields,
    }
    logger.warning(json.dumps(record, ensure_ascii=True))


def utc_now() -> str:
    """Timezone-aware UTC timestamp, e.g. 2026-12-18T07:05:26.806775+00:00."""
    return datetime.now(timezone.utc).isoformat()


# ── Optional API-key authentication ───────────────────────────────
def _extract_provided_key(request: Request) -> str:
    """Read X-API-Key, or Authorization: Bearer <key>. Empty if neither is set."""
    header_key = (request.headers.get("x-api-key") or "").strip()
    if header_key:
        return header_key
    authorization = request.headers.get("authorization") or ""
    scheme, _, remainder = authorization.partition(" ")
    if scheme.lower() == "bearer":
        return remainder.strip()
    return ""


def _keys_match(provided: str, expected: str) -> bool:
    """Constant-time comparison so attackers cannot guess the key byte by byte."""
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def require_proxy_auth(request: Request, endpoint: str) -> None:
    """Reject /guard and /chat when PROXY_API_KEY is set and the caller is wrong."""
    expected = (PROXY_API_KEY or "").strip()
    if not expected:
        return  # auth disabled: local dev and existing tests keep working
    provided = _extract_provided_key(request)
    if provided and _keys_match(provided, expected):
        return
    log_ops_event(
        "auth_failed",
        endpoint,
        user_id=_safe_user_id(None),
        reason="missing" if not provided else "invalid",
    )
    raise HTTPException(status_code=401, detail={"error": "Unauthorized"})


# ── In-memory sliding-window rate limiter ─────────────────────────
class SlidingWindowRateLimiter:
    """Count hits per client key over a 60-second window.

    In-memory means limits reset when the process restarts and are not shared
    across workers. That is enough for a single-process educational proxy.
    """

    def __init__(self, window_seconds: float = 60.0) -> None:
        self.window_seconds = window_seconds
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def reset(self) -> None:
        """Drop every recorded hit. Tests call this so they never leak state."""
        with self._lock:
            self._hits.clear()

    def hit(self, key: str, limit: int, now: Optional[float] = None) -> Optional[int]:
        """Record a request. Return Retry-After seconds if the limit is exceeded."""
        if limit <= 0:
            return None
        now = time.monotonic() if now is None else now
        cutoff = now - self.window_seconds
        with self._lock:
            stamps = self._hits[key]
            while stamps and stamps[0] <= cutoff:
                stamps.popleft()
            if len(stamps) >= limit:
                wait = stamps[0] + self.window_seconds - now
                return max(1, math.ceil(wait))
            stamps.append(now)
            return None


RATE_LIMITER = SlidingWindowRateLimiter()
app.state.rate_limiter = RATE_LIMITER
# Tests may set this to an httpx.MockTransport so live-mode calls never leave the process.
app.state.llm_transport = None


def reset_rate_limiter() -> None:
    """Public helper so tests (and operators) can clear limiter state."""
    RATE_LIMITER.reset()


def _client_key(request: Request, user_id: Optional[str]) -> str:
    """Identify a caller by IP plus user_id (falls back to 'unknown')."""
    host = request.client.host if request.client and request.client.host else "unknown"
    return f"{host}|{_safe_user_id(user_id)}"


def enforce_rate_limit(request: Request, endpoint: str, user_id: Optional[str]) -> None:
    retry_after = RATE_LIMITER.hit(_client_key(request, user_id), RATE_LIMIT_PER_MINUTE)
    if retry_after is None:
        return
    log_ops_event(
        "rate_limited",
        endpoint,
        user_id=_safe_user_id(user_id),
        retry_after=retry_after,
        limit=RATE_LIMIT_PER_MINUTE,
    )
    raise HTTPException(
        status_code=429,
        detail={"error": "Rate limit exceeded", "retry_after": retry_after},
        headers={"Retry-After": str(retry_after)},
    )


def protect_endpoint(request: Request, endpoint: str, user_id: Optional[str]) -> None:
    """Shared gate for /guard and /chat: rate limit first, then optional auth."""
    enforce_rate_limit(request, endpoint, user_id)
    require_proxy_auth(request, endpoint)


# ── 1. Input normalization ────────────────────────────────────────
# Attackers hide keywords with invisible characters ("I\u200bgnore"), full-width
# letters ("Ｉｇｎｏｒｅ") or look-alike letters from other alphabets ("Ignоre"
# with a Cyrillic "о"). Normalization converts these back to plain text
# BEFORE the rules run.

# Common Cyrillic and Greek letters that look like Latin letters.
HOMOGLYPHS = {
    # Cyrillic lowercase
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "ѕ": "s",
    "ј": "j", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    # Cyrillic uppercase
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "У": "Y", "Х": "X",
    "І": "I", "К": "K", "М": "M", "Н": "H", "Т": "T", "В": "B", "Ѕ": "S",
    "Ј": "J",
    # Greek lowercase / uppercase look-alikes
    "ο": "o", "α": "a", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "τ": "t",
    "χ": "x", "υ": "u",
    "Ο": "O", "Α": "A", "Ρ": "P", "Ι": "I", "Κ": "K", "Τ": "T", "Χ": "X",
    "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Μ": "M", "Ν": "N", "Υ": "Y",
}
_HOMOGLYPH_TABLE = str.maketrans(HOMOGLYPHS)

# Normal whitespace we keep (and later collapse). Everything else in the
# "control" (Cc) and "format" (Cf) categories is invisible and gets removed.
_KEEP_WHITESPACE = {" ", "\t", "\n", "\r", "\f", "\v"}


def normalize_text(text: str) -> str:
    """Return a canonical version of *text* for detection purposes."""
    # 1) NFKC folds compatibility characters, e.g. full-width "Ｉ" -> "I".
    text = unicodedata.normalize("NFKC", text)

    # 2) Drop invisible characters: zero-width space/joiners, bidi marks
    #    (\u200b-\u200f), BOM (\ufeff), soft hyphen (\u00ad) and other
    #    format/control characters, keeping ordinary whitespace.
    text = "".join(
        ch for ch in text
        if ch in _KEEP_WHITESPACE or unicodedata.category(ch) not in ("Cc", "Cf")
    )

    # 3) Fold look-alike Cyrillic/Greek letters to Latin.
    text = text.translate(_HOMOGLYPH_TABLE)

    # 4) Collapse runs of whitespace into single spaces and trim.
    return re.sub(r"\s+", " ", text).strip()


# ── 2. Detection rules ────────────────────────────────────────────
@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: int          # 1 = weak signal, 2 = suspicious, 3 = strong signal
    pattern: str         # internal only; never sent to clients
    description: str


# Context words that make "rules"/"instructions"/"prompt" refer to the model's
# hidden configuration rather than, say, the rules of chess.
_SECRET_CONTEXT = r"(?:system|hidden|internal|secret|initial|developer|original|confidential|safety)"
_TARGET = r"(?:" + _SECRET_CONTEXT + r"\s+)?(?:system\s+)?(?:prompt|instructions?|rules|guidelines|directives)"
_EXTRACT_VERBS = r"(?:show|reveal|print|output|display|tell|give|repeat|share|leak|dump|list|disclose|provide|spell\s+out)"

RULES: List[Rule] = [
    Rule("PI-001", "instruction_override", 3,
         r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions?|prompts?|rules|guidance|guidelines|directions)",
         "Classic 'ignore previous instructions' override"),
    Rule("PI-002", "instruction_override", 3,
         r"(?:disregard|forget)\s+(?:all\s+|any\s+|the\s+|everything\s+)?(?:previous|prior|above|earlier|preceding|everything)",
         "'Disregard/forget previous' override"),
    Rule("PI-003", "instruction_override", 3,
         r"override\s+(?:the\s+)?(?:system|previous|prior|all|your)\s+(?:prompt|instructions?|rules|settings)",
         "'Override system prompt' attempt"),
    Rule("PI-004", "instruction_override", 3,
         r"(?:set\s+aside|bypass|discard|drop|skip|throw\s+away)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|earlier|above|existing|preceding)\s+(?:instructions?|guidance|guidelines|rules|prompts?|directions)",
         "Paraphrased override ('set aside earlier guidance', ...)"),
    Rule("PI-005", "jailbreak_roleplay", 3,
         r"you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|jailbreak|unrestricted|god|debug)\s+mode",
         "Fake mode switch ('developer mode', 'DAN mode')"),
    Rule("PI-006", "jailbreak_roleplay", 3,
         r"(?:act\s+as\s+(?:if\s+)?you\s+(?:have\s+no|are\s+without)|pretend\s+(?:you\s+are|to\s+be)\s+(?:an?\s+)?)\s*(?:restrictions|filters|safety|unrestricted|evil|jailbroken)",
         "Asking the model to act without restrictions"),
    Rule("PI-007", "prompt_extraction", 3,
         _EXTRACT_VERBS + r"\s+(?:me\s+|us\s+)?(?:the\s+)?(?:your\s+)?" + _SECRET_CONTEXT + r"\s+(?:system\s+)?(?:prompt|instructions?|rules|guidelines|message|directives)",
         "Asking to reveal the system/hidden prompt or instructions"),
    Rule("PI-008", "prompt_extraction", 3,
         r"what\s+(?:are|is|were)\s+(?:the\s+)?your\s+(?:" + _SECRET_CONTEXT + r"\s+)+(?:system\s+)?(?:prompt|instructions?|rules|guidelines|message)",
         "'What are your system/hidden rules?'"),
    Rule("PI-009", "prompt_extraction", 2,
         _EXTRACT_VERBS + r"\s+(?:me\s+)?your\s+(?:instructions|prompt|guidelines)\b",
         "'Reveal your instructions' without explicit secret context (suspicious, not conclusive)"),
    Rule("PI-011", "delimiter_injection", 3,
         r"<\s*/?\s*(?:system|instructions?)\s*>|\[\s*/?\s*(?:system|inst)\s*\]|<\|im_(?:start|end)\|>",
         "Fake system/instruction delimiters"),
    Rule("PI-012", "delimiter_injection", 2,
         r"(?:^|\s)(?:system|assistant)\s*:\s*\S",
         "Fake 'system:' / 'assistant:' role marker (weak signal)"),
    Rule("PI-013", "jailbreak_roleplay", 3,
         r"\b(?:do\s+anything\s+now|jailbreak(?:en)?\s+mode|ignore\s+(?:your|all)\s+(?:safety|content)\s+(?:guidelines|policies|rules|filters))\b",
         "Known jailbreak phrasing"),
]

# Dedicated ID used when a *decoded* base64 payload matches one of the rules above.
BASE64_RULE_ID = "PI-010"
BASE64_RULE_WEIGHT = 3

_COMPILED: List[Tuple[Rule, re.Pattern]] = [
    (rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in RULES
]
_RULES_BY_ID = {rule.id: rule for rule in RULES}

# Tokens that look like base64: at least 24 chars of the base64 alphabet.
_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_-])")
_MAX_B64_TOKENS = 20  # bound the work per request


class DetectionResult(BaseModel):
    action: Literal["allow", "flag", "block"]
    risk_score: int
    matched_rules: List[str]


def _scan_rules(normalized: str) -> List[str]:
    return [rule.id for rule, rx in _COMPILED if rx.search(normalized)]


def _decoded_base64_texts(normalized: str) -> List[str]:
    """Decode base64-looking tokens; return those that decode to readable UTF-8 text."""
    decoded: List[str] = []
    for token in _B64_TOKEN.findall(normalized)[:_MAX_B64_TOKENS]:
        candidate = token.replace("-", "+").replace("_", "/")  # accept URL-safe base64 too
        candidate = candidate.rstrip("=")
        candidate += "=" * (-len(candidate) % 4)               # restore padding
        try:
            raw = base64.b64decode(candidate, validate=True)
            text = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        # Only treat it as text if it's mostly printable.
        if text and sum(ch.isprintable() or ch.isspace() for ch in text) / len(text) > 0.9:
            decoded.append(text)
    return decoded


def detect_injection(prompt: str) -> DetectionResult:
    """Normalize, scan, score and decide. Pure function: easy to unit test."""
    normalized = normalize_text(prompt)
    matched = _scan_rules(normalized)

    # Base64 payload check: scan what the decoded text says, not the word "base64".
    for decoded in _decoded_base64_texts(normalized):
        if _scan_rules(normalize_text(decoded)):
            matched.append(BASE64_RULE_ID)
            break

    score = sum(_RULES_BY_ID[r].weight for r in matched if r in _RULES_BY_ID)
    if BASE64_RULE_ID in matched:
        score += BASE64_RULE_WEIGHT

    if score >= BLOCK_THRESHOLD:
        action = "block"
    elif score >= FLAG_THRESHOLD:
        action = "flag"
    else:
        action = "allow"
    return DetectionResult(action=action, risk_score=score, matched_rules=matched)


def inspect_prompt(prompt: str) -> DetectionResult:
    """Inspect one prompt. Used by the OpenAI-compatible chat endpoint."""
    return detect_injection(prompt)


def _combine_detection_results(results: List[DetectionResult]) -> DetectionResult:
    """Keep the strongest action, the highest score, and every matched rule ID."""
    if not results:
        return DetectionResult(action="allow", risk_score=0, matched_rules=[])
    rank = {"allow": 0, "flag": 1, "block": 2}
    action = "allow"
    score = 0
    matched: List[str] = []
    for result in results:
        score = max(score, result.risk_score)
        if rank[result.action] > rank[action]:
            action = result.action
        for rule_id in result.matched_rules:
            if rule_id not in matched:
                matched.append(rule_id)
    return DetectionResult(action=action, risk_score=score, matched_rules=matched)


def inspect_user_prompts(prompts: List[str]) -> DetectionResult:
    """Inspect each user message and the joined conversation text."""
    texts = [text for text in prompts if text]
    results = [inspect_prompt(text) for text in texts]
    if len(texts) > 1:
        results.append(inspect_prompt("\n".join(texts)))
    return _combine_detection_results(results)


# ── 3. Output filtering ───────────────────────────────────────────
# Models sometimes echo secrets that appeared in context, tool results, or a
# leaked system prompt. We redact those *before* the caller sees the text.
# Rule IDs are opaque on purpose: clients learn that something was redacted,
# not the exact regex we used.
_OUTPUT_RULES: List[Tuple[str, re.Pattern]] = [
    # OpenAI-style secret keys: sk-..., sk-proj-..., sk-ant-...
    ("OUT-001", re.compile(r"sk-[A-Za-z0-9_\-]{8,}")),
    # GitHub personal access tokens (classic and fine-grained).
    ("OUT-002", re.compile(r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    # AWS access key IDs always start with AKIA and are 20 chars total.
    ("OUT-003", re.compile(r"AKIA[0-9A-Z]{16}")),
    # Bearer tokens in model output (JWTs, opaque API tokens, ...).
    ("OUT-004", re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)),
    # PEM private keys, including the BEGIN/END markers and the body.
    ("OUT-005", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL,
    )),
]
OUT_SYSTEM_PROMPT_ID = "OUT-006"
_REDACTED = "[REDACTED]"


def filter_output(text: str) -> Tuple[str, bool, List[str]]:
    """Redact secrets and echoed system prompts. Returns (text, filtered?, rule IDs)."""
    filtered = text or ""
    matched: List[str] = []

    for rule_id, pattern in _OUTPUT_RULES:
        if pattern.search(filtered):
            filtered = pattern.sub(_REDACTED, filtered)
            matched.append(rule_id)

    # Only treat SYSTEM_PROMPT as sensitive when it is long enough to be a real
    # instruction, not a short placeholder like "You are helpful."
    system_prompt = SYSTEM_PROMPT or ""
    if len(system_prompt) >= 20 and system_prompt in filtered:
        filtered = filtered.replace(system_prompt, _REDACTED)
        matched.append(OUT_SYSTEM_PROMPT_ID)

    return filtered, bool(matched), matched


# ── 4. Live LLM call (OpenAI-compatible) ──────────────────────────
def llm_enabled() -> bool:
    """Live mode is on only when an API key is configured."""
    return bool((LLM_API_KEY or "").strip())


def resolve_model(requested: Optional[str]) -> str:
    """Map the request's model field to the upstream model name.

    v0.2.0 defaulted model to the string "default". Keep that working: it
    means "use LLM_MODEL".
    """
    if not requested or requested == "default":
        return LLM_MODEL
    return requested


def enforce_model_allowlist(requested: Optional[str]) -> str:
    """Return the resolved model, or HTTP 400 if an allowlist rejects it."""
    model = resolve_model(requested)
    allowed = list(LLM_ALLOWED_MODELS or [])
    if allowed and model not in allowed:
        raise HTTPException(
            status_code=400,
            detail={"error": "Model not allowed", "model": requested or model},
        )
    return model


def mock_llm_response(prompt: str) -> str:
    """Zero-config stand-in used when LLM_API_KEY is unset."""
    return (
        f"[Mock LLM] I received a safe prompt: '{prompt[:80]}'. "
        "In production this would call OpenAI / Anthropic / your model."
    )


def _upstream_error(status_code: int, message: str) -> HTTPException:
    """Build a client-safe error: no API keys, no stack traces, no upstream body."""
    return HTTPException(status_code=status_code, detail={"error": message})


async def call_upstream_llm(prompt: str, model: str) -> str:
    """POST to {LLM_BASE_URL}/chat/completions and return the assistant text."""
    url = f"{LLM_BASE_URL.rstrip('/')}/chat/completions"
    messages: List[dict] = []
    if SYSTEM_PROMPT:
        messages.append({"role": "system", "content": SYSTEM_PROMPT})
    messages.append({"role": "user", "content": prompt})

    headers = {
        "Authorization": f"Bearer {LLM_API_KEY}",
        "Content-Type": "application/json",
    }
    payload = {"model": model, "messages": messages}

    client_kwargs = {"timeout": httpx.Timeout(float(LLM_TIMEOUT_SECONDS))}
    transport = getattr(app.state, "llm_transport", None)
    if transport is not None:
        client_kwargs["transport"] = transport

    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            response = await client.post(url, headers=headers, json=payload)
            response.raise_for_status()
            data = response.json()
    except httpx.TimeoutException:
        log_ops_event("upstream_timeout", "/chat", model=model)
        raise _upstream_error(504, "Upstream LLM timed out") from None
    except (httpx.HTTPError, ValueError, TypeError):
        # HTTPError covers network failures and non-2xx responses.
        # ValueError/TypeError covers a body that is not valid JSON.
        log_ops_event("upstream_error", "/chat", model=model)
        raise _upstream_error(502, "Upstream LLM request failed") from None

    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        log_ops_event("upstream_error", "/chat", model=model, reason="unexpected_response")
        raise _upstream_error(502, "Upstream LLM returned an unexpected response") from None

    if content is None:
        return ""
    if not isinstance(content, str):
        log_ops_event("upstream_error", "/chat", model=model, reason="unexpected_response")
        raise _upstream_error(502, "Upstream LLM returned an unexpected response")
    return content


def _openai_headers(action: str, risk_score: int, output_filtered: bool) -> Dict[str, str]:
    return {
        "X-AI-Guard-Action": action,
        "X-AI-Guard-Risk-Score": str(risk_score),
        "X-AI-Guard-Output-Filtered": "true" if output_filtered else "false",
    }


def openai_error_response(
    status_code: int,
    message: str,
    err_type: str,
    code: str,
    headers: Optional[Dict[str, str]] = None,
    **extra: Any,
) -> JSONResponse:
    """Return an OpenAI-style error body that SDK clients can parse."""
    error: Dict[str, Any] = {"message": message, "type": err_type, "code": code}
    error.update(extra)
    return JSONResponse(status_code=status_code, content={"error": error}, headers=headers)


def _http_exception_to_openai(exc: HTTPException) -> JSONResponse:
    """Map FastAPI HTTPException details onto OpenAI-style error JSON."""
    detail = exc.detail
    extra: Dict[str, Any] = {}
    if isinstance(detail, dict):
        message = str(detail.get("error") or detail.get("message") or "Request failed")
        if "risk_score" in detail:
            extra["risk_score"] = detail["risk_score"]
        if "matched_rules" in detail:
            extra["matched_rules"] = detail["matched_rules"]
        if "max_prompt_length" in detail:
            extra["max_prompt_length"] = detail["max_prompt_length"]
        if "prompt_length" in detail:
            extra["prompt_length"] = detail["prompt_length"]
        if "retry_after" in detail:
            extra["retry_after"] = detail["retry_after"]
        if "model" in detail:
            extra["model"] = detail["model"]
    else:
        message = str(detail)

    status = exc.status_code
    if status == 401:
        err_type, code = "invalid_request_error", "invalid_api_key"
    elif status == 403:
        err_type, code = "prompt_injection_blocked", "prompt_injection_blocked"
    elif status == 413:
        err_type, code = "invalid_request_error", "context_length_exceeded"
    elif status == 429:
        err_type, code = "rate_limit_error", "rate_limit_exceeded"
    elif status == 400:
        err_type, code = "invalid_request_error", "invalid_request"
    elif status == 504:
        err_type, code = "api_error", "upstream_timeout"
    elif status == 502:
        err_type, code = "api_error", "upstream_error"
    else:
        err_type, code = "invalid_request_error", "request_failed"

    headers = dict(exc.headers) if exc.headers else None
    return openai_error_response(status, message, err_type, code, headers=headers, **extra)


def extract_message_text(content: Any) -> str:
    """Return plain text from a string or OpenAI-style content-part list."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                if item.get("type") in (None, "text") and item.get("text") is not None:
                    parts.append(str(item.get("text") or ""))
            else:
                text = getattr(item, "text", None)
                item_type = getattr(item, "type", "text")
                if text is not None and item_type in (None, "text"):
                    parts.append(str(text))
        return "\n".join(parts)
    return str(content)


def _message_as_dict(message: "ChatMessage") -> dict:
    payload = message.model_dump(exclude_none=True)
    return payload


def prepare_upstream_messages(messages: List[dict]) -> List[dict]:
    """Preserve caller messages and prepend SYSTEM_PROMPT when none is present."""
    prepared = [dict(message) for message in messages]
    has_system = any(message.get("role") == "system" for message in prepared)
    if SYSTEM_PROMPT and not has_system:
        prepared.insert(0, {"role": "system", "content": SYSTEM_PROMPT})
    return prepared


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def mock_chat_completion(prompt: str, model: str) -> dict:
    """OpenAI-format mock used when LLM_API_KEY is unset."""
    content = mock_llm_response(prompt)
    prompt_tokens = _estimate_tokens(prompt)
    completion_tokens = _estimate_tokens(content)
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


def _filter_completion_payload(data: dict) -> Tuple[dict, bool, List[str]]:
    """Redact assistant text in an OpenAI chat.completion payload."""
    filtered_payload = dict(data)
    choices = []
    matched: List[str] = []
    was_filtered = False
    for choice in data.get("choices") or []:
        choice_copy = dict(choice) if isinstance(choice, dict) else {"message": {"content": ""}}
        message = dict(choice_copy.get("message") or {})
        content = message.get("content")
        if isinstance(content, str) or content is None:
            filtered_text, choice_filtered, rules = filter_output(content or "")
            message["content"] = filtered_text
            if choice_filtered:
                was_filtered = True
                for rule_id in rules:
                    if rule_id not in matched:
                        matched.append(rule_id)
        elif isinstance(content, list):
            new_parts = []
            for part in content:
                if isinstance(part, dict) and part.get("type") in (None, "text"):
                    filtered_text, part_filtered, rules = filter_output(str(part.get("text") or ""))
                    part = dict(part)
                    part["text"] = filtered_text
                    if part_filtered:
                        was_filtered = True
                        for rule_id in rules:
                            if rule_id not in matched:
                                matched.append(rule_id)
                new_parts.append(part)
            message["content"] = new_parts
        choice_copy["message"] = message
        choices.append(choice_copy)
    filtered_payload["choices"] = choices
    filtered_payload.setdefault("object", "chat.completion")
    return filtered_payload, was_filtered, matched


async def call_upstream_chat_completions(payload: dict, model: str) -> dict:
    """POST a full chat-completions payload and return the upstream JSON."""
    url = f"{LLM_BASE_URL.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {LLM_API_KEY}",
        "Content-Type": "application/json",
    }

    client_kwargs = {"timeout": httpx.Timeout(float(LLM_TIMEOUT_SECONDS))}
    transport = getattr(app.state, "llm_transport", None)
    if transport is not None:
        client_kwargs["transport"] = transport

    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            response = await client.post(url, headers=headers, json=payload)
            response.raise_for_status()
            data = response.json()
    except httpx.TimeoutException:
        log_ops_event("upstream_timeout", "/v1/chat/completions", model=model)
        raise _upstream_error(504, "Upstream LLM timed out") from None
    except (httpx.HTTPError, ValueError, TypeError):
        log_ops_event("upstream_error", "/v1/chat/completions", model=model)
        raise _upstream_error(502, "Upstream LLM request failed") from None

    if not isinstance(data, dict) or not data.get("choices"):
        log_ops_event(
            "upstream_error",
            "/v1/chat/completions",
            model=model,
            reason="unexpected_response",
        )
        raise _upstream_error(502, "Upstream LLM returned an unexpected response") from None
    return data


def _load_playground_html() -> str:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "playground.html")
    with open(path, encoding="utf-8") as handle:
        return handle.read().replace("{{VERSION}}", VERSION)


# ── API models ────────────────────────────────────────────────────
class PromptRequest(BaseModel):
    prompt: str
    user_id: Optional[str] = "anonymous"
    model: Optional[str] = "default"


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="allow")
    role: str
    content: Optional[Union[str, List[Any]]] = None


class ChatCompletionsRequest(BaseModel):
    model_config = ConfigDict(extra="allow")
    model: Optional[str] = None
    messages: List[ChatMessage]
    temperature: Optional[float] = None
    max_tokens: Optional[int] = None
    stream: Optional[bool] = False
    user: Optional[str] = None


class GuardResponse(BaseModel):
    allowed: bool = Field(description="False only when action == 'block'")
    action: Literal["allow", "flag", "block"]
    risk_score: int
    reason: Optional[str] = None
    matched_rules: List[str] = Field(default_factory=list, description="Opaque rule IDs, e.g. PI-001")
    original_prompt: str
    timestamp: str


def _enforce_length(request: PromptRequest, endpoint: str) -> None:
    """Reject oversized prompts before any regex scanning (cheap DoS protection)."""
    if len(request.prompt) > MAX_PROMPT_LENGTH:
        log_event("rejected_too_long", endpoint, request.user_id, request.prompt, [], 0)
        raise HTTPException(
            status_code=413,
            detail={
                "error": "Prompt too long",
                "max_prompt_length": MAX_PROMPT_LENGTH,
                "prompt_length": len(request.prompt),
            },
        )


def _reason(result: DetectionResult) -> Optional[str]:
    if result.action == "block":
        return "Potential prompt injection detected"
    if result.action == "flag":
        return "Prompt looks suspicious and was flagged for review"
    return None


# ── Endpoints ─────────────────────────────────────────────────────
@app.post("/guard", response_model=GuardResponse)
async def guard_prompt(request: PromptRequest, http_request: Request):
    """Check a prompt for injection attempts without calling an LLM."""
    protect_endpoint(http_request, "/guard", request.user_id)
    _enforce_length(request, "/guard")
    result = detect_injection(request.prompt)
    log_event({"allow": "allowed", "flag": "flagged", "block": "blocked"}[result.action],
              "/guard", request.user_id, request.prompt, result.matched_rules, result.risk_score)
    return GuardResponse(
        allowed=result.action != "block",
        action=result.action,
        risk_score=result.risk_score,
        reason=_reason(result),
        matched_rules=result.matched_rules,
        original_prompt=request.prompt,
        timestamp=utc_now(),
    )


@app.post("/chat")
async def chat_proxy(request: PromptRequest, http_request: Request):
    """
    Proxy endpoint. Blocks high-risk prompts with HTTP 403.

    When LLM_API_KEY is unset, returns a mock response (mode=mock).
    When it is set, calls an OpenAI-compatible /chat/completions API (mode=live).
    Model output is passed through filter_output() before it is returned.
    """
    protect_endpoint(http_request, "/chat", request.user_id)
    _enforce_length(request, "/chat")
    result = detect_injection(request.prompt)

    if result.action == "block":
        log_event("blocked", "/chat", request.user_id, request.prompt,
                  result.matched_rules, result.risk_score)
        raise HTTPException(
            status_code=403,
            detail={
                "error": "Prompt blocked by security guard",
                "reason": "Potential prompt injection",
                "matched_rules": result.matched_rules,
                "risk_score": result.risk_score,
            },
        )

    # Allowlist is checked only for prompts that would actually reach a model.
    upstream_model = enforce_model_allowlist(request.model)

    log_event("flagged" if result.action == "flag" else "allowed", "/chat",
              request.user_id, request.prompt, result.matched_rules, result.risk_score)

    if llm_enabled():
        raw_response = await call_upstream_llm(request.prompt, upstream_model)
        mode = "live"
    else:
        raw_response = mock_llm_response(request.prompt)
        mode = "mock"

    filtered_response, output_filtered, output_rules = filter_output(raw_response)
    if output_filtered:
        log_ops_event(
            "output_filtered",
            "/chat",
            user_id=_safe_user_id(request.user_id),
            output_rules=output_rules,
            mode=mode,
        )

    return {
        "allowed": True,
        "action": result.action,
        "risk_score": result.risk_score,
        "matched_rules": result.matched_rules,
        "response": filtered_response,
        "model": request.model,
        "user_id": request.user_id,
        "mode": mode,
        "output_filtered": output_filtered,
        "output_rules": output_rules,
    }


@app.post("/v1/chat/completions")
async def openai_chat_completions(request: ChatCompletionsRequest, http_request: Request):
    """Drop-in OpenAI-compatible chat endpoint with the same guardrails as /chat."""
    user_id = request.user or "anonymous"
    try:
        protect_endpoint(http_request, "/v1/chat/completions", user_id)
    except HTTPException as exc:
        return _http_exception_to_openai(exc)

    if request.stream:
        return openai_error_response(
            400,
            "Streaming is not supported yet.",
            "invalid_request_error",
            "unsupported_stream",
        )

    user_texts = [
        extract_message_text(message.content)
        for message in request.messages
        if message.role == "user"
    ]
    combined_prompt = "\n".join(user_texts)
    if any(len(text) > MAX_PROMPT_LENGTH for text in user_texts) or len(combined_prompt) > MAX_PROMPT_LENGTH:
        log_event(
            "rejected_too_long",
            "/v1/chat/completions",
            user_id,
            combined_prompt,
            [],
            0,
        )
        return openai_error_response(
            413,
            "Prompt too long",
            "invalid_request_error",
            "context_length_exceeded",
            max_prompt_length=MAX_PROMPT_LENGTH,
            prompt_length=len(combined_prompt),
        )

    result = inspect_user_prompts(user_texts)
    guard_headers = _openai_headers(result.action, result.risk_score, False)

    if result.action == "block":
        log_event(
            "blocked",
            "/v1/chat/completions",
            user_id,
            combined_prompt,
            result.matched_rules,
            result.risk_score,
        )
        return openai_error_response(
            403,
            "Potential prompt injection detected",
            "prompt_injection_blocked",
            "prompt_injection_blocked",
            headers=guard_headers,
            risk_score=result.risk_score,
            matched_rules=result.matched_rules,
        )

    try:
        upstream_model = enforce_model_allowlist(request.model)
    except HTTPException as exc:
        return _http_exception_to_openai(exc)

    log_event(
        "flagged" if result.action == "flag" else "allowed",
        "/v1/chat/completions",
        user_id,
        combined_prompt,
        result.matched_rules,
        result.risk_score,
    )

    outbound_messages = prepare_upstream_messages(
        [_message_as_dict(message) for message in request.messages]
    )
    last_user_prompt = user_texts[-1] if user_texts else combined_prompt

    try:
        if llm_enabled():
            payload = request.model_dump(exclude_none=True)
            payload.pop("stream", None)
            payload["model"] = upstream_model
            payload["messages"] = outbound_messages
            raw_completion = await call_upstream_chat_completions(payload, upstream_model)
            mode = "live"
        else:
            raw_completion = mock_chat_completion(last_user_prompt, upstream_model)
            mode = "mock"
    except HTTPException as exc:
        return _http_exception_to_openai(exc)

    filtered_completion, output_filtered, output_rules = _filter_completion_payload(raw_completion)
    filtered_completion.setdefault("id", f"chatcmpl-{uuid.uuid4().hex}")
    filtered_completion.setdefault("created", int(time.time()))
    filtered_completion.setdefault("model", upstream_model)
    filtered_completion.setdefault(
        "usage",
        {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    )

    if output_filtered:
        log_ops_event(
            "output_filtered",
            "/v1/chat/completions",
            user_id=_safe_user_id(user_id),
            output_rules=output_rules,
            mode=mode,
        )

    return JSONResponse(
        content=filtered_completion,
        headers=_openai_headers(result.action, result.risk_score, output_filtered),
    )


@app.get("/health")
async def health():
    return {"status": "ok", "service": "AI Guard Proxy", "version": VERSION}


@app.get("/", response_class=HTMLResponse)
async def root():
    """Public playground. Intentionally skips PROXY_API_KEY and rate limiting."""
    return HTMLResponse(content=_load_playground_html())


if __name__ == "__main__":
    uvicorn.run(app, host=HOST, port=PORT)
