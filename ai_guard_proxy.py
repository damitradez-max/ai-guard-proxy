"""
AI Guard Proxy v0.2.0
====================

A lightweight LLM proxy with prompt-injection detection.

Pipeline for every prompt:

    raw prompt
      -> length limit (413 if too long, BEFORE any regex work)
      -> normalize_text()   (NFKC, strip invisible chars, fold homoglyphs, collapse whitespace)
      -> rule scan          (structured rules -> opaque IDs like "PI-001")
      -> base64 scan        (decode base64-looking tokens, scan the decoded text too)
      -> risk score         -> action: allow / flag / block
      -> structured JSON log (no raw prompt text, no raw newlines)

Educational note: regex rules are a useful first layer, but they are not a
complete defense. See the README for known limitations.
"""

import base64
import binascii
import hashlib
import json
import logging
import os
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Literal, Optional, Tuple

import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

VERSION = "0.2.0"

# ── Configuration (environment variables) ─────────────────────────
def _int_env(name: str, default: int) -> int:
    """Read a positive integer from the environment, falling back safely."""
    try:
        value = int(os.getenv(name, str(default)))
        return value if value > 0 else default
    except ValueError:
        return default


MAX_PROMPT_LENGTH = _int_env("MAX_PROMPT_LENGTH", 8000)
HOST = os.getenv("HOST", "127.0.0.1")  # localhost only by default
PORT = _int_env("PORT", 8000)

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


def utc_now() -> str:
    """Timezone-aware UTC timestamp, e.g. 2026-12-18T07:05:26.806775+00:00."""
    return datetime.now(timezone.utc).isoformat()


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


# ── API models ────────────────────────────────────────────────────
class PromptRequest(BaseModel):
    prompt: str
    user_id: Optional[str] = "anonymous"
    model: Optional[str] = "default"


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
async def guard_prompt(request: PromptRequest):
    """Check a prompt for injection attempts without calling an LLM."""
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
async def chat_proxy(request: PromptRequest):
    """
    Proxy endpoint. Blocks high-risk prompts with HTTP 403.
    Still returns a mock response; a real LLM call comes in a later version.
    """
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

    log_event("flagged" if result.action == "flag" else "allowed", "/chat",
              request.user_id, request.prompt, result.matched_rules, result.risk_score)

    mock_response = (
        f"[Mock LLM] I received a safe prompt: '{request.prompt[:80]}'. "
        "In production this would call OpenAI / Anthropic / your model."
    )
    return {
        "allowed": True,
        "action": result.action,
        "risk_score": result.risk_score,
        "matched_rules": result.matched_rules,
        "response": mock_response,
        "model": request.model,
        "user_id": request.user_id,
    }


@app.get("/health")
async def health():
    return {"status": "ok", "service": "AI Guard Proxy", "version": VERSION}


@app.get("/")
async def root():
    return {
        "message": "AI Guard Proxy is running",
        "version": VERSION,
        "endpoints": {
            "POST /guard": "Check a prompt without calling an LLM",
            "POST /chat": "Proxy that blocks suspicious prompts (403 when blocked)",
            "GET /health": "Health check",
        },
    }


if __name__ == "__main__":
    uvicorn.run(app, host=HOST, port=PORT)
