"""Deterministic secret redaction for audit trails and approval payloads.

Tool arguments routinely carry credentials — API keys, bearer tokens, DB
connection strings, private keys. AgentGuard writes an ``args_preview`` to a
JSONL audit log and ships it to approval backends (a Slack webhook, a CLI
prompt). Neither should ever contain a live secret in plaintext.

Redaction is applied to the *preview only*. The full argument still reaches
the wrapped tool unchanged — redaction is about what gets logged and shown to
a human, never about altering the call itself. It is deterministic (no model,
no network) and on by default; it can only ever remove information, so it is
always safe to run.
"""

from __future__ import annotations

import re

_PLACEHOLDER = "«redacted»"

# Each entry redacts the *secret portion* of a match while keeping enough
# structure that the log stays readable ("password=«redacted»", not a blank).
# Patterns are intentionally conservative: they target well-known secret
# shapes rather than trying to guess at arbitrary high-entropy strings, which
# would produce false positives on legitimate IDs.
_PATTERNS: list[tuple[re.Pattern, str]] = [
    # Authorization: Bearer <jwt-ish>. Runs BEFORE the generic key=value rule:
    # otherwise "authorization: Bearer <token>" redacts the word "Bearer" as
    # the value and leaves the real token exposed. The optional leading
    # authorization/auth label is consumed here so it can't re-trigger.
    (
        re.compile(
            r"(?i)\b((?:authorization\s*[=:]\s*|auth\s*[=:]\s*)?Bearer)\s+"
            r"[A-Za-z0-9._\-]{4,}"
        ),
        lambda m: f"{m.group(1)} {_PLACEHOLDER}",
    ),
    # key=value / key: value where the key names a secret. Captures the key so
    # we can re-emit it, redacts the value up to a delimiter.
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|"
            r"access[_-]?key|secret[_-]?key|auth|authorization|"
            r"client[_-]?secret|private[_-]?key|session)\b"
            r"(\s*[=:]\s*|\s+)"
            r"(?!bearer\b)([^\s,;&\"']+)"
        ),
        lambda m: f"{m.group(1)}{m.group(2)}{_PLACEHOLDER}",
    ),
    # AWS access key IDs.
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), lambda m: _PLACEHOLDER),
    # GitHub tokens (classic + fine-grained).
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), lambda m: _PLACEHOLDER),
    # Slack tokens.
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), lambda m: _PLACEHOLDER),
    # OpenAI-style keys.
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), lambda m: _PLACEHOLDER),
    # PEM private-key blocks.
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.S,
        ),
        lambda m: _PLACEHOLDER,
    ),
    # Credentials embedded in URLs: scheme://user:secret@host
    (
        re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s:/@]+):([^\s@/]+)@"),
        lambda m: f"{m.group(1)}:{_PLACEHOLDER}@",
    ),
]


def redact(text: str) -> str:
    """Return ``text`` with recognized secret shapes replaced by a placeholder.

    Deterministic and idempotent: running it twice yields the same result.
    Never raises — redaction failure must not break the audit path.
    """
    if not text:
        return text
    out = text
    for pattern, replacement in _PATTERNS:
        try:
            out = pattern.sub(replacement, out)
        except re.error:
            continue
    return out
