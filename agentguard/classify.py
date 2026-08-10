"""Action classification: reversible vs irreversible, blast radius estimation.

The core organizing axis of AgentGuard: *reversibility*. Creating a migration
script, writing to staging, opening a PR — reversible. Dropping a table,
sending an email, wiring money — not. You build the permission model around
that axis, and when a policy doesn't explicitly say, these heuristics decide
whether an action deserves an approval gate.

These are deliberately conservative, deterministic string/AST-lite heuristics.
No model calls: the guard must not depend on the judgment of the thing it is
guarding.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, field
from enum import Enum


class BlastRadius(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class ActionClass:
    reversible: bool
    blast_radius: BlastRadius
    reasons: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# Signature tables. Each entry: (regex, reversible, blast_radius, reason)
# Matched against the serialized arguments of a tool call.
# --------------------------------------------------------------------------

_SQL_SIGNATURES: list[tuple[re.Pattern, bool, BlastRadius, str]] = [
    (re.compile(r"(?is)\bdrop\s+(table|database|schema|index)\b"), False, BlastRadius.HIGH,
     "SQL DROP destroys objects and their data"),
    (re.compile(r"(?is)\btruncate\s+table?\b|\btruncate\b"), False, BlastRadius.HIGH,
     "TRUNCATE deletes all rows without logging individual deletes"),
    (re.compile(r"(?is)\bdelete\s+from\b(?!.*\bwhere\b)"), False, BlastRadius.HIGH,
     "DELETE without WHERE clears an entire table"),
    (re.compile(r"(?is)\bupdate\s+\S+\s+set\b(?!.*\bwhere\b)"), False, BlastRadius.HIGH,
     "UPDATE without WHERE rewrites an entire table"),
    (re.compile(r"(?is)\bdelete\s+from\b.*\bwhere\b"), False, BlastRadius.MEDIUM,
     "Targeted DELETE removes data"),
    (re.compile(r"(?is)\balter\s+table\b.*\bdrop\s+column\b"), False, BlastRadius.HIGH,
     "Dropping a column destroys data"),
    (re.compile(r"(?is)\bgrant\b|\brevoke\b"), False, BlastRadius.MEDIUM,
     "Permission changes alter the security posture"),
    (re.compile(r"(?is)^\s*(select|show|describe|explain|with)\b(?!.*\b(delete|drop|update|insert|truncate)\b)"),
     True, BlastRadius.LOW, "Read-only query"),
]

_SHELL_SIGNATURES: list[tuple[re.Pattern, bool, BlastRadius, str]] = [
    (re.compile(r"(?i)\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)[a-z]*\b"), False, BlastRadius.HIGH,
     "Recursive force delete"),
    (re.compile(r"(?i)\brm\s+-r"), False, BlastRadius.HIGH, "Recursive delete"),
    (re.compile(r"(?i)\bmkfs(\.\w+)?\b"), False, BlastRadius.HIGH, "Formats a filesystem"),
    (re.compile(r"(?i)\bdd\s+.*of=/dev/"), False, BlastRadius.HIGH, "Raw write to a block device"),
    (re.compile(r"(?i)(curl|wget)[^|;&]*\|\s*(ba)?sh\b"), False, BlastRadius.HIGH,
     "Pipes remote code straight into a shell"),
    (re.compile(r"(?i)\bchmod\s+(-r\s+)?777\b"), False, BlastRadius.MEDIUM,
     "World-writable permissions"),
    (re.compile(r"(?i)\bgit\s+push\s+.*(--force|-f)\b"), False, BlastRadius.HIGH,
     "Force push rewrites remote history"),
    (re.compile(r"(?i)\bgit\s+reset\s+--hard\b"), False, BlastRadius.MEDIUM,
     "Hard reset discards local changes"),
    (re.compile(r"(?i)\b(shutdown|reboot|halt)\b"), False, BlastRadius.MEDIUM,
     "Host power state change"),
    (re.compile(r"(?i)\bkubectl\s+delete\b"), False, BlastRadius.HIGH, "Deletes cluster resources"),
    (re.compile(r"(?i)\bterraform\s+(destroy|apply)\b"), False, BlastRadius.HIGH,
     "Mutates real infrastructure"),
    (re.compile(r"(?i)\baws\s+s3\s+(rm|rb)\b"), False, BlastRadius.HIGH, "Deletes S3 data"),
]

_GENERIC_SIGNATURES: list[tuple[re.Pattern, bool, BlastRadius, str]] = [
    (re.compile(r"(?i)\b(send|sent)_?(email|sms|message|invoice)\b"), False, BlastRadius.MEDIUM,
     "Outbound communication cannot be unsent"),
    (re.compile(r"(?i)\b(transfer|payment|charge|refund|payout|wire)\b"), False, BlastRadius.HIGH,
     "Money movement"),
    (re.compile(r"(?i)\bdelete\b|\bdestroy\b|\bpurge\b|\bwipe\b"), False, BlastRadius.MEDIUM,
     "Deletion verb in arguments"),
]

# Tool-name level hints, used when args alone are inconclusive.
_NAME_HINTS: list[tuple[re.Pattern, bool, BlastRadius, str]] = [
    (re.compile(r"(?i)^(get|list|read|search|fetch|describe|show|query|lookup)_"), True, BlastRadius.LOW,
     "Read-prefixed tool name"),
    (re.compile(r"(?i)^(delete|remove|drop|destroy|purge|terminate)_"), False, BlastRadius.HIGH,
     "Destructive tool name"),
    (re.compile(r"(?i)^(send|post|publish|deploy|release)_"), False, BlastRadius.MEDIUM,
     "Externally visible side effect"),
]


_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_LINE_COMMENT = re.compile(r"(--|#)[^\n]*")
_WHITESPACE = re.compile(r"\s+")


def normalize_for_matching(blob: str) -> str:
    """Strip SQL comment tokens and collapse whitespace so comment-based
    evasion (``DROP/**/TABLE``, ``DELETE FROM x -- WHERE ...``) can't split
    a destructive signature. Matching always runs against BOTH the raw blob
    and this normalized form: normalization must only ever *add* detection
    surface, never remove it (stripping ``--`` from a raw shell string would
    otherwise blind us to ``git push --force``)."""
    out = _BLOCK_COMMENT.sub(" ", blob)
    out = _LINE_COMMENT.sub(" ", out)
    return _WHITESPACE.sub(" ", out).strip()


# Unicode general categories that carry no visible glyph and can be inserted
# mid-keyword to split a destructive signature (zero-width space/joiner,
# BOM, bidi controls, soft hyphen, etc.): Cf (format) and Cc (control, minus
# the whitespace we legitimately want to keep for other surfaces).
_INVISIBLE_KEEP = {"\t", "\n", "\r"}


def strip_invisibles(blob: str, *, replacement: str = "") -> str:
    """Remove zero-width and format/control characters that can be inserted
    to split a keyword. NFKC first folds compatibility variants (full-width,
    etc.) onto their ASCII equivalents.

    ``replacement`` controls what invisibles collapse to:

    - ``""`` catches *intra*-word splits: ``DR\\u200bOP`` -> ``DROP``.
    - ``" "`` catches *inter*-word splits where the invisible stood in for
      the separator: ``DROP\\ufeffTABLE`` -> ``DROP TABLE``.

    Both surfaces are matched, so an attacker cannot pick a split point that
    evades both.
    """
    folded = unicodedata.normalize("NFKC", blob)
    return "".join(
        ch if (ch in _INVISIBLE_KEEP or unicodedata.category(ch) not in ("Cf", "Cc"))
        else replacement
        for ch in folded
    )


_STATEMENT_SPLIT = re.compile(r";")


def _split_statements(text: str) -> list[str]:
    """Split a blob into candidate SQL statements on ``;``. Stacked queries
    (``UPDATE users SET admin=1; SELECT 1 WHERE true``) otherwise let a WHERE
    in a *later* statement satisfy the no-WHERE negative-lookahead guarding an
    *earlier*, unbounded one. Matching each fragment on its own closes that.
    Fragments shorter than a keyword are dropped as noise."""
    return [frag.strip() for frag in _STATEMENT_SPLIT.split(text) if frag.strip()]


def match_surfaces(blob: str) -> tuple[str, ...]:
    """Every string a pattern must be tested against. Each surface only ever
    *adds* detection: an attacker cannot evade by triggering one transform,
    because the raw blob is always matched too. Order is irrelevant; callers
    test all of them.

    - raw blob
    - comment-stripped + whitespace-collapsed
    - invisibles removed (intra-word unicode split evasion)
    - invisibles -> space (inter-word unicode split evasion)
    - comment-strip layered on each invisible surface
    - each of the above split into individual ``;``-delimited statements, so a
      WHERE in one statement can't vouch for a destructive sibling statement
    """
    stripped = strip_invisibles(blob, replacement="")
    spaced = strip_invisibles(blob, replacement=" ")
    base = {
        blob,
        normalize_for_matching(blob),
        stripped,
        normalize_for_matching(stripped),
        spaced,
        normalize_for_matching(spaced),
    }
    surfaces = set(base)
    for surface in base:
        if ";" in surface:
            surfaces.update(_split_statements(surface))
    return tuple(surfaces)


def serialize_args(args: tuple, kwargs: dict) -> str:
    """Flatten call arguments into a single searchable string."""
    parts = []
    for a in args:
        parts.append(_to_str(a))
    for k, v in kwargs.items():
        parts.append(f"{k}={_to_str(v)}")
    return " ".join(parts)


def _to_str(value) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, default=str)
    except (TypeError, ValueError):
        return str(value)


def classify_action(tool_name: str, args: tuple = (), kwargs: dict | None = None) -> ActionClass:
    """Classify a tool call. Conservative: any irreversible signature wins."""
    kwargs = kwargs or {}
    blob = serialize_args(args, kwargs)
    return classify_surfaces(tool_name, match_surfaces(blob))


def classify_surfaces(tool_name: str, surfaces: tuple[str, ...]) -> ActionClass:
    """Classify from precomputed matching surfaces.

    The Guard computes surfaces once per call (for its blocklist) and passes
    the same tuple here, so the two enforcement paths can never disagree about
    what text they matched — and the (now nontrivial) surface expansion runs
    once, not twice.
    """
    hits: list[tuple[bool, BlastRadius, str]] = []
    for table in (_SQL_SIGNATURES, _SHELL_SIGNATURES, _GENERIC_SIGNATURES):
        for pattern, reversible, radius, reason in table:
            if any(pattern.search(s) for s in surfaces):
                hits.append((reversible, radius, reason))

    if not hits:
        for pattern, reversible, radius, reason in _NAME_HINTS:
            if pattern.search(tool_name):
                hits.append((reversible, radius, reason))

    if not hits:
        # Unknown action: assume reversible but non-trivial.
        return ActionClass(reversible=True, blast_radius=BlastRadius.LOW,
                           reasons=["No destructive signature matched"])

    irreversible_hits = [h for h in hits if not h[0]]
    if irreversible_hits:
        radius = max((h[1] for h in irreversible_hits),
                     key=lambda r: ["low", "medium", "high"].index(r.value))
        return ActionClass(reversible=False, blast_radius=radius,
                           reasons=[h[2] for h in irreversible_hits])

    radius = max((h[1] for h in hits),
                 key=lambda r: ["low", "medium", "high"].index(r.value))
    return ActionClass(reversible=True, blast_radius=radius, reasons=[h[2] for h in hits])
