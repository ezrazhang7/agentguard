"""Structured audit trail + tripwire evaluation.

Every tool call — allowed, blocked, denied, or errored — becomes one JSONL
record with full context. Prevention can fail; the audit trail means detection
doesn't. Tripwires run over this same history to catch bad *sequences*
(recon → recon → recon → DROP) before the final destructive call executes.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .policy import Tripwire

#: Decisions that represent the final outcome of a call attempt. "flagged" is
#: informational — a tripwire in flag mode writes it *in addition to* the
#: call's terminal record, so counting raw records double-counts flagged calls
#: (inflating budgets) and lets one flagged call satisfy two tripwire steps.
TERMINAL_DECISIONS = frozenset({
    "allowed", "blocked", "scope_violation", "rate_limited",
    "approval_denied", "approval_timeout", "error",
})

#: Decisions where the wrapped tool actually ran ("error" means it ran and
#: raised). Budgets count these: a blocked or denied *attempt* never executed,
#: so it should not eat the budget for legitimate later calls — otherwise a
#: burst of blocked attempts soft-DoSes the tool.
EXECUTED_DECISIONS = frozenset({"allowed", "error"})


@dataclass
class AuditRecord:
    tool: str
    args_preview: str
    decision: str                 # allowed | blocked | scope_violation | rate_limited |
                                  # approval_denied | approval_timeout | flagged | error
    reason: str = ""
    reversible: bool | None = None
    blast_radius: str | None = None
    duration_ms: float | None = None
    result_preview: str | None = None
    session_id: str = ""
    record_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "record_id": self.record_id,
            "session_id": self.session_id,
            "timestamp": self.timestamp,
            "tool": self.tool,
            "args_preview": self.args_preview,
            "decision": self.decision,
            "reason": self.reason,
            "reversible": self.reversible,
            "blast_radius": self.blast_radius,
            "duration_ms": self.duration_ms,
            "result_preview": self.result_preview,
        }


class AuditLog:
    """In-memory session history + optional JSONL sink on disk."""

    def __init__(self, path: str | Path | None = None, session_id: str | None = None):
        self.path = Path(path) if path else None
        self.session_id = session_id or uuid.uuid4().hex[:12]
        self.records: list[AuditRecord] = []
        self._lock = threading.Lock()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: AuditRecord) -> AuditRecord:
        record.session_id = self.session_id
        with self._lock:
            self.records.append(record)
            if self.path:
                with self.path.open("a") as f:
                    f.write(json.dumps(record.to_dict(), default=str) + "\n")
        return record

    # ------------------------------------------------------------ queries

    def calls_for(self, tool: str, *, executed_only: bool = False) -> int:
        """Count call *attempts* for a tool (terminal records), or only calls
        that actually executed when ``executed_only`` is set. Non-terminal
        records ("flagged") never count: a tripwire flag is written in
        addition to the call's terminal record and must not double-count."""
        wanted = EXECUTED_DECISIONS if executed_only else TERMINAL_DECISIONS
        return sum(1 for r in self.records
                   if r.tool == tool and r.decision in wanted)

    def total_calls(self) -> int:
        """Total call attempts this session (terminal records only)."""
        return sum(1 for r in self.records if r.decision in TERMINAL_DECISIONS)

    def executed_calls(self) -> int:
        """Number of calls this session that actually reached the tool."""
        return sum(1 for r in self.records if r.decision in EXECUTED_DECISIONS)

    def recent(self, n: int) -> list[AuditRecord]:
        return self.records[-n:]

    # ---------------------------------------------------------- tripwires

    def check_tripwires(
        self,
        tripwires: list[Tripwire],
        current_tool: str,
        current_args_preview: str,
    ) -> Tripwire | None:
        """Return the first tripwire whose sequence matches the recent history
        with the *current, not-yet-executed* call as the final step."""
        for tw in tripwires:
            steps = tw.compiled_steps()
            if not steps:
                continue

            last_tool, last_pattern = steps[-1]
            if last_tool != current_tool:
                continue
            if last_pattern and not last_pattern.search(current_args_preview):
                continue

            prior_steps = steps[:-1]
            if not prior_steps:
                return tw

            # Sequence matching runs over terminal records only: a call whose
            # tripwire flag wrote an extra "flagged" record must count as ONE
            # step of a sequence, not two.
            terminal = [r for r in self.records if r.decision in TERMINAL_DECISIONS]
            window = terminal[-max(tw.window - 1, len(prior_steps)):]
            if self._is_subsequence(prior_steps, window):
                return tw
        return None

    @staticmethod
    def _is_subsequence(steps, records) -> bool:
        i = 0
        for rec in records:
            tool, pattern = steps[i]
            if rec.tool == tool and (pattern is None or pattern.search(rec.args_preview)):
                i += 1
                if i == len(steps):
                    return True
        return False
