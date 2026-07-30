"""AgentGuard exceptions.

Every enforcement failure raises a typed exception so calling code (or an
agent-loop adapter) can distinguish *why* a tool call was stopped and surface
that back to the model as a structured tool error instead of crashing.
"""

from __future__ import annotations


class AgentGuardError(Exception):
    """Base class for all AgentGuard enforcement errors."""

    #: machine-readable decision code, mirrored into the audit log
    code = "error"

    def __init__(self, message: str, *, tool: str | None = None, detail: dict | None = None):
        super().__init__(message)
        self.tool = tool
        self.detail = detail or {}

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "tool": self.tool,
            "message": str(self),
            "detail": self.detail,
        }


class ToolBlocked(AgentGuardError):
    """A hard block fired: blocked pattern, tripwire, or explicit deny rule."""

    code = "blocked"


class ScopeViolation(AgentGuardError):
    """The agent called a tool outside its declared scope."""

    code = "scope_violation"


class RateLimitExceeded(AgentGuardError):
    """Per-tool or per-session call budget exhausted."""

    code = "rate_limited"


class ApprovalDenied(AgentGuardError):
    """A human (or approval backend) rejected the action."""

    code = "approval_denied"


class ApprovalTimeout(AgentGuardError):
    """No approval decision arrived within the configured timeout."""

    code = "approval_timeout"


class PolicyError(AgentGuardError):
    """The policy file itself is invalid."""

    code = "policy_error"
