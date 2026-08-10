"""AgentGuard: deterministic guardrails for AI agent tool calls.

Treat AI agents like untrusted users. Zero-trust, least-privilege,
blast-radius-minimization — enforced as middleware at the tool boundary,
declared in version-controlled YAML, never negotiated in a prompt.
"""

from .approval import (
    ApprovalBackend,
    ApprovalRequest,
    CallbackApproval,
    CLIApproval,
    StaticApproval,
    WebhookApproval,
)
from .audit import AuditLog, AuditRecord
from .classify import ActionClass, BlastRadius, classify_action
from .exceptions import (
    AgentGuardError,
    ApprovalDenied,
    ApprovalTimeout,
    PolicyError,
    RateLimitExceeded,
    ScopeViolation,
    ToolBlocked,
)
from .guard import Guard
from .policy import Policy, ToolRule, Tripwire
from .redact import redact

__version__ = "0.1.1"

__all__ = [
    "Guard",
    "Policy",
    "ToolRule",
    "Tripwire",
    "AuditLog",
    "AuditRecord",
    "ActionClass",
    "BlastRadius",
    "classify_action",
    "redact",
    "ApprovalBackend",
    "ApprovalRequest",
    "CLIApproval",
    "WebhookApproval",
    "StaticApproval",
    "CallbackApproval",
    "AgentGuardError",
    "ToolBlocked",
    "ScopeViolation",
    "RateLimitExceeded",
    "ApprovalDenied",
    "ApprovalTimeout",
    "PolicyError",
]
