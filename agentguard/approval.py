"""Pluggable approval gates.

When an action is irreversible (or the policy says so), execution pauses and
an :class:`ApprovalRequest` goes to a backend. Backends are pluggable so teams
route approvals through whatever they already run — a terminal prompt in dev,
a Slack/HTTP webhook in prod, a custom callback in tests.
"""

from __future__ import annotations

import json
import time
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Callable

from .classify import ActionClass


@dataclass
class ApprovalRequest:
    tool: str
    args_preview: str
    classification: ActionClass | None
    reason: str
    requested_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "args_preview": self.args_preview,
            "reason": self.reason,
            "reversible": self.classification.reversible if self.classification else None,
            "blast_radius": self.classification.blast_radius.value if self.classification else None,
            "requested_at": self.requested_at,
        }


class ApprovalBackend(ABC):
    """Return True to approve, False to deny. Raise nothing; a backend error
    is treated as a denial by the guard (fail closed)."""

    @abstractmethod
    def request(self, req: ApprovalRequest) -> bool: ...


class StaticApproval(ApprovalBackend):
    """Always approve or always deny. ``deny`` is the right default for
    unattended CI runs: irreversible actions simply cannot happen."""

    def __init__(self, approve: bool):
        self.approve = approve

    def request(self, req: ApprovalRequest) -> bool:
        return self.approve


class CallbackApproval(ApprovalBackend):
    """Delegate to any callable ``(ApprovalRequest) -> bool``."""

    def __init__(self, fn: Callable[[ApprovalRequest], bool]):
        self.fn = fn

    def request(self, req: ApprovalRequest) -> bool:
        return bool(self.fn(req))


class CLIApproval(ApprovalBackend):
    """Interactive terminal prompt — the dev-loop backend."""

    def request(self, req: ApprovalRequest) -> bool:
        cls = req.classification
        radius = cls.blast_radius.value if cls else "unknown"
        print("\n=== AgentGuard approval required ===")
        print(f"tool:         {req.tool}")
        print(f"args:         {req.args_preview[:500]}")
        print(f"blast radius: {radius}")
        print(f"reason:       {req.reason}")
        answer = input("approve? [y/N] ").strip().lower()
        return answer in ("y", "yes")


class WebhookApproval(ApprovalBackend):
    """POST the request as JSON to a URL; expect ``{"approved": true|false}``.

    Synchronous by design — the agent loop blocks until the endpoint answers,
    which is exactly the semantics you want for a gate. Wire the URL to a
    Slack workflow, an internal approvals service, PagerDuty, whatever.
    """

    def __init__(self, url: str, timeout_seconds: int = 300, headers: dict | None = None):
        self.url = url
        self.timeout_seconds = timeout_seconds
        self.headers = headers or {}

    def request(self, req: ApprovalRequest) -> bool:
        body = json.dumps(req.to_dict()).encode()
        http_req = urllib.request.Request(
            self.url,
            data=body,
            headers={"Content-Type": "application/json", **self.headers},
            method="POST",
        )
        try:
            with urllib.request.urlopen(http_req, timeout=self.timeout_seconds) as resp:
                payload = json.loads(resp.read().decode() or "{}")
            return bool(payload.get("approved", False))
        except Exception:
            return False  # fail closed


def backend_from_config(name: str, *, url: str | None = None,
                        timeout_seconds: int = 300) -> ApprovalBackend:
    name = (name or "cli").lower()
    if name == "cli":
        return CLIApproval()
    if name == "allow":
        return StaticApproval(True)
    if name == "deny":
        return StaticApproval(False)
    if name == "webhook":
        if not url:
            raise ValueError("approval.backend=webhook requires approval.url")
        return WebhookApproval(url, timeout_seconds=timeout_seconds)
    raise ValueError(f"Unknown approval backend: {name!r}")
