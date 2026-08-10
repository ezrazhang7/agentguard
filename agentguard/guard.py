"""The Guard: deterministic middleware around the tool boundary.

Enforcement pipeline for every call, in order:

1. **Scope** — is this tool inside the agent's declared allow/deny globs?
2. **Rate limits** — per-tool and per-session call budgets.
3. **Hard blocks** — regex-level destructive-pattern matching on the args.
4. **Tripwires** — sequence detection over the audit history.
5. **Classification** — reversible vs irreversible, blast radius.
6. **Approval gate** — irreversible or flagged actions pause for a human.
7. **Execute + audit** — run the tool, log everything either way.

The model never negotiates any of this. It's config, not prompt.
"""

from __future__ import annotations

import functools
import threading
import time
from typing import Callable

from .approval import ApprovalBackend, ApprovalRequest, backend_from_config
from .audit import AuditLog, AuditRecord
from .classify import ActionClass, classify_surfaces, match_surfaces, serialize_args
from .exceptions import (
    ApprovalDenied,
    ApprovalTimeout,
    RateLimitExceeded,
    ScopeViolation,
    ToolBlocked,
)
from .policy import Policy, ToolRule
from .redact import redact

_PREVIEW_LEN = 800


class Guard:
    def __init__(
        self,
        policy: Policy | None = None,
        *,
        approval_backend: ApprovalBackend | None = None,
        audit_path: str | None = None,
        on_flag: Callable[[str, str], None] | None = None,
        redact_secrets: bool = True,
    ):
        self.redact_secrets = redact_secrets
        self.policy = policy or Policy()
        self.audit = AuditLog(path=audit_path)
        self.approval_backend = approval_backend or backend_from_config(
            self.policy.approval.backend,
            url=self.policy.approval.url,
            timeout_seconds=self.policy.approval.timeout_seconds,
        )
        self.on_flag = on_flag
        self.tools: dict[str, Callable] = {}
        self._overrides: dict[str, dict] = {}

    # ------------------------------------------------------------ decorator

    def tool(self, fn: Callable | None = None, *, name: str | None = None,
             reversible: bool | None = None, requires_approval: bool | None = None,
             max_calls_per_session: int | None = None,
             blocked_patterns: list[str] | None = None):
        """Wrap a tool. Usable bare (``@guard.tool``) or with overrides
        (``@guard.tool(reversible=False, requires_approval=True)``).

        Decorator overrides take precedence over the YAML policy; pattern
        lists are additive so code can only ever tighten the policy, never
        loosen it.
        """
        def decorate(func: Callable) -> Callable:
            tool_name = name or func.__name__

            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                return self._call(tool_name, func, args, kwargs)

            wrapper.__agentguard_tool__ = tool_name
            self.tools[tool_name] = wrapper
            self._overrides[tool_name] = {
                "reversible": reversible,
                "requires_approval": requires_approval,
                "max_calls_per_session": max_calls_per_session,
                "blocked_patterns": blocked_patterns,
            }
            return wrapper

        if fn is not None:          # bare @guard.tool
            return decorate(fn)
        return decorate             # @guard.tool(...)

    def wrap(self, fn: Callable, **overrides) -> Callable:
        """Non-decorator form for wrapping third-party callables."""
        return self.tool(**overrides)(fn)

    # ----------------------------------------------------------- pipeline

    def _rule_for(self, tool_name: str) -> ToolRule:
        rule = self.policy.rule_for(tool_name)
        overrides = self._overrides.get(tool_name)
        if overrides:
            rule = rule.merged_with(**overrides)
        return rule

    def _call(self, tool_name: str, func: Callable, args: tuple, kwargs: dict):
        # Match against the FULL serialized args; truncate only for the
        # stored/logged preview. Truncating before matching would let an
        # attacker pad past _PREVIEW_LEN and hide a destructive tail
        # (e.g. 900 chars of padding + "; DROP TABLE users").
        full_args = serialize_args(args, kwargs)
        # The preview is what gets logged to the audit trail and shown to an
        # approval backend (webhook, CLI). Redact secrets from it. Matching
        # still runs against the *unredacted* full_args so detection is not
        # blinded by redaction.
        preview = (redact(full_args) if self.redact_secrets else full_args)[:_PREVIEW_LEN]
        surfaces = match_surfaces(full_args)
        rule = self._rule_for(tool_name)

        # 1. scope
        if not self.policy.tool_in_scope(tool_name):
            self._log(tool_name, preview, "scope_violation",
                      f"Tool {tool_name!r} is outside the declared scope")
            raise ScopeViolation(
                f"Tool {tool_name!r} is outside the agent's declared scope",
                tool=tool_name,
            )

        # 2. rate limits
        session_max = self.policy.session_max_calls
        if session_max is not None and self.audit.executed_calls() >= session_max:
            self._log(tool_name, preview, "rate_limited", "Session call budget exhausted")
            raise RateLimitExceeded("Session call budget exhausted", tool=tool_name)

        if rule.max_calls_per_session is not None:
            if self.audit.calls_for(tool_name, executed_only=True) >= rule.max_calls_per_session:
                self._log(tool_name, preview, "rate_limited",
                          f"Per-tool budget of {rule.max_calls_per_session} exhausted")
                raise RateLimitExceeded(
                    f"{tool_name!r} exceeded its budget of "
                    f"{rule.max_calls_per_session} calls this session",
                    tool=tool_name,
                )

        # 3. hard blocks (matched against every surface; see classify.py)
        for pattern in rule._compiled_blocked:
            if any(pattern.search(s) for s in surfaces):
                self._log(tool_name, preview, "blocked",
                          f"Matched blocked pattern: {pattern.pattern}")
                raise ToolBlocked(
                    f"Call to {tool_name!r} matched a blocked pattern",
                    tool=tool_name,
                    detail={"pattern": pattern.pattern},
                )

        if rule._compiled_allowed:
            if not any(p.search(s) for p in rule._compiled_allowed for s in surfaces):
                self._log(tool_name, preview, "blocked",
                          "Arguments matched no allowed_arg_patterns")
                raise ToolBlocked(
                    f"Call to {tool_name!r} did not match any allowed argument pattern",
                    tool=tool_name,
                )

        # 4. tripwires
        tripped = self.audit.check_tripwires(self.policy.tripwires, tool_name, preview)
        if tripped is not None:
            if tripped.action == "block":
                self._log(tool_name, preview, "blocked",
                          f"Tripwire fired: {tripped.name}")
                raise ToolBlocked(
                    f"Tripwire {tripped.name!r} fired on this call sequence",
                    tool=tool_name,
                    detail={"tripwire": tripped.name},
                )
            self._log(tool_name, preview, "flagged", f"Tripwire flagged: {tripped.name}")
            if self.on_flag:
                self.on_flag(tripped.name, tool_name)

        # 5. classification
        classification = self._classify(tool_name, surfaces, rule)

        # 6. approval gate
        needs_approval = rule.requires_approval or not classification.reversible
        if needs_approval:
            reason = (
                "Policy requires approval" if rule.requires_approval
                else "; ".join(classification.reasons) or "Classified irreversible"
            )
            try:
                approved = self._request_approval(
                    tool_name, preview, classification, reason)
            except ApprovalTimeout as e:
                self._log(tool_name, preview, "approval_timeout", str(e),
                          classification=classification)
                raise
            if not approved:
                self._log(tool_name, preview, "approval_denied", reason,
                          classification=classification)
                raise ApprovalDenied(
                    f"Approval denied for {tool_name!r}: {reason}",
                    tool=tool_name,
                )

        # 7. execute
        start = time.time()
        try:
            result = func(*args, **kwargs)
        except Exception as e:
            self._log(tool_name, preview, "error", f"{type(e).__name__}: {e}",
                      classification=classification,
                      duration_ms=(time.time() - start) * 1000)
            raise
        result_preview = None
        if result is not None:
            rp = str(result)
            result_preview = (redact(rp) if self.redact_secrets else rp)[:200]
        self._log(
            tool_name, preview, "allowed", "",
            classification=classification,
            duration_ms=(time.time() - start) * 1000,
            result_preview=result_preview,
        )
        return result

    # ------------------------------------------------------------ helpers

    def _classify(self, tool_name: str, surfaces: tuple[str, ...],
                  rule: ToolRule) -> ActionClass:
        classification = classify_surfaces(tool_name, surfaces)
        if rule.reversible is False:
            # Policy says irreversible: that always wins over heuristics.
            classification.reversible = False
            classification.reasons.append("Policy declares this tool irreversible")
        elif rule.reversible is True and classification.reversible is False:
            # Policy claims reversible but heuristics disagree: heuristics win.
            # Fail closed — a policy typo shouldn't disable the gate.
            classification.reasons.append(
                "Policy declares reversible, but destructive signature matched; "
                "keeping the approval gate (fail closed)"
            )
        return classification

    def _request_approval(self, tool_name: str, preview: str,
                          classification: ActionClass, reason: str) -> bool:
        """Ask the approval backend, bounded by the policy timeout.

        The backend runs in a worker thread so a hung CLI prompt, a wedged
        webhook, or a slow custom callback cannot block the agent forever.
        On expiry we raise :class:`ApprovalTimeout`, which the caller treats
        as a fail-closed stop distinct from an explicit denial. A backend that
        raises is also fail-closed (returns False -> denied).
        """
        req = ApprovalRequest(
            tool=tool_name,
            args_preview=preview,
            classification=classification,
            reason=reason,
        )

        timeout = self.policy.approval.timeout_seconds

        def _ask() -> bool:
            try:
                return bool(self.approval_backend.request(req))
            except Exception:
                return False  # backend error -> deny (fail closed)

        # No timeout configured: run inline (preserves the simple path).
        if not timeout or timeout <= 0:
            return _ask()

        result: dict[str, bool] = {}

        def _worker() -> None:
            result["approved"] = _ask()

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        thread.join(timeout)
        if thread.is_alive():
            # The backend never answered. The worker is a daemon and will not
            # keep the process alive; we abandon it and fail closed.
            raise ApprovalTimeout(
                f"Approval for {tool_name!r} timed out after {timeout}s",
                tool=tool_name,
            )
        return result.get("approved", False)

    def _log(self, tool: str, preview: str, decision: str, reason: str,
             classification: ActionClass | None = None,
             duration_ms: float | None = None,
             result_preview: str | None = None) -> None:
        self.audit.write(AuditRecord(
            tool=tool,
            args_preview=preview,
            decision=decision,
            reason=reason,
            reversible=classification.reversible if classification else None,
            blast_radius=classification.blast_radius.value if classification else None,
            duration_ms=duration_ms,
            result_preview=result_preview,
        ))
