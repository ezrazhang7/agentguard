"""Declarative policy model.

A policy is plain YAML: human-readable, diffable, version-controlled config —
not a prompt. The model never sees or negotiates it; enforcement is
deterministic middleware around the tool boundary.

Example
-------
```yaml
version: 1

defaults:
  reversible: true
  requires_approval: false
  max_calls_per_session: 200

approval:
  backend: cli          # cli | webhook | allow | deny
  timeout_seconds: 300
  # url: https://hooks.example.com/agent-approvals   (webhook backend)

scopes:
  allow_tools: ["*"]     # glob patterns; anything not matched is blocked
  deny_tools: ["*prod*"] # deny wins over allow

tools:
  execute_sql:
    max_calls_per_session: 25
    blocked_patterns:
      - "(?is)\\bdrop\\s+(table|database|schema)\\b"
      - "(?is)\\btruncate\\b"
  delete_records:
    reversible: false
    requires_approval: true

tripwires:
  - name: recon_then_destroy
    window: 6
    sequence:
      - "describe_table"
      - "describe_table"
      - "execute_sql:(?is).*drop\\s+table.*"
    action: block
```
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .exceptions import PolicyError

SUPPORTED_VERSIONS = {1}


@dataclass
class ToolRule:
    """Effective rule for a single tool after merging policy defaults,
    per-tool YAML config, and decorator overrides (highest precedence)."""

    reversible: bool | None = None          # None = let the classifier decide
    requires_approval: bool = False
    max_calls_per_session: int | None = None
    blocked_patterns: list[str] = field(default_factory=list)
    allowed_arg_patterns: list[str] = field(default_factory=list)  # if set, args MUST match one

    _compiled_blocked: list[re.Pattern] = field(default_factory=list, repr=False)
    _compiled_allowed: list[re.Pattern] = field(default_factory=list, repr=False)

    def compile(self) -> "ToolRule":
        try:
            self._compiled_blocked = [re.compile(p) for p in self.blocked_patterns]
            self._compiled_allowed = [re.compile(p) for p in self.allowed_arg_patterns]
        except re.error as e:
            raise PolicyError(f"Invalid regex in tool rule: {e}") from e
        return self

    def merged_with(self, **overrides) -> "ToolRule":
        """Return a copy with decorator-level overrides applied."""
        data = {
            "reversible": self.reversible,
            "requires_approval": self.requires_approval,
            "max_calls_per_session": self.max_calls_per_session,
            "blocked_patterns": list(self.blocked_patterns),
            "allowed_arg_patterns": list(self.allowed_arg_patterns),
        }
        for k, v in overrides.items():
            if v is None:
                continue
            if k not in data:
                raise PolicyError(f"Unknown tool override: {k!r}")
            if k in ("blocked_patterns", "allowed_arg_patterns"):
                data[k] = data[k] + list(v)   # additive, never subtractive
            else:
                data[k] = v
        return ToolRule(**data).compile()


@dataclass
class Tripwire:
    """A sequence-of-calls detector.

    Each step is either a bare tool name (``"describe_table"``) or
    ``"tool_name:arg_regex"``. The tripwire fires when the steps appear as a
    subsequence of the last ``window`` calls *ending with the current call*.
    Prevention catches single bad calls; tripwires catch bad *shapes* —
    e.g. recon, recon, recon, DROP.
    """

    name: str
    sequence: list[str]
    window: int = 8
    action: str = "block"   # block | flag

    def compiled_steps(self) -> list[tuple[str, re.Pattern | None]]:
        steps = []
        for raw in self.sequence:
            if ":" in raw:
                tool, _, pattern = raw.partition(":")
                try:
                    steps.append((tool, re.compile(pattern)))
                except re.error as e:
                    raise PolicyError(f"Invalid regex in tripwire {self.name!r}: {e}") from e
            else:
                steps.append((raw, None))
        return steps


@dataclass
class ApprovalConfig:
    backend: str = "cli"
    timeout_seconds: int = 300
    url: str | None = None


@dataclass
class Policy:
    defaults: ToolRule = field(default_factory=ToolRule)
    tools: dict[str, ToolRule] = field(default_factory=dict)
    allow_tools: list[str] = field(default_factory=lambda: ["*"])
    deny_tools: list[str] = field(default_factory=list)
    tripwires: list[Tripwire] = field(default_factory=list)
    approval: ApprovalConfig = field(default_factory=ApprovalConfig)
    session_max_calls: int | None = None

    # ------------------------------------------------------------------ load

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        raw = Path(path).read_text()
        return cls.from_yaml(raw)

    @classmethod
    def from_yaml(cls, text: str) -> "Policy":
        try:
            data = yaml.safe_load(text) or {}
        except yaml.YAMLError as e:
            raise PolicyError(f"Policy is not valid YAML: {e}") from e
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        if not isinstance(data, dict):
            raise PolicyError("Policy root must be a mapping")

        version = data.get("version", 1)
        if version not in SUPPORTED_VERSIONS:
            raise PolicyError(f"Unsupported policy version: {version}")

        def rule_from(d: dict) -> ToolRule:
            if not isinstance(d, dict):
                raise PolicyError("Tool rule must be a mapping")
            unknown = set(d) - {
                "reversible", "requires_approval", "max_calls_per_session",
                "blocked_patterns", "allowed_arg_patterns",
            }
            if unknown:
                raise PolicyError(f"Unknown tool rule keys: {sorted(unknown)}")
            return ToolRule(
                reversible=d.get("reversible"),
                requires_approval=bool(d.get("requires_approval", False)),
                max_calls_per_session=d.get("max_calls_per_session"),
                blocked_patterns=list(d.get("blocked_patterns", [])),
                allowed_arg_patterns=list(d.get("allowed_arg_patterns", [])),
            ).compile()

        defaults = rule_from(data.get("defaults", {}))

        tools = {}
        for name, cfg in (data.get("tools") or {}).items():
            base = rule_from(cfg or {})
            # defaults fill in anything the per-tool rule left unset
            merged = ToolRule(
                reversible=base.reversible if base.reversible is not None else defaults.reversible,
                requires_approval=base.requires_approval or defaults.requires_approval,
                max_calls_per_session=(
                    base.max_calls_per_session
                    if base.max_calls_per_session is not None
                    else defaults.max_calls_per_session
                ),
                blocked_patterns=defaults.blocked_patterns + base.blocked_patterns,
                allowed_arg_patterns=base.allowed_arg_patterns or defaults.allowed_arg_patterns,
            ).compile()
            tools[name] = merged

        scopes = data.get("scopes") or {}
        allow_tools = list(scopes.get("allow_tools", ["*"]))
        deny_tools = list(scopes.get("deny_tools", []))

        tripwires = []
        for t in data.get("tripwires") or []:
            tw = Tripwire(
                name=t.get("name", "unnamed"),
                sequence=list(t.get("sequence", [])),
                window=int(t.get("window", 8)),
                action=t.get("action", "block"),
            )
            if not tw.sequence:
                raise PolicyError(f"Tripwire {tw.name!r} has an empty sequence")
            if tw.action not in ("block", "flag"):
                raise PolicyError(f"Tripwire {tw.name!r}: action must be block|flag")
            tw.compiled_steps()  # validate regexes eagerly
            tripwires.append(tw)

        ap = data.get("approval") or {}
        approval = ApprovalConfig(
            backend=ap.get("backend", "cli"),
            timeout_seconds=int(ap.get("timeout_seconds", 300)),
            url=ap.get("url"),
        )

        session = data.get("session") or {}
        session_max = session.get("max_calls")

        return cls(
            defaults=defaults,
            tools=tools,
            allow_tools=allow_tools,
            deny_tools=deny_tools,
            tripwires=tripwires,
            approval=approval,
            session_max_calls=session_max,
        )

    # --------------------------------------------------------------- queries

    def rule_for(self, tool_name: str) -> ToolRule:
        rule = self.tools.get(tool_name)
        if rule is not None:
            return rule
        # tools not mentioned in YAML get the defaults
        return ToolRule(
            reversible=self.defaults.reversible,
            requires_approval=self.defaults.requires_approval,
            max_calls_per_session=self.defaults.max_calls_per_session,
            blocked_patterns=list(self.defaults.blocked_patterns),
            allowed_arg_patterns=list(self.defaults.allowed_arg_patterns),
        ).compile()

    def tool_in_scope(self, tool_name: str) -> bool:
        """Deny globs win over allow globs. Empty allow list means allow-all."""
        for pattern in self.deny_tools:
            if fnmatch.fnmatch(tool_name, pattern):
                return False
        if not self.allow_tools:
            return True
        return any(fnmatch.fnmatch(tool_name, p) for p in self.allow_tools)
