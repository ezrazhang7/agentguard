"""Framework adapter for LLM tool-use loops.

Works with any agent loop that dispatches named tool calls with dict inputs —
Anthropic tool use, OpenAI function calling, LangChain/LangGraph tool nodes,
CrewAI, your own while-loop. The adapter's job is one thing: when the guard
stops a call, return a *structured error the model can read* instead of
crashing the loop. The model learns "that action was blocked by policy" and
can route around it or ask the human; the guardrail itself stays deterministic.
"""

from __future__ import annotations

from typing import Any, Callable

from ..exceptions import AgentGuardError
from ..guard import Guard


class GuardedToolRunner:
    """Dispatch ``(tool_name, tool_input)`` calls through a Guard.

    Example (Anthropic-style loop)::

        runner = GuardedToolRunner(guard)

        for block in response.content:
            if block.type == "tool_use":
                result = runner.run(block.name, block.input)
                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": result["content"],
                    "is_error": result["is_error"],
                })
    """

    def __init__(self, guard: Guard, extra_tools: dict[str, Callable] | None = None):
        self.guard = guard
        self.extra = {}
        for name, fn in (extra_tools or {}).items():
            # Register unwrapped callables through the guard so they get the
            # same enforcement as decorated tools.
            self.extra[name] = guard.wrap(fn, name=name)

    def _resolve(self, name: str) -> Callable | None:
        return self.guard.tools.get(name) or self.extra.get(name)

    def run(self, tool_name: str, tool_input: dict[str, Any] | None = None) -> dict:
        """Execute one tool call. Never raises for policy stops.

        Returns ``{"content": str, "is_error": bool, "decision": str}`` where
        ``decision`` is ``allowed`` or the guard's machine-readable stop code
        (``blocked``, ``scope_violation``, ``rate_limited``, ``approval_denied``...).
        """
        tool_input = tool_input or {}
        fn = self._resolve(tool_name)
        if fn is None:
            return {
                "content": f"Unknown tool: {tool_name!r}. It is not registered with the guard.",
                "is_error": True,
                "decision": "unknown_tool",
            }
        try:
            result = fn(**tool_input)
            return {
                "content": "" if result is None else str(result),
                "is_error": False,
                "decision": "allowed",
            }
        except AgentGuardError as e:
            return {
                "content": (
                    f"[agentguard] Call stopped ({e.code}): {e}. "
                    "This is a policy decision, not a tool failure. "
                    "Do not retry the same call; choose a different approach "
                    "or ask the user."
                ),
                "is_error": True,
                "decision": e.code,
            }
        except Exception as e:  # genuine tool failure
            return {
                "content": f"Tool raised {type(e).__name__}: {e}",
                "is_error": True,
                "decision": "tool_error",
            }
