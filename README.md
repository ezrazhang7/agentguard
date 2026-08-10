# AgentGuard

**Deterministic guardrails for AI agent tool calls.** Declarative YAML policy, reversibility-based approval gates, audit trails, and tripwires — enforced as middleware at the tool boundary, never negotiated in a prompt.

> Treat AI agents like untrusted users. Zero-trust, least-privilege, and blast-radius minimization are solved problems in infosec — they just haven't been retrofitted to agentic AI. AgentGuard is that retrofit.

```python
from agentguard import Guard, Policy

guard = Guard(policy=Policy.from_file("policy.yaml"))

@guard.tool  # wraps any tool the agent can call
def execute_sql(query: str): ...

@guard.tool(reversible=False, requires_approval=True)
def delete_records(table: str, where: str): ...
```

The model can decide whatever it wants. `DROP TABLE users` still doesn't run.

## Why

System prompts are suggestions. Fine-tuning is probabilistic. When an agent holds real credentials — your database, your shell, your email — "please be careful" is not a security model. AgentGuard sits *between* the model and the tool, where enforcement is code:

- **The model never sees the policy.** It can't be jailbroken out of, argued with, or prompt-injected around, because it isn't in the context window at all.
- **Fail closed everywhere.** Approval backend errors → deny. Policy says "reversible" but the args look destructive → gate anyway. Unknown destructive verbs → gate.
- **Config, not prompt.** Policies are YAML: human-readable, diffable, reviewable in a PR, version-controlled next to your infra code. The OPA / Vault playbook, applied to agents.

## The three layers

### 1. Prevention — hard blocks before execution

Every call runs through a deterministic pipeline: **scope globs** (allow/deny tool patterns — deny wins), **rate limits** (per-tool and per-session budgets), and **blocked patterns** (regex over serialized args, catching `DROP TABLE`, `rm -rf`, `curl | sh`, force-pushes, `terraform destroy`, and friends — case- and whitespace-evasion resistant).

### 2. Reversibility — the axis the permission model is built on

Creating a migration script, writing to staging, opening a PR: reversible. Dropping a table, sending an email, wiring money: not. Irreversible actions pause at an **approval gate** with pluggable backends:

| Backend | Use |
|---|---|
| `cli` | interactive terminal prompt (dev loop) |
| `webhook` | POST to Slack workflow / internal approvals / PagerDuty; expects `{"approved": true}` |
| `deny` | unattended CI — irreversible actions simply cannot happen |
| `allow` / `CallbackApproval(fn)` | testing and custom logic |

When the policy doesn't declare reversibility, a built-in classifier decides from destructive signatures (SQL, shell, infra, money-movement, outbound comms) plus tool-name hints (`delete_*`, `send_*`, `get_*`). Heuristics only ever *tighten* — a policy typo can't disable the gate.

### 3. Detection — audit trail + tripwires

Every decision (allowed, blocked, denied, errored) becomes one structured JSONL record: tool, args preview, decision, reason, blast radius, latency. Tripwires run over that history to catch bad **sequences** the way single-call checks can't:

```yaml
tripwires:
  - name: recon_then_destroy
    window: 8
    sequence:
      - "describe_table"
      - "describe_table"
      - "execute_sql:(?is).*\\b(drop|truncate|delete)\\b.*"
    action: block     # fires before the final call executes
```

## Proving it works

"The model already has safety training" is not the threat model. Model safeguards protect against malicious *users*; AgentGuard protects against **prompt injection** (an aligned model executing instructions from poisoned data because it thinks it's helping), **honest mistakes** (agents confidently running the wrong destructive command), and the gap between **probabilistic refusal and deterministic guarantees** (at 100k tool calls/day, 99.9% is a hundred failures — and auditors don't accept "the model is usually nice" as a control).

So the proof is adversarial and empirical: `evals/` replays attack traces (direct destructive calls, case/whitespace/SQL-comment evasion, injection-induced recon-then-destroy sequences, scope violations, budget burns) and benign traces (normal analytics, targeted updates, safe shell work) through a real unattended guard.

```
python evals/run_evals.py
catch rate:          21/21  (100.0%)
false positive rate: 0/14   (0.0%)
```

False positives are measured because they're the real product risk — a guard that blocks legitimate work gets ripped out. The eval runs in CI with a nonzero exit on any miss, so no release ships with a known bypass. It has already earned its keep: it caught a `DROP/**/TABLE` comment-splitting bypass in v0.1.0 before release (matching now runs against comment-normalized surfaces), and v0.2.0 closed three more found by adversarial review — a preview-truncation bypass (padding past the log cap to hide a destructive tail), zero-width/full-width unicode keyword-splitting, and stacked-SQL where a `WHERE` in a later statement excused an unbounded write in an earlier one. Each now has a regression test and an eval trace.

## Quickstart

```bash
pip install -e .
python examples/demo_rogue_agent.py   # watch a rogue agent get stopped
pytest                                 # 55 tests
```

Minimal policy:

```yaml
version: 1
defaults:
  max_calls_per_session: 200
approval:
  backend: cli
scopes:
  deny_tools: ["*_prod_*"]
tools:
  execute_sql:
    blocked_patterns:
      - "(?is)\\bdrop\\s+(table|database)\\b"
  send_email:
    reversible: false
    requires_approval: true
```

## Dropping into an LLM tool loop

`GuardedToolRunner` adapts any dispatch-by-name loop (Anthropic tool use, OpenAI function calling, LangGraph tool nodes, your own while-loop). Policy stops come back as **structured errors the model can read** — the loop never crashes, the model learns "that was a policy decision, don't retry," and the guardrail stays deterministic:

```python
from agentguard.integrations.llm_tools import GuardedToolRunner

runner = GuardedToolRunner(guard)

for block in response.content:
    if block.type == "tool_use":
        r = runner.run(block.name, block.input)
        tool_results.append({
            "type": "tool_result",
            "tool_use_id": block.id,
            "content": r["content"],
            "is_error": r["is_error"],
        })
```

## What this is not

- **Not a prompt-injection detector.** AgentGuard assumes the model is already compromised and constrains what it can *do*, not what it *thinks*.
- **Not a sandbox.** It guards the tool boundary you wrap. Pair it with real isolation (containers, scoped credentials, read replicas) for defense in depth.
- **Not model-dependent.** No model calls anywhere in the enforcement path — the guard must not depend on the judgment of the thing it's guarding.

## Threat model & limitations

AgentGuard is **defense-in-depth, not a containment boundary.** It raises the cost and lowers the blast radius of a compromised or mistaken agent; it does not replace least-privilege credentials, network isolation, or read replicas. Deploy it *with* those, not instead of them.

What it defends against, and how well:

- **Destructive tool calls** — the blocklist and reversibility classifier are **best-effort signature matching**, not a parser. They cover the common destructive shapes (SQL DDL/unbounded DML, `rm -rf`, `curl | sh`, force-push, `terraform destroy`, money movement, outbound comms) and are hardened against case, whitespace, SQL-comment, unicode zero-width/full-width, statement-stacking, and log-truncation evasion. A determined attacker with a novel obfuscation the signatures don't model can still get a call classified reversible. **The durable control is the approval gate and scoped credentials, not the regex list.** For anything you truly cannot allow, name it in `blocked_patterns` or set `reversible: false` explicitly rather than relying on the heuristics.
- **Prompt-injection-shaped sequences** — tripwires catch recon-then-destroy *patterns* over the audit history, but only patterns you (or the defaults) describe. They are detection, not prevention of novel sequences.
- **Credential leakage in logs** — audit previews and approval payloads are redacted for common secret shapes (see `redact.py`). Redaction is signature-based and conservative to avoid mangling legitimate data; treat the audit log as sensitive regardless and restrict access to it.
- **Hung or slow approvals** — the approval gate is bounded by `approval.timeout_seconds` and fails closed (`ApprovalTimeout`) on expiry.

Known non-goals in this version: no AST-level SQL/shell parsing, no async tool support, no anomaly scoring. The classifier is intentionally conservative — it fails *closed* (an ambiguous or unknown-but-destructive action gets gated), which trades occasional approval prompts for never silently allowing a destructive action it recognized.

Found a bypass? See [SECURITY.md](SECURITY.md).

## Roadmap

- AST-level SQL/shell parsing (beyond regex signatures)
- Async tool support
- OpenAI / LangChain / CrewAI first-class adapters
- Anomaly scoring over audit history
- Hosted layer: policy management, audit dashboards, team approval workflows, compliance exports (open-core)

## License

Apache-2.0
