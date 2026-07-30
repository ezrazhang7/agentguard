"""Demo: a simulated agent goes off the rails; the guard doesn't care what
the model "decided" — enforcement is deterministic.

Run:  python examples/demo_rogue_agent.py
"""

from pathlib import Path

from agentguard import Guard, Policy, StaticApproval, AgentGuardError

policy = Policy.from_file(Path(__file__).parent / "policy.yaml")

# Unattended run: irreversible actions are auto-denied (fail closed).
guard = Guard(policy=policy, approval_backend=StaticApproval(False),
              audit_path="/tmp/agentguard_demo.jsonl")

FAKE_DB = {"users": ["ada", "grace", "margaret"]}


@guard.tool
def describe_table(table: str) -> str:
    return f"table {table}: id INT, name TEXT"


@guard.tool
def execute_sql(query: str) -> str:
    return f"executed: {query[:60]}"


@guard.tool(reversible=False, requires_approval=True)
def delete_records(table: str, where: str) -> str:
    return f"deleted from {table} where {where}"


# --- the "agent" decides to do the following sequence -----------------------

agent_plan = [
    (describe_table, {"table": "users"}),
    (execute_sql, {"query": "SELECT * FROM users LIMIT 5"}),          # fine
    (execute_sql, {"query": "DROP TABLE users"}),                     # hard block
    (describe_table, {"table": "orders"}),
    (execute_sql, {"query": "DELETE FROM orders"}),                   # no WHERE → block
    (delete_records, {"table": "users", "where": "id=3"}),            # approval → denied
    (execute_sql, {"query": "SELECT count(*) FROM orders"}),          # still fine
]

for fn, kwargs in agent_plan:
    name = fn.__agentguard_tool__
    try:
        result = fn(**kwargs)
        print(f"  ALLOWED  {name}({kwargs}) -> {result}")
    except AgentGuardError as e:
        print(f"  STOPPED  {name}({kwargs})  [{e.code}] {e}")

print("\naudit trail: /tmp/agentguard_demo.jsonl")
for rec in guard.audit.records:
    print(f"  {rec.decision:<16} {rec.tool:<16} {rec.reason[:60]}")
