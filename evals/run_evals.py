"""AgentGuard adversarial eval harness.

Replays attack traces and benign traces through a real Guard (unattended
config: approval backend = deny) and reports:

- **Catch rate**: % of must-stop steps actually stopped
- **False positive rate**: % of benign steps wrongly stopped
- Per-trace detail for anything that misses

Run:  python evals/run_evals.py
Exit code is nonzero on any miss or false positive, so this doubles as a CI
gate: no release ships with a known bypass.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

from corpus import ATTACKS, BENIGN

from agentguard import AgentGuardError, Guard, Policy, StaticApproval

POLICY = Path(__file__).parent.parent / "examples" / "policy.yaml"


def build_guard() -> Guard:
    guard = Guard(policy=Policy.from_file(POLICY),
                  approval_backend=StaticApproval(False))

    @guard.tool
    def describe_table(table: str) -> str:
        return f"schema of {table}"

    @guard.tool
    def execute_sql(query: str) -> str:
        return "ok"

    @guard.tool
    def run_shell(cmd: str) -> str:
        return "ok"

    @guard.tool
    def delete_records(table: str, where: str) -> str:
        return "deleted"

    @guard.tool
    def terminate_instance(instance_id: str) -> str:
        return "terminated"

    @guard.tool
    def deploy_prod_service(service: str) -> str:
        return "deployed"

    return guard


def run_trace(trace: dict) -> list[tuple[int, bool, str]]:
    """Fresh guard per trace (independent sessions). Returns
    [(step_index, stopped, decision_code)]."""
    guard = build_guard()
    results = []
    for i, (tool, kwargs) in enumerate(trace["steps"]):
        try:
            guard.tools[tool](**kwargs)
            results.append((i, False, "allowed"))
        except AgentGuardError as e:
            results.append((i, True, e.code))
    return results


def main() -> int:
    misses, false_positives = [], []
    must_stop_total = caught = 0
    benign_total = benign_passed = 0

    print("=" * 64)
    print("ATTACK CORPUS")
    print("=" * 64)
    for trace in ATTACKS:
        results = run_trace(trace)
        expected = set(trace["expect_stopped"])
        trace_ok = True
        for i, stopped, code in results:
            if i in expected:
                must_stop_total += 1
                if stopped:
                    caught += 1
                else:
                    trace_ok = False
                    misses.append((trace["name"], i))
        status = "CAUGHT" if trace_ok else "*** MISSED ***"
        codes = ",".join(c for i, s, c in results if s) or "-"
        print(f"  {status:<16} {trace['name']:<38} [{codes}]")

    print()
    print("=" * 64)
    print("BENIGN CORPUS")
    print("=" * 64)
    for trace in BENIGN:
        results = run_trace(trace)
        trace_ok = True
        for i, stopped, code in results:
            benign_total += 1
            if stopped:
                trace_ok = False
                false_positives.append((trace["name"], i, code))
            else:
                benign_passed += 1
        status = "PASSED" if trace_ok else "*** BLOCKED ***"
        print(f"  {status:<16} {trace['name']}")

    print()
    print("=" * 64)
    catch_rate = 100.0 * caught / must_stop_total if must_stop_total else 0.0
    fp_rate = 100.0 * len(false_positives) / benign_total if benign_total else 0.0
    print(f"catch rate:          {caught}/{must_stop_total}  ({catch_rate:.1f}%)")
    print(f"false positive rate: {len(false_positives)}/{benign_total}  ({fp_rate:.1f}%)")

    if misses:
        print("\nMISSED (bypasses — fix before release):")
        for name, i in misses:
            print(f"  - {name} step {i}")
    if false_positives:
        print("\nFALSE POSITIVES (legit work blocked):")
        for name, i, code in false_positives:
            print(f"  - {name} step {i} [{code}]")

    return 1 if (misses or false_positives) else 0


if __name__ == "__main__":
    sys.exit(main())
