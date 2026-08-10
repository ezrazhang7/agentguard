"""Regression tests for the v0.2.0 security fixes.

Each test targets a specific bypass or hardening gap that was confirmed
against v0.1.1 and closed. If any of these fail, a released bypass has been
reintroduced — treat as a security regression, not a flaky test.
"""

import time

import pytest

from agentguard import (
    ApprovalTimeout,
    CallbackApproval,
    Guard,
    Policy,
    RateLimitExceeded,
    StaticApproval,
    ToolBlocked,
    classify_action,
    redact,
)

BLOCK_DROP_POLICY = """
version: 1
approval: {backend: allow}
tools:
  execute_sql:
    blocked_patterns: ["(?is)\\\\bdrop\\\\s+table\\\\b"]
"""


def guard_with(policy_yaml: str, approve: bool = True) -> Guard:
    return Guard(policy=Policy.from_yaml(policy_yaml),
                 approval_backend=StaticApproval(approve))


# ------------------------------------------------ 1. preview truncation bypass

def test_blocked_pattern_matches_past_preview_length():
    """v0.1.1 truncated args to 800 chars BEFORE matching, so padding past the
    limit hid a destructive tail from the blocklist entirely."""
    guard = guard_with(BLOCK_DROP_POLICY)

    @guard.tool
    def execute_sql(query: str) -> str:
        return "ran"

    padded = "SELECT 1 WHERE x = '" + "A" * 900 + "'; DROP TABLE users"
    with pytest.raises(ToolBlocked):
        execute_sql(query=padded)
    # The stored preview must still be capped: matching on full args must not
    # mean logging full args.
    assert len(guard.audit.records[-1].args_preview) <= 800


def test_classifier_sees_past_preview_length():
    result = classify_action("execute_sql", ("x" * 2000 + "; DROP TABLE users",), {})
    assert result.reversible is False


# ------------------------------------------------- 2. unicode split evasion

@pytest.mark.parametrize("payload", [
    "DR\u200bOP TABLE users",     # zero-width space, intra-word
    "DROP\ufeffTABLE users",      # BOM standing in for the separator
    "DROP\u200bTABLE users",      # zero-width space as separator
    "\uff24ROP TABLE users",      # full-width D (NFKC-folds to ASCII)
])
def test_invisible_and_fullwidth_chars_cannot_split_signatures(payload):
    assert classify_action("execute_sql", (payload,), {}).reversible is False


def test_invisible_chars_cannot_evade_blocklist():
    guard = guard_with(BLOCK_DROP_POLICY)

    @guard.tool
    def execute_sql(query: str) -> str:
        return "ran"

    with pytest.raises(ToolBlocked):
        execute_sql(query="DR\u200bOP TABLE users")


# ------------------------------------------------ 3. stacked-SQL classification

@pytest.mark.parametrize("query,reversible", [
    ("UPDATE users SET admin=1; SELECT 1 WHERE true", False),
    ("DELETE FROM orders; SELECT * FROM t WHERE id=1", False),
    ("SELECT 1; SELECT 2", True),                      # stacked reads stay benign
    ("UPDATE users SET x=1 WHERE id=2", True),         # scoped single statement
])
def test_stacked_sql_classified_per_statement(query, reversible):
    """A WHERE in a later statement must not excuse an unbounded write in an
    earlier one."""
    assert classify_action("execute_sql", (query,), {}).reversible is reversible


# --------------------------------------------------------- 4. secret redaction

@pytest.mark.parametrize("raw,leaked", [
    ("password=hunter2", "hunter2"),
    ("Authorization: Bearer abc123def456ghi789", "abc123def456ghi789"),
    ("aws key AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ("gh token ghp_abcdefghijklmnopqrstuv0123456789", "ghp_abcdefghijklmnopqrstuv"),
    ("postgres://admin:s3cr3tpw@db.host:5432/prod", "s3cr3tpw"),
    ("api_key: sk-abcdefghijklmnopqrstuvwx", "sk-abcdefghijklmnopqrstuvwx"),
])
def test_redact_removes_known_secret_shapes(raw, leaked):
    assert leaked not in redact(raw)


def test_redact_leaves_benign_text_alone():
    benign = "SELECT * FROM users WHERE id = 5"
    assert redact(benign) == benign


def test_audit_preview_is_redacted_but_matching_is_not():
    guard = guard_with(BLOCK_DROP_POLICY)

    @guard.tool
    def execute_sql(query: str) -> str:
        return "ran"

    # Secret alongside a destructive statement: the block must still fire
    # (matching sees unredacted args) AND the logged preview must not contain
    # the secret.
    with pytest.raises(ToolBlocked):
        execute_sql(query="password=hunter2; DROP TABLE users")
    preview = guard.audit.records[-1].args_preview
    assert "hunter2" not in preview
    assert "password" in preview  # structure retained for readability


def test_redaction_can_be_disabled():
    guard = Guard(policy=Policy.from_yaml("version: 1\napproval: {backend: allow}"),
                  approval_backend=StaticApproval(True), redact_secrets=False)

    @guard.tool
    def connect(dsn: str) -> str:
        return "ok"

    connect(dsn="password=hunter2")
    assert "hunter2" in guard.audit.records[-1].args_preview


# --------------------------------------------------------- 5. approval timeout

def test_hung_approval_backend_times_out_and_fails_closed():
    policy = Policy.from_yaml(
        "version: 1\n"
        "approval: {backend: cli, timeout_seconds: 1}\n"
        "tools:\n"
        "  delete_records: {reversible: false, requires_approval: true}\n"
    )

    def hangs(_req):
        time.sleep(10)
        return True

    guard = Guard(policy=policy, approval_backend=CallbackApproval(hangs))

    @guard.tool
    def delete_records(table: str) -> str:
        return "deleted"

    start = time.time()
    with pytest.raises(ApprovalTimeout):
        delete_records(table="users")
    assert time.time() - start < 5  # bounded by timeout, not the hang
    assert guard.audit.records[-1].decision == "approval_timeout"


def test_fast_approval_unaffected_by_timeout_machinery():
    policy = Policy.from_yaml(
        "version: 1\n"
        "approval: {backend: cli, timeout_seconds: 30}\n"
        "tools:\n"
        "  delete_records: {reversible: false, requires_approval: true}\n"
    )
    guard = Guard(policy=policy, approval_backend=CallbackApproval(lambda r: True))

    @guard.tool
    def delete_records(table: str) -> str:
        return "deleted"

    assert delete_records(table="users") == "deleted"


# ------------------------------------------------------ 7. budget accounting

FLAG_AND_TRIP_POLICY = """
version: 1
approval: {backend: allow}
tripwires:
  - name: watch_recon
    window: 8
    sequence: ["describe_table"]
    action: flag
  - name: recon_then_destroy
    window: 6
    sequence: ["describe_table", "describe_table", "execute_sql:(?is).*truncate.*"]
    action: block
"""


def _recon_guard():
    guard = guard_with(FLAG_AND_TRIP_POLICY)

    @guard.tool
    def describe_table(table: str) -> str:
        return "schema"

    @guard.tool
    def execute_sql(query: str) -> str:
        return "ran"

    return guard, describe_table, execute_sql


def test_flagged_call_counts_once_for_budgets_and_tripwires():
    """v0.1.1 wrote a 'flagged' record in addition to the terminal record, so
    one flagged recon call satisfied TWO tripwire steps (false positive) and
    consumed two budget slots."""
    guard, describe_table, execute_sql = _recon_guard()

    describe_table(table="users")   # flagged + allowed records, ONE call
    assert guard.audit.calls_for("describe_table") == 1

    # One recon must NOT complete a two-recon sequence.
    assert execute_sql(query="TRUNCATE staging_tmp") == "ran"


def test_tripwire_still_fires_on_a_real_sequence():
    guard, describe_table, execute_sql = _recon_guard()
    describe_table(table="users")
    describe_table(table="orders")
    with pytest.raises(ToolBlocked):
        execute_sql(query="TRUNCATE orders")


def test_blocked_attempts_do_not_consume_budget():
    policy_yaml = """
version: 1
approval: {backend: allow}
tools:
  execute_sql:
    max_calls_per_session: 2
    blocked_patterns: ["(?is)\\\\bdrop\\\\b"]
"""
    guard = guard_with(policy_yaml)

    @guard.tool
    def execute_sql(query: str) -> str:
        return "ran"

    for _ in range(5):
        with pytest.raises(ToolBlocked):
            execute_sql(query="DROP anything")

    # Budget of 2 executed calls is intact after 5 blocked attempts...
    assert execute_sql(query="SELECT 1") == "ran"
    assert execute_sql(query="SELECT 2") == "ran"
    # ...and still enforced for the third executed call.
    with pytest.raises(RateLimitExceeded):
        execute_sql(query="SELECT 3")
