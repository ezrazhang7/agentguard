# AgentGuard Improvement Plan

This plan hardens AgentGuard's enforcement core, closes confirmed bypasses,
and fills gaps between what the code claims and what it does. Every item below
was validated against the running code, not inferred from reading it. Each item
is one commit unless noted. Anything not on this list does not ship without
updating this file first.

Baseline at time of writing: 30 tests passing, eval harness 17/17 catch,
0/12 false positives, version 0.1.1.

## Security — confirmed bypasses (highest priority)

- [ ] **1. Preview truncation bypass** *(security)*
  Args are truncated to `_PREVIEW_LEN = 800` chars *before* pattern matching.
  A query padded past 800 chars then ending in `DROP TABLE users` is neither
  blocked nor classified irreversible — it executes. Match against the full
  serialized args; keep truncation only for the stored/logged preview.
  Reproduced: 900-char pad + `DROP TABLE users` → executed.

- [ ] **2. Unicode / zero-width evasion** *(security)*
  `DR\u200bOP TABLE users` classifies as reversible and bypasses blocklists —
  zero-width and other invisible/format characters split the keyword. Add a
  normalization surface that strips Unicode format/zero-width characters and
  applies Unicode confusable-safe casefolding, without ever removing detection
  surface. Reproduced: `DR\u200bOP TABLE` → reversible=True, no gate.

- [ ] **3. Multi-statement / stacked SQL misclassification** *(security)*
  `UPDATE users SET admin=1; SELECT 1 WHERE true` classifies reversible because
  a `WHERE` appears *anywhere later* in the blob. The `DELETE/UPDATE ... (?!.*WHERE)`
  negative-lookaheads are defeated by any later statement. Split on statement
  boundaries and classify each statement independently; the most destructive
  statement wins. Reproduced: stacked UPDATE → reversible=True.

## Security — hardening (fail-closed gaps)

- [ ] **4. Audit-log secret redaction** *(security)*
  `args_preview` and `result_preview` are written to JSONL verbatim. Tool args
  routinely carry API keys, tokens, passwords, connection strings. Add
  deterministic redaction of common secret shapes before anything is logged or
  sent to an approval backend. Opt-out, not opt-in.

- [ ] **5. Wire up `ApprovalTimeout`** *(security)*
  The exception is exported and documented but never raised. Webhook/CLI
  approvals can hang forever. Enforce the configured `timeout_seconds` around
  the approval request and raise `ApprovalTimeout` (which fails closed) on
  expiry. Confirmed: `grep raise ApprovalTimeout` → never.

## Correctness / architecture

- [ ] **6. Centralize the matching-surface logic** *(refactor)*
  Normalization currently lives in `classify.py` and is imported into
  `guard.py`; after items 1–3 there will be several surfaces (raw, comment-
  stripped, unicode-normalized, per-statement). Consolidate into a single
  `surfaces()` helper that both the classifier and the blocklist use, so the
  two enforcement paths can never drift apart. No behavior change beyond
  guaranteeing both paths see identical surfaces.

- [ ] **7. Per-tool + session rate limits count stopped calls** *(fix)*
  `calls_for` counts every audited record by default, so blocked/denied
  attempts burn the budget and can rate-limit a tool into silence (a soft DoS,
  and it muddies the "N successful calls" intent). Count executed calls toward
  budgets; keep full history for tripwires/audit. Verify tripwire behavior is
  unaffected.

## Tests & evals

- [ ] **8. Regression tests for items 1–5** *(test)*
  One focused test per confirmed bypass and per hardening gap, asserting the
  fixed behavior. These must fail on the pre-fix code and pass after.

- [ ] **9. Extend adversarial eval corpus** *(test)*
  Add the truncation-pad, unicode-split, and stacked-SQL attacks to
  `evals/corpus.py` so the CI eval gate would have caught them. Confirm
  catch rate returns to 100% and false positives stay at 0.

## Docs & release

- [ ] **10. Threat-model & limitations section in README** *(docs)*
  Document what AgentGuard does and explicitly does *not* defend against
  (it is defense-in-depth, not a sandbox; regex signatures are best-effort;
  the real containment boundary is still least-privilege credentials). Add a
  SECURITY.md with a disclosure contact. Honest scoping is a security feature.

- [ ] **11. Version bump + changelog** *(chore)*
  Bump to 0.2.0 (behavior-affecting security fixes), add CHANGELOG.md entry
  enumerating the closed bypasses.

## Explicitly out of scope (flag, don't silently skip)

- No public API signature changes. All fixes tighten behavior or fail closed;
  none should break a *valid* existing policy. Where a previously-passing
  malicious input starts getting blocked, that is the intended fix, not a
  regression.
- No new approval backends, no async rewrite, no telemetry/metrics system.
- No AST-based SQL parsing (heavyweight dependency; statement-splitting in
  item 3 is the proportionate fix for a best-effort signature layer).
- Not touching `.github/workflows`, `.gitignore`, LICENSE, or any secret/CI
  config.
