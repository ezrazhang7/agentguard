# Changelog

All notable changes to AgentGuard are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [0.2.0]

Security-focused release. Closes three confirmed enforcement bypasses and adds
two fail-closed hardening measures. All fixes tighten behavior or fail closed;
none change the public API. A previously-passing *malicious* input that now gets
blocked is the intended fix, not a regression.

### Security

- **Match against full arguments, not the truncated preview.** Arguments were
  truncated to 800 characters *before* signature matching, so padding a call
  past that limit and appending a destructive tail (e.g. 900 chars + `DROP TABLE
  users`) bypassed both the blocklist and the classifier. Matching now runs
  against the full serialized arguments; only the stored/logged preview is
  truncated.
- **Strip zero-width and format unicode before matching.** Invisible characters
  (zero-width space, BOM, joiners) inserted mid-keyword (`DR‌OP TABLE`) split
  destructive signatures and evaded detection. Matching now includes
  NFKC-folded surfaces with format/control characters removed — covering both
  intra-word splits (collapse to nothing) and inter-word splits (collapse to a
  space), and full-width homoglyphs.
- **Classify stacked SQL per statement.** A `WHERE` in a later statement
  satisfied the no-`WHERE` negative-lookahead guarding an earlier, unbounded
  write (`UPDATE users SET admin=1; SELECT 1 WHERE true` read as reversible).
  Each `;`-delimited statement is now classified independently; the most
  destructive wins.
- **Redact secrets from audit logs and approval payloads.** Tool arguments and
  results are scrubbed of common secret shapes (passwords, bearer tokens,
  AWS/GitHub/Slack/OpenAI keys, PEM private keys, URL-embedded credentials)
  before being written to the JSONL audit trail or sent to an approval backend.
  On by default; disable with `Guard(..., redact_secrets=False)`. Matching still
  runs on unredacted arguments, so redaction never blinds detection.
- **Enforce the approval timeout.** `approval.timeout_seconds` is now honored:
  a hung or slow approval backend (CLI prompt, webhook, custom callback) is
  bounded by a worker thread and raises `ApprovalTimeout` on expiry, failing
  closed. The exception existed but was never raised before.

### Fixed

- **Budgets count executed calls only.** Blocked or denied *attempts* no longer
  consume per-tool or per-session budgets, so a burst of blocked calls can't
  soft-DoS a tool into silence. Legitimate calls still count and limits are
  still enforced.
- **Non-terminal `flagged` records no longer double-count.** A tripwire in
  `flag` mode writes a `flagged` record *in addition to* the call's terminal
  record. That extra record previously inflated call counts and let a single
  flagged call satisfy two steps of a tripwire sequence (a false positive).
  Counting and sequence matching now consider terminal records only.

### Internal

- Matching surfaces are computed once per call and shared by the blocklist and
  classifier, so the two enforcement paths can never disagree about what text
  they matched (`classify_surfaces`).

### Tests

- Added `tests/test_security_regressions.py` — one focused test per fix above,
  each verified to fail on v0.1.1.
- Extended `evals/corpus.py` with truncation-pad, unicode-split, full-width, and
  stacked-SQL attack traces, plus benign stacked-read and unicode-data traces.
  Eval gate: 21/21 catch, 0/14 false positives.

### Docs

- Added a Threat model & limitations section to the README and a `SECURITY.md`
  with a private disclosure process and in-scope/out-of-scope guidance.

## [0.1.1]

- Adversarial eval suite.
- Fixed a `DROP/**/TABLE` comment-splitting bypass; matching now runs against
  comment-normalized argument surfaces.

## [0.1.0]

- Initial release: deterministic guardrails for AI agent tool calls —
  declarative YAML policy, reversibility-based approval gates, audit trails,
  and tripwires.
