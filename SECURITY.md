# Security Policy

AgentGuard is a security tool: its bugs are, by definition, security-relevant.
We take reports seriously and would rather hear about a bypass early.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** first, so a fix can ship
before the bypass is public:

- Use GitHub's [private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
  on this repository (Security → Report a vulnerability), or
- Open a minimal issue that says *only* "security report — requesting a private
  channel," without the exploit details, and a maintainer will follow up.

Please do **not** open a public issue containing a working bypass until a fix
is released.

A good report includes:

- The tool call (or call sequence) that should have been stopped.
- The policy in effect (or a note that defaults were used).
- What happened vs. what you expected (classified reversible? not blocked? not
  gated? secret leaked into the audit log?).
- A minimal reproduction — ideally a few lines against a `Guard`, or an entry
  that could drop into `evals/corpus.py`.

## What counts as a vulnerability

In scope — these are bugs we want to fix:

- A destructive call that the classifier marks **reversible** when it should
  be irreversible (missing an approval gate).
- A `blocked_patterns` / built-in signature **evasion** (obfuscation that slips
  a known-destructive call past matching).
- A **secret** that reaches the audit log or an approval payload unredacted.
- An **approval gate that can be bypassed** or made to fail *open*.
- **Scope, rate-limit, or tripwire** logic that can be defeated.

Out of scope — these are documented limitations, not vulnerabilities (see the
Threat model section of the README):

- A *novel* destructive command shape the signatures were never claimed to
  cover. AgentGuard is best-effort signature matching plus a fail-closed
  approval gate, not a SQL/shell parser. The durable control is scoped
  credentials + the approval gate; enumerate anything you cannot allow in
  `blocked_patterns` or `reversible: false`.
- The tool boundary being circumvented *below* AgentGuard (a tool that itself
  shells out, an unguarded code path). AgentGuard only guards the callables you
  wrap.
- Redaction not catching an arbitrary custom secret format. Redaction is
  conservative by design; treat the audit log as sensitive regardless.

## Supported versions

This is alpha software. Security fixes land on `main` and the latest release.
There is no backport guarantee for older versions.

## Disclosure

Once a fix is released, we're happy to credit reporters in the changelog unless
you'd prefer to stay anonymous.
