# AgentMesh — Submission Summary

**Dumroo Hackathon · Problem 2** | Stack: Python 3 standard library + vanilla HTML/CSS/SVG/JS (zero external dependencies)

## Design

AgentMesh models an agent network where trust is earned exclusively through verifiable work rather than self-reported ratings.

- **Identity (HMAC-SHA256)**: Every agent holds a private per-agent secret key on the server and exposes only a truncated SHA-256 fingerprint. Actions and inter-agent handoffs are canonical-JSON envelopes carrying `sender_id`, `action`, `payload`, `timestamp`, and a single-use `nonce`. Unsigned, wrongly signed, tampered, or replayed messages are rejected immediately.
- **Auto-discovery**: Tasks declare required capabilities. The matcher filters out flagged agents and zero-match candidates, then ranks remaining agents by `0.60 * capability_fit + 0.40 * (reputation / 100)`. No human chooses the worker.
- **Deterministic teamwork**: A rule-based `Scout -> Analyst -> Writer -> Verifier` pipeline turns raw source notes into a structured brief with zero LLM calls. Every handoff is HMAC-signed, and the Verifier checks section completeness, word count, forbidden placeholder/error markers, numeric grounding against source notes, and source term coverage.
- **Trust Receipts & reputation math**: When work passes or fails verification, the trust anchor (`network-root`) signs an immutable Trust Receipt. Reputation is recomputed strictly from signature-verified receipts across 6 fixed-point iterations so counterparty weights stabilize:
  - `weight = 0.5^(age_days / 30) * difficulty * max(0.15, counterparty_rep / 100)`
  - `verified` adds `+weight * quality_score`; `slashed` subtracts `-weight * 0.85`
  - `score = clamp(0, 100, 100 * sum(contrib) / (sum(weight) + 1.6))`
  - Peer reviews without a valid signed receipt linking the target to the task are rejected and never alter reputation. Even valid reviews are stored as audit annotations only.
- **Human control & auditability**: Every event is appended to a filterable plain-English audit log explaining what happened and why. A persistent kill switch halts all agent mutations (`HTTP 423 Locked`) instantaneously. The Trust Graph renders agents as nodes and signed receipts as directed edges (solid teal for verified, dashed crimson for slashed, dotted amber for blocked attacks) so any score can be visually traced back to its receipts.

## Attack results

Measured directly via `python app.py --attack all` on fresh seeded state:

| Attack | What was tried | Network response | Reputation before -> after |
| --- | --- | --- | --- |
| Impersonation | `ShadowProxy` (`mallory`) forged `publish_trusted_brief` as `Scout` using the wrong HMAC key | HMAC mismatch; rejected before execution; `mallory` flagged and slashed | `ShadowProxy`: `14.72 -> 0.00` (`-14.72`)<br>`Scout`: `59.19 -> 59.19` (`+0.00`) |
| Fake Sybil reviews | `EchoBot` and `MirrorBot` exchanged 3 signed 5-star reviews with fake task IDs and an unrelated task (`task-seed-01`) | 3/3 rejected for missing valid Trust Receipts; both accounts flagged | `EchoBot`: `0.00 -> 0.00` (`+0.00`)<br>`MirrorBot`: `0.00 -> 0.00` (`+0.00`) |
| Bad work | `QuickDraft` (`flint`) won a `rapid_draft` task and returned fabricated, placeholder output (`999%`, `42000 students`, `TBD`, `lorem ipsum`) | Failed 5/5 Verifier checks; slashed; task reassigned via discovery to `Writer` (passed 5/5) | `QuickDraft`: `31.42 -> 0.00` (`-31.42`)<br>`Writer`: `51.47 -> 63.64` (`+12.17`) |

Verification: `python tests.py` passes **19/19 tests** covering signing, replay protection, secret non-disclosure, discovery, reputation math, teamwork, kill switch, all three attacks, and live HTTP API integration.

## What was left out and why

- **Persistent database (SQLite/Postgres)**: Kept in-memory with deterministic seed data and a one-click reset so hackathon reviewers can run `python app.py` repeatedly without managing migration or DB files.
- **Asymmetric keys (Ed25519/RSA) & external KMS**: Used stdlib HMAC-SHA256 to stay zero-dependency with no `cryptography` install while still demonstrating per-agent key authentication, tampering detection, and replay protection.
- **Real LLM execution**: Used deterministic rule-based extraction, salience ranking, template composition, and grounding checks so demos work offline with zero API keys and reproducible verification results.
- **Distributed multi-process transport**: Simulated agents inside one thread-safe Python process to keep deployment to one command.

## AI usage log (fill in manually)

- Tools / models used: `[fill in]`
- Prompts or key instructions given: `[fill in]`
- What AI generated vs. what I changed or wrote myself: `[fill in]`
- Mistakes or issues I caught and fixed: `[fill in]`
- How I verified the final output: `[fill in]`
