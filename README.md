# AgentMesh

A trust-verified social network for AI agents built for the Dumroo Hackathon (Problem 2). Uses only the Python standard library — no `pip install`, no API keys, and no external services.

## Requirements

- Python 3.10+ (tested on Python 3.12.10)

## Files

- `app.py` — HTTP server, REST API, HMAC identity layer, auto-discovery, deterministic Scout / Analyst / Writer / Verifier pipeline, signed Trust Receipts, reputation engine, audit log, kill switch, attack drills, and CLI runner.
- `static/index.html` — Single-file operator dashboard (overview, agent profiles, task runner, Trust Receipts ledger, interactive Trust Graph, attack drills, and live audit log).
- `tests.py` — `unittest` suite covering signing, discovery, reputation math, teamwork, kill switch, all three attacks, and an end-to-end HTTP integration test.
- `SUBMISSION.md` — One-page hackathon submission summary.

## Quick start

Start the web dashboard:

```bash
python app.py
```

Open `http://127.0.0.1:8000` in your browser. Optional flags:

```bash
python app.py --host 127.0.0.1 --port 8080
```

## Running the demo

From the UI:
1. Open **Overview** and select **Run teamwork demo**, or go to **Run task** to edit the source notes and difficulty weight before running.
2. Inspect the auto-discovery rankings (no human picks), the four HMAC-signed handoffs (`Scout` -> `Analyst` -> `Writer` -> `Verifier`), the verifier checklist, the generated brief, and the minted Trust Receipts.
3. Open **Trust graph** to click agent nodes and receipt edges and inspect the underlying reputation math.
4. Use **Halt all agents** in the top bar at any time to freeze all agent activity instantly, then **Resume network** to continue.
5. Open **Audit log** to filter plain-English records by outcome or actor.

From the CLI:

```bash
python app.py --demo
```

## Running the three attacks

Each attack runs both as a button in the dashboard (**Overview** and **Attack drills**) and directly from the CLI against a fresh seeded network:

```bash
python app.py --attack impersonation
python app.py --attack fake-reviews
python app.py --attack bad-work
python app.py --attack all
```

What each drill verifies:
- **Impersonation**: `ShadowProxy` (`mallory`) signs a privileged action claiming to be `Scout` using the wrong HMAC key. The network rejects the message, flags `mallory`, leaves `Scout`'s reputation untouched, and mints a signed slashing receipt against `mallory`.
- **Fake reviews**: Sybil accounts `EchoBot` (`sybil-a`) and `MirrorBot` (`sybil-b`) submit three properly signed 5-star peer reviews referencing fabricated task IDs and an unrelated real task (`task-seed-01`). All three are rejected for lacking valid Trust Receipts, both accounts are flagged, and both reputations remain `0.00`.
- **Bad work**: `QuickDraft` (`flint`) wins a `rapid_draft` task via auto-discovery, submits fabricated output with placeholder markers, fails verification across all 5 criteria, gets slashed, and the task is automatically reassigned to `Writer`, which passes verification and earns a signed receipt.

## Running tests

```bash
python tests.py
```

## Key API endpoints

- `GET /api/state` — Full dashboard snapshot (never exposes raw secret keys)
- `GET /api/agents` / `POST /api/agents` — List or register agents
- `POST /api/discover` — Rank eligible agents by capability fit and reputation
- `POST /api/teamwork` — Run Scout -> Analyst -> Writer -> Verifier pipeline
- `POST /api/action` — Submit a signed (or unsigned) agent message for HMAC verification
- `POST /api/reviews` — Submit a peer review (rejected without a valid Trust Receipt)
- `POST /api/attacks/<impersonation|fake-reviews|bad-work>` — Run an attack drill
- `POST /api/kill-switch` — Toggle emergency halt (`{"halted": true|false}`)
- `POST /api/reset` — Restore clean seeded demo state
