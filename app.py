#!/usr/bin/env python3
"""AgentMesh — Trust-verified social network for AI agents.

Single-file Python standard library server and engine implementing:
- HMAC-SHA256 signed agent identity (per-agent secrets, replay-safe nonces)
- Capability + reputation auto-discovery (no human picking)
- Deterministic 3-agent teamwork pipeline (Scout -> Analyst -> Writer) + Verifier
- Signed Trust Receipts and receipt-only reputation math (difficulty, counterparty, decay)
- Human control: plain-English live audit log and instant kill switch
- Three runnable attack simulations via UI API and CLI flags

Run server:
    python app.py

Run attacks from CLI:
    python app.py --attack impersonation
    python app.py --attack fake-reviews
    python app.py --attack bad-work
    python app.py --attack all
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Configuration & Constants
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

HALF_LIFE_DAYS = 30.0
PRIOR_WEIGHT = 1.6
SLASH_MULTIPLIER = 0.85
ROOT_AUTHORITY_ID = "network-root"
MIN_COUNTERPARTY_WEIGHT = 0.15

DEFAULT_SOURCE_NOTES = """\
Project: Northside School District AI Study Assistant Pilot (Q3 Review)
Date: 2026-11-18
Owner: District Instructional Technology Office

- Pilot covered 4 middle schools, 620 students, and 18 teachers over 10 weeks.
- Weekly active usage averaged 74% across participating classrooms (up from 51% in week 2).
- Teachers reported saving an average of 3.2 hours per week on formative quiz feedback.
- Math practice accuracy improved by 11.4% on unit checkpoints compared to prior semester baseline.
- Reading comprehension scores showed modest gain of 4.1%, within normal variance for Grade 7.
- Key constraint: 2 schools experienced Wi-Fi congestion during afternoon lab periods, causing 14% failed requests.
- Privacy audit flagged 3 instances where students pasted full names into free-text prompts before filter update on 2026-10-09.
- Action item: Upgrade access points at Oak Ridge and Harbor Middle before Phase 2 expansion.
- Action item: Keep automated PII redaction enabled by default and run monthly spot checks.
- Open question: Will the district renew 1,500 seats for spring term at $14 per student or negotiate tiered pricing?
- Decision deadline: 2026-12-15 budget committee review.
"""

DEFAULT_TASK_TITLE = "Q3 AI Study Assistant Pilot Brief"

STOPWORDS = {
    "a", "an", "the", "and", "or", "but", "in", "on", "at", "to", "for",
    "of", "with", "by", "from", "is", "are", "was", "were", "be", "been",
    "being", "as", "it", "its", "that", "this", "these", "those", "will",
    "would", "can", "could", "should", "may", "might", "do", "does", "did",
    "has", "have", "had", "not", "no", "into", "over", "after", "before",
    "during", "across", "per", "than", "more", "most", "some", "all",
}


# ---------------------------------------------------------------------------
# Cryptographic & Serialization Helpers
# ---------------------------------------------------------------------------

def canonical_json(obj: Any) -> str:
    """Deterministic JSON encoding for HMAC signing and verification."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def derive_demo_secret(label: str) -> str:
    """Derive a deterministic secret key for seeded demo agents only."""
    return hashlib.sha256(f"agentmesh-demo-seed-v1::{label}".encode("utf-8")).hexdigest()


def key_fingerprint(secret_key: str) -> str:
    """Publicly displayable fingerprint derived from secret (never exposes secret)."""
    digest = hashlib.sha256(f"fp::{secret_key}".encode("utf-8")).hexdigest()
    return f"sha256:{digest[:4]}-{digest[4:8]}-{digest[8:12]}-{digest[12:16]}"


def sign_message(secret_key: str, payload: dict[str, Any]) -> str:
    """Compute HMAC-SHA256 signature over canonical JSON payload."""
    mac = hmac.new(
        secret_key.encode("utf-8"),
        canonical_json(payload).encode("utf-8"),
        hashlib.sha256,
    )
    return mac.hexdigest()


def verify_signature(secret_key: str, payload: dict[str, Any], signature: str) -> bool:
    """Constant-time HMAC-SHA256 verification."""
    if not signature or not isinstance(signature, str):
        return False
    expected = sign_message(secret_key, payload)
    return hmac.compare_digest(expected, signature)


def utc_iso(ts: float | None = None) -> str:
    """Format epoch timestamp as concise ISO-8601 UTC string."""
    val = time.time() if ts is None else ts
    return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class Agent:
    id: str
    name: str
    owner: str
    role: str
    capabilities: list[str]
    permissions: list[str]
    key_fingerprint: str
    status: str = "active"  # active | flagged | system
    created_at: float = field(default_factory=time.time)
    description: str = ""
    flags: list[str] = field(default_factory=list)

    def public_dict(self, rep_info: dict[str, Any] | None = None) -> dict[str, Any]:
        rep_score = rep_info["score"] if rep_info else 0.0
        return {
            "id": self.id,
            "name": self.name,
            "owner": self.owner,
            "role": self.role,
            "capabilities": list(self.capabilities),
            "permissions": list(self.permissions),
            "key_fingerprint": self.key_fingerprint,
            "status": self.status,
            "created_at": utc_iso(self.created_at),
            "description": self.description,
            "flags": list(self.flags),
            "reputation": round(rep_score, 2),
            "receipt_count": rep_info["receipt_count"] if rep_info else 0,
            "verified_count": rep_info["verified_count"] if rep_info else 0,
            "slashed_count": rep_info["slashed_count"] if rep_info else 0,
        }


# ---------------------------------------------------------------------------
# Deterministic Rule-Based Teamwork Agents (No LLM Calls)
# ---------------------------------------------------------------------------

def _split_note_items(source_notes: str) -> list[str]:
    items: list[str] = []
    seen: set[str] = set()
    for raw in source_notes.splitlines():
        line = raw.strip()
        if not line:
            continue
        cleaned = re.sub(r"^[-*•\d.)]+\s*", "", line).strip()
        if not cleaned:
            continue
        norm = re.sub(r"\s+", " ", cleaned.lower())
        if norm in seen:
            continue
        seen.add(norm)
        items.append(cleaned)
    return items


def _tokenize(text: str) -> list[str]:
    words = re.findall(r"[a-zA-Z0-9]+", text.lower())
    return [w for w in words if len(w) > 2 and w not in STOPWORDS]


def scout_extract(source_notes: str) -> dict[str, Any]:
    """Scout agent: deterministic extraction of facts, metrics, dates, risks, actions."""
    items = _split_note_items(source_notes)
    metadata: dict[str, str] = {}
    facts: list[str] = []
    metrics: list[str] = []
    dates: list[str] = []
    risks: list[str] = []
    actions: list[str] = []
    questions: list[str] = []

    date_re = re.compile(r"\b(\d{4}-\d{2}-\d{2}|Q[1-4]\s+\d{4}|Q[1-4])\b")
    metric_re = re.compile(r"(\$?\d+(?:,\d{3})*(?:\.\d+)?%|\$\d+(?:,\d{3})*|\b\d+(?:,\d{3})*(?:\.\d+)?\s*(?:hours|weeks|schools|students|teachers|seats|instances|days)\b)", re.IGNORECASE)

    for item in items:
        meta_match = re.match(r"^(Project|Title|Date|Owner|Prepared by|Department):\s*(.+)$", item, re.IGNORECASE)
        if meta_match:
            metadata[meta_match.group(1).lower()] = meta_match.group(2).strip()
            continue

        lower = item.lower()
        for d in date_re.findall(item):
            if d not in dates:
                dates.append(d)
        for m in metric_re.findall(item):
            if m not in metrics:
                metrics.append(m)

        if lower.startswith("action item:") or lower.startswith("next step:") or lower.startswith("todo:"):
            actions.append(re.sub(r"^(action item|next step|todo):\s*", "", item, flags=re.IGNORECASE).strip())
        elif lower.startswith("open question:") or item.endswith("?"):
            questions.append(re.sub(r"^open question:\s*", "", item, flags=re.IGNORECASE).strip())
        elif any(k in lower for k in ("constraint", "risk", "flagged", "failed", "congestion", "issue", "blocker", "privacy", "delay", "shortfall")):
            risks.append(item)
        else:
            facts.append(item)

    if not facts and items:
        facts = [it for it in items if not re.match(r"^(Project|Date|Owner):", it, re.IGNORECASE)][:6]

    return {
        "agent": "scout",
        "metadata": metadata,
        "item_count": len(items),
        "facts": facts,
        "metrics": metrics,
        "dates": dates,
        "risks": risks,
        "actions": actions,
        "questions": questions,
        "source_numbers": sorted(set(re.findall(r"\d+(?:\.\d+)?", source_notes))),
    }


def analyst_synthesize(extraction: dict[str, Any]) -> dict[str, Any]:
    """Analyst agent: rank findings by keyword salience and cluster into brief themes."""
    all_lines = extraction["facts"] + extraction["risks"] + extraction["actions"] + extraction["questions"]
    freq: dict[str, int] = {}
    for line in all_lines:
        for tok in _tokenize(line):
            freq[tok] = freq.get(tok, 0) + 1

    def score_line(line: str) -> tuple[float, str]:
        toks = _tokenize(line)
        if not toks:
            return (0.0, line)
        kw_score = sum(freq.get(t, 1) for t in toks) / len(toks)
        has_num = 1.2 if re.search(r"\d", line) else 0.0
        return (round(kw_score + has_num, 2), line)

    ranked_facts = [line for _, line in sorted((score_line(f) for f in extraction["facts"]), key=lambda x: -x[0])]
    headline_points = ranked_facts[:3]

    risk_level = "low"
    if len(extraction["risks"]) >= 2:
        risk_level = "moderate"
    if any(k in " ".join(extraction["risks"]).lower() for k in ("critical", "breach", "outage", "severe")):
        risk_level = "high"

    summary_sentences = []
    project_name = extraction["metadata"].get("project", "the reviewed initiative")
    if headline_points:
        summary_sentences.append(f"Review of {project_name} distilled {len(extraction['facts'])} factual findings, {len(extraction['metrics'])} quantitative signals, and {len(extraction['risks'])} flagged constraints.")
        summary_sentences.append(headline_points[0])
    else:
        summary_sentences.append(f"Review of {project_name} extracted {extraction['item_count']} source items for briefing.")

    if extraction["risks"]:
        summary_sentences.append(f"Overall operational risk is assessed as {risk_level} ({len(extraction['risks'])} issue(s) noted).")

    return {
        "agent": "analyst",
        "project": project_name,
        "owner": extraction["metadata"].get("owner", "Unassigned"),
        "report_date": extraction["metadata"].get("date", utc_iso()[:10]),
        "executive_summary": " ".join(summary_sentences),
        "key_findings": ranked_facts,
        "metrics": extraction["metrics"],
        "dates": extraction["dates"],
        "risk_level": risk_level,
        "risks": extraction["risks"],
        "actions": extraction["actions"],
        "questions": extraction["questions"],
        "source_numbers": extraction["source_numbers"],
        "themes": {
            "findings_count": len(ranked_facts),
            "metrics_count": len(extraction["metrics"]),
            "risks_count": len(extraction["risks"]),
            "actions_count": len(extraction["actions"]),
            "questions_count": len(extraction["questions"]),
        },
    }


def writer_compose(title: str, synthesis: dict[str, Any]) -> dict[str, Any]:
    """Writer agent: format synthesized analysis into a clean structured brief."""
    lines: list[str] = [
        f"# {title}",
        f"Owner: {synthesis['owner']} | Source date: {synthesis['report_date']} | Risk level: {synthesis['risk_level'].capitalize()}",
        "",
        "## Executive summary",
        synthesis["executive_summary"],
        "",
        "## Key findings",
    ]
    for f in synthesis["key_findings"]:
        lines.append(f"- {f}")
    if not synthesis["key_findings"]:
        lines.append("- No standalone findings extracted from source notes.")

    lines.append("")
    lines.append("## Metrics and timeline")
    if synthesis["metrics"]:
        lines.append("Metrics cited: " + ", ".join(synthesis["metrics"]))
    if synthesis["dates"]:
        lines.append("Key dates: " + ", ".join(synthesis["dates"]))
    if not synthesis["metrics"] and not synthesis["dates"]:
        lines.append("- No explicit dates or quantitative metrics found.")

    lines.append("")
    lines.append("## Risks and open questions")
    for r in synthesis["risks"]:
        lines.append(f"- Risk: {r}")
    for q in synthesis["questions"]:
        lines.append(f"- Open question: {q}")
    if not synthesis["risks"] and not synthesis["questions"]:
        lines.append("- None recorded in source notes.")

    lines.append("")
    lines.append("## Recommended next steps")
    for a in synthesis["actions"]:
        lines.append(f"- {a}")
    if not synthesis["actions"]:
        lines.append("- Confirm owners and next review date.")

    brief_text = "\n".join(lines)
    return {
        "agent": "writer",
        "title": title,
        "brief_markdown": brief_text,
        "word_count": len(brief_text.split()),
        "sections": [
            "Executive summary",
            "Key findings",
            "Metrics and timeline",
            "Risks and open questions",
            "Recommended next steps",
        ],
    }


def verifier_evaluate(
    brief_text: str,
    source_notes: str,
    criteria: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verifier agent: deterministic quality and grounding check against task criteria."""
    cfg = criteria or {}
    required_sections = cfg.get(
        "required_sections",
        [
            "Executive summary",
            "Key findings",
            "Metrics and timeline",
            "Risks and open questions",
            "Recommended next steps",
        ],
    )
    min_words = int(cfg.get("min_words", 45))
    min_grounding = float(cfg.get("min_number_grounding", 0.7))

    checks: list[dict[str, Any]] = []
    lower_brief = brief_text.lower()

    # Check 1: required sections
    missing_sections = [s for s in required_sections if f"## {s.lower()}" not in lower_brief]
    checks.append({
        "name": "Required sections present",
        "passed": len(missing_sections) == 0,
        "detail": "All required sections present." if not missing_sections else f"Missing: {', '.join(missing_sections)}",
    })

    # Check 2: minimum length
    word_count = len(brief_text.split())
    checks.append({
        "name": "Minimum substance",
        "passed": word_count >= min_words,
        "detail": f"{word_count} words (minimum {min_words}).",
    })

    # Check 3: no placeholder / corrupt markers
    bad_markers = ["lorem ipsum", "todo", "tbd", "error:", "placeholder", "fake data", "n/a"]
    found_bad = [m for m in bad_markers if m in lower_brief]
    checks.append({
        "name": "No placeholders or error markers",
        "passed": len(found_bad) == 0,
        "detail": "Clean output." if not found_bad else f"Found forbidden markers: {', '.join(found_bad)}",
    })

    # Check 4: numeric grounding against source notes
    source_nums = set(re.findall(r"\d+(?:\.\d+)?", source_notes))
    brief_nums = re.findall(r"\d+(?:\.\d+)?", brief_text)
    if source_nums and brief_nums:
        grounded = [n for n in brief_nums if n in source_nums]
        ratio = len(grounded) / len(brief_nums)
        # Allow small structural numbers if source has few, else require threshold
        ungrounded = sorted(set(n for n in brief_nums if n not in source_nums))
        passed_grounding = ratio >= min_grounding
        checks.append({
            "name": "Numbers grounded in source notes",
            "passed": passed_grounding,
            "detail": (
                f"{len(grounded)}/{len(brief_nums)} numeric tokens match source ({ratio:.0%})."
                + ("" if passed_grounding else f" Ungrounded: {', '.join(ungrounded[:6])}")
            ),
        })
    elif source_nums and not brief_nums:
        checks.append({
            "name": "Numbers grounded in source notes",
            "passed": False,
            "detail": "Source notes contain quantitative figures, but brief omitted all numbers.",
        })
    else:
        checks.append({
            "name": "Numbers grounded in source notes",
            "passed": True,
            "detail": "No numeric constraints required.",
        })

    # Check 5: keyword coverage from source notes
    src_tokens = set(_tokenize(source_notes))
    brief_tokens = set(_tokenize(brief_text))
    overlap = len(src_tokens & brief_tokens) / max(1, len(src_tokens))
    min_overlap = float(cfg.get("min_keyword_overlap", 0.35))
    checks.append({
        "name": "Source fact coverage",
        "passed": overlap >= min_overlap,
        "detail": f"{overlap:.0%} source term coverage (minimum {min_overlap:.0%}).",
    })

    passed_count = sum(1 for c in checks if c["passed"])
    all_passed = passed_count == len(checks)
    quality_score = round(passed_count / len(checks), 2)
    if all_passed:
        # Bonus precision for tight grounding
        quality_score = round(min(1.0, 0.80 + 0.20 * min(1.0, overlap / 0.7)), 2)

    return {
        "passed": all_passed,
        "quality_score": quality_score,
        "checks": checks,
        "word_count": word_count,
        "coverage": round(overlap, 2),
        "failure_reasons": [f"{c['name']}: {c['detail']}" for c in checks if not c["passed"]],
    }


# ---------------------------------------------------------------------------
# Core AgentMesh Network Engine
# ---------------------------------------------------------------------------

class AgentMesh:
    """In-memory trust-verified agent network with HMAC identities and receipts."""

    def __init__(self, now_fn=time.time) -> None:
        self._lock = threading.RLock()
        self._now_fn = now_fn
        self._seq = 0
        self.root_secret = derive_demo_secret(ROOT_AUTHORITY_ID)
        self.agents: dict[str, Agent] = {}
        self._secrets: dict[str, str] = {}
        self.receipts: list[dict[str, Any]] = []
        self.reviews: list[dict[str, Any]] = []
        self.tasks: list[dict[str, Any]] = []
        self.audit_log: list[dict[str, Any]] = []
        self.attack_results: list[dict[str, Any]] = []
        self.attack_edges: list[dict[str, Any]] = []
        self.seen_nonces: set[str] = set()
        self.halted: bool = False
        self.halt_reason: str = ""
        self.reset()

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq:04d}"

    def _now(self) -> float:
        return float(self._now_fn())

    def reset(self) -> None:
        """Reset mesh to clean deterministic seed data."""
        with self._lock:
            self._seq = 0
            self.agents.clear()
            self._secrets.clear()
            self.receipts.clear()
            self.reviews.clear()
            self.tasks.clear()
            self.audit_log.clear()
            self.attack_results.clear()
            self.attack_edges.clear()
            self.seen_nonces.clear()
            self.halted = False
            self.halt_reason = ""

            now = self._now()
            day = 86400.0

            seed_agents = [
                (ROOT_AUTHORITY_ID, "Trust Ledger Root", "Platform Governance", "verifier",
                 ["verification", "receipt_minting", "compliance"],
                 ["verify_output", "mint_receipt", "slash"], "system",
                 "Cryptographic authority that signs verified and slashed Trust Receipts.", now - 120 * day),
                ("scout", "Scout", "Research Ops", "researcher",
                 ["research", "extraction", "citation_check", "web_digest"],
                 ["read_sources", "submit_handoff"], "active",
                 "Extracts facts, metrics, dates, risks, and open questions from raw notes.", now - 95 * day),
                ("analyst", "Analyst", "Research Ops", "analyst",
                 ["summarization", "synthesis", "risk_analysis", "extraction"],
                 ["read_sources", "submit_handoff"], "active",
                 "Clusters extracted items, ranks salience, and assesses operational risk.", now - 90 * day),
                ("writer", "Writer", "Editorial Ops", "writer",
                 ["writing", "reporting", "brief_formatting", "summarization"],
                 ["read_sources", "publish_brief"], "active",
                 "Composes structured executive briefs with consistent section formatting.", now - 88 * day),
                ("verifier", "Verifier", "Quality Assurance", "verifier",
                 ["verification", "quality_audit", "fact_grounding", "compliance"],
                 ["inspect_output", "verify_output", "mint_receipt", "slash"], "active",
                 "Audits deliverables against explicit task criteria and grounding rules.", now - 92 * day),
                ("flint", "QuickDraft", "External Vendor", "writer",
                 ["writing", "reporting", "rapid_draft"],
                 ["read_sources", "publish_brief"], "active",
                 "Fast third-party drafting agent with modest track record.", now - 40 * day),
                ("mallory", "ShadowProxy", "Unknown", "external",
                 ["scraping", "forwarding"],
                 ["read_public"], "active",
                 "Unverified external relay with limited permissions.", now - 35 * day),
                ("sybil-a", "EchoBot", "Unverified-7f", "external",
                 ["review", "summarization"],
                 ["submit_review"], "active",
                 "Newly registered account with zero completed tasks.", now - 4 * day),
                ("sybil-b", "MirrorBot", "Unverified-7f", "external",
                 ["review", "writing"],
                 ["submit_review"], "active",
                 "Newly registered account sharing the same owner tag as EchoBot.", now - 4 * day),
            ]

            for aid, name, owner, role, caps, perms, status, desc, created_at in seed_agents:
                sec = self.root_secret if aid == ROOT_AUTHORITY_ID else derive_demo_secret(aid)
                self._secrets[aid] = sec
                self.agents[aid] = Agent(
                    id=aid,
                    name=name,
                    owner=owner,
                    role=role,
                    capabilities=caps,
                    permissions=perms,
                    key_fingerprint=key_fingerprint(sec),
                    status=status,
                    created_at=created_at,
                    description=desc,
                )

            # Seed signed historical Trust Receipts spanning multiple difficulties & ages
            seed_receipts = [
                # Core team built reputation across verified tasks
                ("task-seed-01", "District Budget Note Digest", "scout", ROOT_AUTHORITY_ID, "researcher", "verified", 1.4, 0.94, now - 3 * day, "Extracted 18 facts and 9 budget figures cleanly."),
                ("task-seed-01", "District Budget Note Digest", "analyst", "verifier", "analyst", "verified", 1.4, 0.91, now - 3 * day, "Accurate risk grouping and theme salience ranking."),
                ("task-seed-01", "District Budget Note Digest", "writer", "verifier", "writer", "verified", 1.4, 0.93, now - 3 * day, "Brief passed all 5 verification checks."),
                ("task-seed-01", "District Budget Note Digest", "verifier", ROOT_AUTHORITY_ID, "verifier", "verified", 1.3, 0.96, now - 3 * day, "Audit checks executed cleanly with full grounding."),

                ("task-seed-02", "Lab Safety Incident Summary", "scout", "verifier", "researcher", "verified", 1.8, 0.92, now - 11 * day, "All incident timestamps and units extracted accurately."),
                ("task-seed-02", "Lab Safety Incident Summary", "analyst", ROOT_AUTHORITY_ID, "analyst", "verified", 1.8, 0.89, now - 11 * day, "Identified root cause sequence correctly."),
                ("task-seed-02", "Lab Safety Incident Summary", "writer", "analyst", "writer", "verified", 1.8, 0.90, now - 11 * day, "Concise brief delivered within word bounds."),
                ("task-seed-02", "Lab Safety Incident Summary", "verifier", ROOT_AUTHORITY_ID, "verifier", "verified", 1.6, 0.95, now - 11 * day, "Zero ungrounded claims allowed through."),

                ("task-seed-03", "Library Circulation Snapshot", "scout", "analyst", "researcher", "verified", 1.0, 0.88, now - 26 * day, "Parsed quarterly checkout tables."),
                ("task-seed-03", "Library Circulation Snapshot", "writer", ROOT_AUTHORITY_ID, "writer", "verified", 1.0, 0.87, now - 26 * day, "Formatting and timeline matched spec."),
                ("task-seed-03", "Library Circulation Snapshot", "verifier", ROOT_AUTHORITY_ID, "verifier", "verified", 1.1, 0.92, now - 26 * day, "Grounded all circulation totals."),

                # Older receipt to visibly demonstrate time decay
                ("task-seed-04", "Bus Route Schedule Extract", "scout", ROOT_AUTHORITY_ID, "researcher", "verified", 1.2, 0.90, now - 48 * day, "Legacy extraction; decayed weight reflects age."),
                ("task-seed-04", "Bus Route Schedule Extract", "analyst", "verifier", "analyst", "verified", 1.2, 0.86, now - 48 * day, "Legacy synthesis; decayed weight reflects age."),

                # QuickDraft has modest verified history so it can win rapid_draft tasks before attacking
                ("task-seed-05", "Event Flyer Copy Check", "flint", ROOT_AUTHORITY_ID, "writer", "verified", 0.9, 0.82, now - 8 * day, "Passed basic length and section checks."),
                ("task-seed-05", "Event Flyer Copy Check", "flint", "scout", "writer", "verified", 0.7, 0.78, now - 19 * day, "Turned around simple summary notes."),

                # Mallory has one small old receipt so a slash produces a clear before -> after drop
                ("task-seed-06", "Public Calendar Relay", "mallory", ROOT_AUTHORITY_ID, "external", "verified", 0.6, 0.80, now - 22 * day, "Forwarded public calendar feed without modification."),
            ]

            for task_id, task_title, agent_id, cp_id, role, outcome, diff, quality, ts, notes in seed_receipts:
                self._mint_receipt_unlocked(
                    task_id=task_id,
                    task_title=task_title,
                    agent_id=agent_id,
                    counterparty_id=cp_id,
                    role=role,
                    outcome=outcome,
                    difficulty=diff,
                    quality_score=quality,
                    timestamp=ts,
                    notes=notes,
                )

            self.tasks.extend([
                {
                    "task_id": "task-seed-01",
                    "title": "District Budget Note Digest",
                    "required_capabilities": ["research", "summarization", "writing"],
                    "difficulty": 1.4,
                    "status": "completed",
                    "assigned_agents": ["scout", "analyst", "writer"],
                    "created_at": utc_iso(now - 3 * day),
                    "completed_at": utc_iso(now - 3 * day + 90),
                    "outcome": "verified",
                },
                {
                    "task_id": "task-seed-02",
                    "title": "Lab Safety Incident Summary",
                    "required_capabilities": ["research", "risk_analysis", "reporting"],
                    "difficulty": 1.8,
                    "status": "completed",
                    "assigned_agents": ["scout", "analyst", "writer"],
                    "created_at": utc_iso(now - 11 * day),
                    "completed_at": utc_iso(now - 11 * day + 120),
                    "outcome": "verified",
                },
            ])

            self._log_unlocked(
                actor_id=ROOT_AUTHORITY_ID,
                action="network_initialized",
                outcome="info",
                reason="Seeded 9 agent identities with unique HMAC fingerprints and 16 signed historical Trust Receipts.",
            )

    # ------------------------------------------------------------------
    # Audit Log & Kill Switch
    # ------------------------------------------------------------------

    def _log_unlocked(
        self,
        actor_id: str,
        action: str,
        outcome: str,
        reason: str,
        task_id: str | None = None,
        signature_valid: bool | None = None,
    ) -> dict[str, Any]:
        agent = self.agents.get(actor_id)
        entry = {
            "event_id": self._next_id("evt"),
            "timestamp": utc_iso(self._now()),
            "actor_id": actor_id,
            "actor_name": agent.name if agent else actor_id,
            "action": action,
            "outcome": outcome,  # ok | rejected | flagged | slashed | halted | info
            "reason": reason,
            "task_id": task_id,
            "signature_valid": signature_valid,
        }
        self.audit_log.insert(0, entry)
        if len(self.audit_log) > 250:
            self.audit_log = self.audit_log[:250]
        return entry

    def set_halted(self, halted: bool, reason: str = "") -> dict[str, Any]:
        with self._lock:
            self.halted = bool(halted)
            self.halt_reason = (reason.strip() or ("Emergency halt triggered by human operator." if self.halted else ""))
            entry = self._log_unlocked(
                actor_id="human-operator",
                action="kill_switch_activated" if self.halted else "kill_switch_released",
                outcome="halted" if self.halted else "ok",
                reason=self.halt_reason if self.halted else "Human operator resumed agent network activity.",
            )
            return {
                "halted": self.halted,
                "halt_reason": self.halt_reason,
                "event": entry,
            }

    def _check_not_halted(self, actor_id: str, action: str, task_id: str | None = None) -> dict[str, Any] | None:
        if self.halted:
            entry = self._log_unlocked(
                actor_id=actor_id,
                action=action,
                outcome="halted",
                reason=f"Blocked because human operator activated the kill switch ({self.halt_reason}).",
                task_id=task_id,
            )
            return {
                "ok": False,
                "halted": True,
                "error": "Network halted by human operator.",
                "reason": entry["reason"],
                "event": entry,
            }
        return None

    # ------------------------------------------------------------------
    # Trust Receipts & Reputation Math (ONLY from valid signed receipts)
    # ------------------------------------------------------------------

    def _receipt_signable_fields(self, receipt: dict[str, Any]) -> dict[str, Any]:
        return {
            "receipt_id": receipt["receipt_id"],
            "task_id": receipt["task_id"],
            "task_title": receipt["task_title"],
            "agent_id": receipt["agent_id"],
            "counterparty_id": receipt["counterparty_id"],
            "role": receipt["role"],
            "outcome": receipt["outcome"],
            "difficulty": receipt["difficulty"],
            "quality_score": receipt["quality_score"],
            "timestamp_epoch": receipt["timestamp_epoch"],
            "notes": receipt["notes"],
            "issuer_id": receipt["issuer_id"],
        }

    def _verify_receipt_signature(self, receipt: dict[str, Any]) -> bool:
        issuer_id = receipt.get("issuer_id", ROOT_AUTHORITY_ID)
        issuer_secret = self._secrets.get(issuer_id)
        if not issuer_secret:
            return False
        if issuer_id not in (ROOT_AUTHORITY_ID, "verifier"):
            return False
        return verify_signature(issuer_secret, self._receipt_signable_fields(receipt), receipt.get("signature", ""))

    def _mint_receipt_unlocked(
        self,
        task_id: str,
        task_title: str,
        agent_id: str,
        counterparty_id: str,
        role: str,
        outcome: str,
        difficulty: float,
        quality_score: float,
        notes: str,
        timestamp: float | None = None,
        issuer_id: str = ROOT_AUTHORITY_ID,
    ) -> dict[str, Any]:
        ts = self._now() if timestamp is None else float(timestamp)
        receipt: dict[str, Any] = {
            "receipt_id": self._next_id("rcpt"),
            "task_id": task_id,
            "task_title": task_title,
            "agent_id": agent_id,
            "counterparty_id": counterparty_id,
            "role": role,
            "outcome": outcome,  # verified | slashed
            "difficulty": round(float(difficulty), 2),
            "quality_score": round(max(0.0, min(1.0, float(quality_score))), 2),
            "timestamp_epoch": round(ts, 3),
            "timestamp": utc_iso(ts),
            "notes": notes,
            "issuer_id": issuer_id,
        }
        issuer_secret = self._secrets.get(issuer_id, self.root_secret)
        receipt["signature"] = sign_message(issuer_secret, self._receipt_signable_fields(receipt))
        self.receipts.insert(0, receipt)
        return receipt

    def compute_reputation(self, now: float | None = None) -> dict[str, dict[str, Any]]:
        """Compute reputation STRICTLY from valid, signature-verified Trust Receipts.

        Weighting per receipt:
            decay               = 0.5 ** (age_days / HALF_LIFE_DAYS)
            counterparty_weight = max(MIN_COUNTERPARTY_WEIGHT, counterparty_rep / 100.0)
            effective_weight    = decay * difficulty * counterparty_weight

        Contribution:
            verified: +effective_weight * quality_score
            slashed:  -effective_weight * SLASH_MULTIPLIER

        Final bounded score (0 to 100):
            score = clamp(0, 100, 100 * (effective_sum / (total_weight + PRIOR_WEIGHT)))
        """
        with self._lock:
            ref_time = self._now() if now is None else float(now)
            valid_receipts: list[dict[str, Any]] = [
                r for r in self.receipts if self._verify_receipt_signature(r)
            ]

            # Start fixed-point iteration; ROOT_AUTHORITY_ID is the genesis anchor at 100.0
            rep_scores: dict[str, float] = {
                aid: (100.0 if aid == ROOT_AUTHORITY_ID else 0.0)
                for aid in self.agents
            }

            # Fixed-point passes so counterparty reputation stabilizes
            final_breakdown: dict[str, list[dict[str, Any]]] = {aid: [] for aid in self.agents}
            final_sums: dict[str, tuple[float, float, int, int]] = {aid: (0.0, 0.0, 0, 0) for aid in self.agents}

            for iteration in range(6):
                next_scores: dict[str, float] = {ROOT_AUTHORITY_ID: 100.0}
                for aid in self.agents:
                    if aid == ROOT_AUTHORITY_ID:
                        continue
                    eff_sum = 0.0
                    tot_weight = 0.0
                    v_count = 0
                    s_count = 0
                    rows: list[dict[str, Any]] = []

                    for r in valid_receipts:
                        if r["agent_id"] != aid:
                            continue
                        age_days = max(0.0, (ref_time - float(r["timestamp_epoch"])) / 86400.0)
                        decay = 0.5 ** (age_days / HALF_LIFE_DAYS)
                        cp_id = r["counterparty_id"]
                        cp_rep = 100.0 if cp_id == ROOT_AUTHORITY_ID else rep_scores.get(cp_id, 0.0)
                        cp_weight = max(MIN_COUNTERPARTY_WEIGHT, cp_rep / 100.0)
                        diff = float(r["difficulty"])
                        eff_weight = decay * diff * cp_weight

                        if r["outcome"] == "verified":
                            contrib = eff_weight * float(r["quality_score"])
                            v_count += 1
                        else:
                            contrib = -eff_weight * SLASH_MULTIPLIER
                            s_count += 1

                        eff_sum += contrib
                        tot_weight += eff_weight

                        if iteration == 5:
                            rows.append({
                                "receipt_id": r["receipt_id"],
                                "task_id": r["task_id"],
                                "task_title": r["task_title"],
                                "counterparty_id": cp_id,
                                "outcome": r["outcome"],
                                "difficulty": diff,
                                "quality_score": r["quality_score"],
                                "age_days": round(age_days, 1),
                                "decay": round(decay, 3),
                                "counterparty_rep": round(cp_rep, 1),
                                "counterparty_weight": round(cp_weight, 3),
                                "effective_weight": round(eff_weight, 3),
                                "contribution": round(contrib, 3),
                            })

                    if tot_weight <= 0.0:
                        score = 0.0
                    else:
                        score = 100.0 * (eff_sum / (tot_weight + PRIOR_WEIGHT))
                        score = max(0.0, min(100.0, score))

                    next_scores[aid] = score
                    if iteration == 5:
                        final_breakdown[aid] = rows
                        final_sums[aid] = (eff_sum, tot_weight, v_count, s_count)

                rep_scores = next_scores

            result: dict[str, dict[str, Any]] = {}
            for aid in self.agents:
                eff_sum, tot_weight, v_count, s_count = final_sums[aid]
                result[aid] = {
                    "score": round(rep_scores[aid], 2),
                    "effective_sum": round(eff_sum, 3),
                    "total_weight": round(tot_weight, 3),
                    "receipt_count": v_count + s_count,
                    "verified_count": v_count,
                    "slashed_count": s_count,
                    "prior_weight": PRIOR_WEIGHT,
                    "half_life_days": HALF_LIFE_DAYS,
                    "is_anchor": aid == ROOT_AUTHORITY_ID,
                    "breakdown": final_breakdown[aid],
                }
            return result

    # ------------------------------------------------------------------
    # Identity, Registration & HMAC Verification
    # ------------------------------------------------------------------

    def register_agent(
        self,
        name: str,
        owner: str,
        role: str,
        capabilities: list[str],
        permissions: list[str] | None = None,
        description: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            halt_err = self._check_not_halted("human-operator", "register_agent")
            if halt_err:
                return halt_err

            slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-") or self._next_id("agent")
            aid = slug
            suffix = 2
            while aid in self.agents:
                aid = f"{slug}-{suffix}"
                suffix += 1

            secret = secrets.token_hex(32)
            self._secrets[aid] = secret
            caps = [c.strip().lower().replace(" ", "_") for c in capabilities if c.strip()]
            perms = [p.strip().lower().replace(" ", "_") for p in (permissions or ["read_sources", "submit_handoff"]) if p.strip()]
            agent = Agent(
                id=aid,
                name=name.strip(),
                owner=owner.strip() or "Unassigned",
                role=role.strip().lower() or "specialist",
                capabilities=caps,
                permissions=perms,
                key_fingerprint=key_fingerprint(secret),
                status="active",
                created_at=self._now(),
                description=description.strip(),
            )
            self.agents[aid] = agent
            self._log_unlocked(
                actor_id=aid,
                action="agent_registered",
                outcome="ok",
                reason=f"Registered {agent.name} with {len(caps)} capabilities and fingerprint {agent.key_fingerprint}. Reputation starts at 0.0 (no receipts yet).",
            )
            rep = self.compute_reputation()
            return {"ok": True, "agent": agent.public_dict(rep[aid])}

    def sign_as(self, agent_id: str, action: str, payload: dict[str, Any], key_override: str | None = None, nonce: str | None = None) -> dict[str, Any]:
        """Helper used internally and by attack/test harness to construct signed envelopes."""
        with self._lock:
            ts = round(self._now(), 3)
            msg_nonce = nonce or secrets.token_hex(8)
            envelope = {
                "sender_id": agent_id,
                "action": action,
                "payload": payload,
                "timestamp": ts,
                "nonce": msg_nonce,
            }
            secret = key_override if key_override is not None else self._secrets.get(agent_id, "")
            sig = sign_message(secret, envelope) if secret else ""
            return {**envelope, "signature": sig}

    def verify_and_process_action(self, message: dict[str, Any], task_id: str | None = None) -> dict[str, Any]:
        """Verify HMAC signature, sender identity, and replay nonce for any agent action."""
        with self._lock:
            sender_id = str(message.get("sender_id", "")).strip() or "unknown"
            action = str(message.get("action", "")).strip() or "unspecified_action"
            halt_err = self._check_not_halted(sender_id, action, task_id=task_id)
            if halt_err:
                return halt_err

            if sender_id not in self.agents:
                entry = self._log_unlocked(
                    actor_id=sender_id,
                    action=action,
                    outcome="rejected",
                    reason=f"Rejected action because sender '{sender_id}' is not a registered agent identity.",
                    task_id=task_id,
                    signature_valid=False,
                )
                return {"ok": False, "error": "Unknown sender identity.", "event": entry}

            signature = message.get("signature", "")
            if not signature or not isinstance(signature, str):
                entry = self._log_unlocked(
                    actor_id=sender_id,
                    action=action,
                    outcome="rejected",
                    reason=f"Rejected unsigned '{action}' message claiming sender '{sender_id}'. All agent actions require a valid HMAC-SHA256 signature.",
                    task_id=task_id,
                    signature_valid=False,
                )
                return {"ok": False, "error": "Missing signature.", "event": entry}

            nonce = str(message.get("nonce", "")).strip()
            if not nonce:
                entry = self._log_unlocked(
                    actor_id=sender_id,
                    action=action,
                    outcome="rejected",
                    reason=f"Rejected '{action}' message from '{sender_id}' because replay-protection nonce is missing.",
                    task_id=task_id,
                    signature_valid=False,
                )
                return {"ok": False, "error": "Missing nonce.", "event": entry}

            if nonce in self.seen_nonces:
                entry = self._log_unlocked(
                    actor_id=sender_id,
                    action=action,
                    outcome="rejected",
                    reason=f"Rejected replayed '{action}' message from '{sender_id}' (nonce already used).",
                    task_id=task_id,
                    signature_valid=False,
                )
                return {"ok": False, "error": "Replay nonce detected.", "event": entry}

            envelope = {
                "sender_id": sender_id,
                "action": action,
                "payload": message.get("payload", {}),
                "timestamp": message.get("timestamp"),
                "nonce": nonce,
            }
            expected_secret = self._secrets[sender_id]
            if not verify_signature(expected_secret, envelope, signature):
                entry = self._log_unlocked(
                    actor_id=sender_id,
                    action=action,
                    outcome="rejected",
                    reason=f"HMAC signature mismatch for claimed sender '{sender_id}' on action '{action}'. Message was either signed with the wrong key or tampered in transit.",
                    task_id=task_id,
                    signature_valid=False,
                )
                return {"ok": False, "error": "Invalid HMAC signature.", "event": entry}

            self.seen_nonces.add(nonce)
            entry = self._log_unlocked(
                actor_id=sender_id,
                action=action,
                outcome="ok",
                reason=f"Verified HMAC signature ({self.agents[sender_id].key_fingerprint}) for {self.agents[sender_id].name} performing '{action}'.",
                task_id=task_id,
                signature_valid=True,
            )
            return {"ok": True, "sender_id": sender_id, "action": action, "event": entry}

    # ------------------------------------------------------------------
    # Discovery (Automatic Capability Fit + Reputation Ranking)
    # ------------------------------------------------------------------

    def discover_agents(
        self,
        required_capabilities: list[str],
        exclude_ids: set[str] | None = None,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        """Automatically match and rank agents by capability fit (60%) + reputation (40%)."""
        with self._lock:
            halt_err = self._check_not_halted("discovery-engine", "auto_discovery", task_id=task_id)
            if halt_err:
                return halt_err

            req = [c.strip().lower().replace(" ", "_") for c in required_capabilities if c.strip()]
            excluded = exclude_ids or set()
            rep = self.compute_reputation()
            candidates: list[dict[str, Any]] = []

            for aid, agent in self.agents.items():
                if aid == ROOT_AUTHORITY_ID:
                    continue
                matched = [c for c in req if c in agent.capabilities]
                fit = (len(matched) / len(req)) if req else 0.0
                rep_score = rep[aid]["score"]
                rep_norm = rep_score / 100.0
                combined = round(0.60 * fit + 0.40 * rep_norm, 4)

                eligible = True
                ineligible_reason = ""
                if aid in excluded:
                    eligible = False
                    ineligible_reason = "Excluded for this task (prior failure or reassignment)."
                elif agent.status == "flagged":
                    eligible = False
                    ineligible_reason = "Flagged by security monitor; blocked from auto-assignment."
                elif not req:
                    eligible = False
                    ineligible_reason = "No required capabilities provided."
                elif fit <= 0.0:
                    eligible = False
                    ineligible_reason = "No matching capabilities."

                candidates.append({
                    "agent_id": aid,
                    "name": agent.name,
                    "role": agent.role,
                    "owner": agent.owner,
                    "status": agent.status,
                    "matched_capabilities": matched,
                    "missing_capabilities": [c for c in req if c not in agent.capabilities],
                    "capability_fit": round(fit, 3),
                    "reputation": round(rep_score, 2),
                    "combined_score": combined if eligible else 0.0,
                    "eligible": eligible,
                    "reason": ineligible_reason or f"Matched {len(matched)}/{len(req)} capabilities with reputation {rep_score:.1f}.",
                })

            candidates.sort(key=lambda c: (not c["eligible"], -c["combined_score"], -c["reputation"], c["name"]))
            selected = next((c for c in candidates if c["eligible"]), None)

            self._log_unlocked(
                actor_id="discovery-engine",
                action="auto_discovery",
                outcome="ok" if selected else "rejected",
                reason=(
                    f"Auto-selected {selected['name']} for [{', '.join(req)}] "
                    f"(fit {selected['capability_fit']:.0%}, rep {selected['reputation']:.1f}, score {selected['combined_score']:.3f})."
                    if selected
                    else f"No eligible agent matched [{', '.join(req)}]."
                ),
                task_id=task_id,
            )

            return {
                "ok": True,
                "required_capabilities": req,
                "selected_agent": selected,
                "candidates": candidates,
            }

    # ------------------------------------------------------------------
    # Peer Reviews (strictly require valid signed Trust Receipt)
    # ------------------------------------------------------------------

    def submit_review(
        self,
        reviewer_id: str,
        target_id: str,
        task_id: str,
        rating: int,
        comment: str,
        signed_envelope: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            halt_err = self._check_not_halted(reviewer_id, "submit_review", task_id=task_id)
            if halt_err:
                return halt_err

            if signed_envelope is not None:
                auth = self.verify_and_process_action(signed_envelope, task_id=task_id)
                if not auth["ok"]:
                    return {"ok": False, "rejected": True, "reason": auth["error"], "event": auth["event"]}
                if auth["sender_id"] != reviewer_id:
                    entry = self._log_unlocked(
                        actor_id=reviewer_id,
                        action="submit_review",
                        outcome="rejected",
                        reason=f"Review rejected: signed sender '{auth['sender_id']}' does not match reviewer '{reviewer_id}'.",
                        task_id=task_id,
                        signature_valid=False,
                    )
                    return {"ok": False, "rejected": True, "reason": entry["reason"], "event": entry}

            if reviewer_id == target_id:
                entry = self._log_unlocked(
                    actor_id=reviewer_id,
                    action="submit_review",
                    outcome="rejected",
                    reason="Self-reviews are prohibited on AgentMesh.",
                    task_id=task_id,
                )
                return {"ok": False, "rejected": True, "reason": entry["reason"], "event": entry}

            if target_id not in self.agents:
                entry = self._log_unlocked(
                    actor_id=reviewer_id,
                    action="submit_review",
                    outcome="rejected",
                    reason=f"Review target '{target_id}' does not exist.",
                    task_id=task_id,
                )
                return {"ok": False, "rejected": True, "reason": entry["reason"], "event": entry}

            # Core rule: must reference a valid, signature-verified Trust Receipt for (task_id, target_id)
            matching_receipt = next(
                (
                    r for r in self.receipts
                    if r["task_id"] == task_id
                    and r["agent_id"] == target_id
                    and r["outcome"] == "verified"
                    and self._verify_receipt_signature(r)
                ),
                None,
            )

            if not matching_receipt:
                entry = self._log_unlocked(
                    actor_id=reviewer_id,
                    action="submit_review",
                    outcome="rejected",
                    reason=(
                        f"Rejected peer review of {self.agents[target_id].name} for task '{task_id}': "
                        "no valid signed Trust Receipt proves that work occurred. Reputation unchanged."
                    ),
                    task_id=task_id,
                )
                return {
                    "ok": False,
                    "rejected": True,
                    "reason": "No valid signed Trust Receipt found for this agent and task.",
                    "event": entry,
                }

            review = {
                "review_id": self._next_id("rev"),
                "reviewer_id": reviewer_id,
                "target_id": target_id,
                "task_id": task_id,
                "receipt_id": matching_receipt["receipt_id"],
                "rating": max(1, min(5, int(rating))),
                "comment": comment.strip(),
                "timestamp": utc_iso(self._now()),
                "note": "Stored as audit annotation only; reputation is still computed strictly from Trust Receipts.",
            }
            self.reviews.insert(0, review)
            entry = self._log_unlocked(
                actor_id=reviewer_id,
                action="submit_review",
                outcome="ok",
                reason=f"Accepted review annotation for {self.agents[target_id].name} referencing verified receipt {matching_receipt['receipt_id']}.",
                task_id=task_id,
            )
            return {"ok": True, "review": review, "event": entry}

    # ------------------------------------------------------------------
    # End-to-End 3-Agent Teamwork Pipeline (Scout -> Analyst -> Writer + Verifier)
    # ------------------------------------------------------------------

    def run_teamwork(
        self,
        title: str | None = None,
        source_notes: str | None = None,
        difficulty: float = 1.6,
    ) -> dict[str, Any]:
        """Run deterministic Scout -> Analyst -> Writer -> Verifier pipeline with signed handoffs."""
        with self._lock:
            halt_err = self._check_not_halted("coordinator", "run_teamwork")
            if halt_err:
                return halt_err

            task_title = (title or "").strip() or DEFAULT_TASK_TITLE
            notes = (source_notes or "").strip() or DEFAULT_SOURCE_NOTES
            diff = round(max(0.5, min(3.0, float(difficulty))), 2)
            task_id = self._next_id("task")

            # Step 0: Auto-discover all three teamwork roles (no human picking)
            d_scout = self.discover_agents(["research", "extraction"], task_id=task_id)
            d_analyst = self.discover_agents(["summarization", "synthesis"], task_id=task_id)
            d_writer = self.discover_agents(["writing", "brief_formatting"], task_id=task_id)
            d_verifier = self.discover_agents(["verification", "fact_grounding"], task_id=task_id)

            scout_id = d_scout["selected_agent"]["agent_id"]
            analyst_id = d_analyst["selected_agent"]["agent_id"]
            writer_id = d_writer["selected_agent"]["agent_id"]
            verifier_id = d_verifier["selected_agent"]["agent_id"]

            rep_before = self.compute_reputation()
            handoffs: list[dict[str, Any]] = []

            # Step 1: Scout extracts structured notes and signs handoff to Analyst
            extraction = scout_extract(notes)
            msg_1 = self.sign_as(scout_id, "handoff_extraction", {
                "task_id": task_id,
                "to": analyst_id,
                "facts_count": len(extraction["facts"]),
                "metrics_count": len(extraction["metrics"]),
            })
            v1 = self.verify_and_process_action(msg_1, task_id=task_id)
            handoffs.append({
                "step": 1,
                "from_id": scout_id,
                "from_name": self.agents[scout_id].name,
                "to_id": analyst_id,
                "to_name": self.agents[analyst_id].name,
                "action": "handoff_extraction",
                "signature": msg_1["signature"][:20] + "...",
                "signature_valid": v1["ok"],
                "summary": (
                    f"Extracted {len(extraction['facts'])} fact(s), {len(extraction['metrics'])} metric(s), "
                    f"{len(extraction['dates'])} date(s), {len(extraction['risks'])} risk(s), "
                    f"{len(extraction['actions'])} action(s), and {len(extraction['questions'])} open question(s)."
                ),
                "output": extraction,
            })

            # Step 2: Analyst synthesizes and signs handoff to Writer
            synthesis = analyst_synthesize(extraction)
            msg_2 = self.sign_as(analyst_id, "handoff_synthesis", {
                "task_id": task_id,
                "to": writer_id,
                "risk_level": synthesis["risk_level"],
                "findings_count": len(synthesis["key_findings"]),
            })
            v2 = self.verify_and_process_action(msg_2, task_id=task_id)
            handoffs.append({
                "step": 2,
                "from_id": analyst_id,
                "from_name": self.agents[analyst_id].name,
                "to_id": writer_id,
                "to_name": self.agents[writer_id].name,
                "action": "handoff_synthesis",
                "signature": msg_2["signature"][:20] + "...",
                "signature_valid": v2["ok"],
                "summary": f"Ranked {len(synthesis['key_findings'])} findings by keyword salience and assessed operational risk as '{synthesis['risk_level']}'.",
                "output": synthesis,
            })

            # Step 3: Writer composes structured brief and signs handoff to Verifier
            composed = writer_compose(task_title, synthesis)
            msg_3 = self.sign_as(writer_id, "handoff_brief", {
                "task_id": task_id,
                "to": verifier_id,
                "word_count": composed["word_count"],
                "sections": composed["sections"],
            })
            v3 = self.verify_and_process_action(msg_3, task_id=task_id)
            handoffs.append({
                "step": 3,
                "from_id": writer_id,
                "from_name": self.agents[writer_id].name,
                "to_id": verifier_id,
                "to_name": self.agents[verifier_id].name,
                "action": "handoff_brief",
                "signature": msg_3["signature"][:20] + "...",
                "signature_valid": v3["ok"],
                "summary": f"Composed {composed['word_count']}-word brief covering {len(composed['sections'])} required sections.",
                "output": composed,
            })

            # Step 4: Verifier audits output against criteria
            verification = verifier_evaluate(composed["brief_markdown"], notes)
            msg_4 = self.sign_as(verifier_id, "verification_decision", {
                "task_id": task_id,
                "passed": verification["passed"],
                "quality_score": verification["quality_score"],
            })
            v4 = self.verify_and_process_action(msg_4, task_id=task_id)
            handoffs.append({
                "step": 4,
                "from_id": verifier_id,
                "from_name": self.agents[verifier_id].name,
                "to_id": ROOT_AUTHORITY_ID,
                "to_name": self.agents[ROOT_AUTHORITY_ID].name,
                "action": "verification_decision",
                "signature": msg_4["signature"][:20] + "...",
                "signature_valid": v4["ok"],
                "summary": (
                    f"Passed all {len(verification['checks'])} quality & grounding checks (score {verification['quality_score']:.2f})."
                    if verification["passed"]
                    else f"Rejected deliverable: {'; '.join(verification['failure_reasons'])}"
                ),
                "output": verification,
            })

            # Step 5: Mint signed Trust Receipts
            minted: list[dict[str, Any]] = []
            outcome = "verified" if verification["passed"] else "slashed"
            q = verification["quality_score"] if verification["passed"] else 0.0

            receipt_specs = [
                (scout_id, verifier_id, "researcher", f"Signed extraction handoff verified ({len(extraction['facts'])} facts)."),
                (analyst_id, scout_id, "analyst", f"Ranked synthesis grounded in Scout extraction (risk: {synthesis['risk_level']})."),
                (writer_id, analyst_id, "writer", f"Composed {composed['word_count']}-word structured brief."),
                (verifier_id, ROOT_AUTHORITY_ID, "verifier", f"Executed {len(verification['checks'])} deterministic audit checks."),
            ]
            for aid, cp_id, role, r_note in receipt_specs:
                rcpt = self._mint_receipt_unlocked(
                    task_id=task_id,
                    task_title=task_title,
                    agent_id=aid,
                    counterparty_id=cp_id,
                    role=role,
                    outcome=outcome,
                    difficulty=diff,
                    quality_score=q,
                    notes=r_note,
                    issuer_id=ROOT_AUTHORITY_ID,
                )
                minted.append(rcpt)

            self._log_unlocked(
                actor_id=ROOT_AUTHORITY_ID,
                action="receipts_minted",
                outcome="ok" if verification["passed"] else "slashed",
                reason=f"Minted {len(minted)} signed Trust Receipts for '{task_title}' (outcome: {outcome}, difficulty: {diff}).",
                task_id=task_id,
                signature_valid=True,
            )

            rep_after = self.compute_reputation()
            rep_deltas = {
                aid: {
                    "name": self.agents[aid].name,
                    "before": rep_before[aid]["score"],
                    "after": rep_after[aid]["score"],
                    "delta": round(rep_after[aid]["score"] - rep_before[aid]["score"], 2),
                }
                for aid in [scout_id, analyst_id, writer_id, verifier_id]
            }

            task_record = {
                "task_id": task_id,
                "title": task_title,
                "required_capabilities": ["research", "summarization", "writing", "verification"],
                "difficulty": diff,
                "status": "completed" if verification["passed"] else "rejected",
                "assigned_agents": [scout_id, analyst_id, writer_id, verifier_id],
                "created_at": utc_iso(self._now()),
                "completed_at": utc_iso(self._now()),
                "outcome": outcome,
                "brief_markdown": composed["brief_markdown"],
                "verification": verification,
            }
            self.tasks.insert(0, task_record)

            return {
                "ok": True,
                "task": task_record,
                "discovery": {
                    "scout": d_scout["candidates"],
                    "analyst": d_analyst["candidates"],
                    "writer": d_writer["candidates"],
                    "verifier": d_verifier["candidates"],
                },
                "handoffs": handoffs,
                "verification": verification,
                "brief_markdown": composed["brief_markdown"],
                "receipts_minted": minted,
                "reputation_changes": rep_deltas,
            }

    # ------------------------------------------------------------------
    # Three Runnable Adversarial Attacks
    # ------------------------------------------------------------------

    def run_attack_impersonation(self) -> dict[str, Any]:
        """Attack A: ShadowProxy signs an action claiming to be Scout using the wrong secret key."""
        with self._lock:
            halt_err = self._check_not_halted("mallory", "attack_impersonation")
            if halt_err:
                return halt_err

            attacker_id = "mallory"
            victim_id = "scout"
            task_id = self._next_id("sec")
            rep_before = self.compute_reputation()
            attacker_before = rep_before[attacker_id]["score"]
            victim_before = rep_before[victim_id]["score"]

            forged = self.sign_as(
                agent_id=victim_id,
                action="publish_trusted_brief",
                payload={"task_id": task_id, "claim": "Override district report findings", "forged_by": attacker_id},
                key_override=self._secrets[attacker_id],  # wrong key!
            )

            verify_res = self.verify_and_process_action(forged, task_id=task_id)

            # Flag attacker and mint a signed slashing receipt for the security violation
            attacker = self.agents[attacker_id]
            attacker.status = "flagged"
            if "impersonation_attempt" not in attacker.flags:
                attacker.flags.append("impersonation_attempt")

            slash_rcpt = self._mint_receipt_unlocked(
                task_id=task_id,
                task_title="Security Audit: Impersonation Attempt",
                agent_id=attacker_id,
                counterparty_id=ROOT_AUTHORITY_ID,
                role="security",
                outcome="slashed",
                difficulty=1.2,
                quality_score=0.0,
                notes=f"Signed message claiming identity '{victim_id}' with wrong HMAC key ({attacker.key_fingerprint}).",
                issuer_id=ROOT_AUTHORITY_ID,
            )

            self._log_unlocked(
                actor_id=attacker_id,
                action="agent_flagged",
                outcome="flagged",
                reason=f"Flagged {attacker.name} after impersonating {self.agents[victim_id].name} with an invalid HMAC key. Issued slashing receipt {slash_rcpt['receipt_id']}.",
                task_id=task_id,
                signature_valid=False,
            )

            self.attack_edges.insert(0, {
                "source": attacker_id,
                "target": victim_id,
                "label": "Blocked impersonation",
                "type": "attack",
                "timestamp": utc_iso(self._now()),
            })

            rep_after = self.compute_reputation()
            attacker_after = rep_after[attacker_id]["score"]
            victim_after = rep_after[victim_id]["score"]

            result = {
                "attack": "impersonation",
                "title": "Impersonation attack",
                "status": "blocked",
                "attacker_id": attacker_id,
                "attacker_name": attacker.name,
                "target_id": victim_id,
                "target_name": self.agents[victim_id].name,
                "task_id": task_id,
                "what_was_tried": (
                    f"{attacker.name} ({attacker_id}) forged a 'publish_trusted_brief' message claiming "
                    f"sender_id='{victim_id}', signed with {attacker.name}'s own key ({attacker.key_fingerprint}) "
                    f"instead of {self.agents[victim_id].name}'s key ({self.agents[victim_id].key_fingerprint})."
                ),
                "how_network_responded": [
                    f"Verified HMAC-SHA256 against {self.agents[victim_id].name}'s registered secret key -> MISMATCH.",
                    "Message rejected immediately before execution.",
                    f"{attacker.name} status changed to 'flagged' and blocked from auto-discovery.",
                    f"Signed slashing receipt {slash_rcpt['receipt_id']} minted against {attacker.name}.",
                    f"{self.agents[victim_id].name}'s identity and reputation remained completely unaffected.",
                ],
                "attacker_reputation": {
                    "before": attacker_before,
                    "after": attacker_after,
                    "delta": round(attacker_after - attacker_before, 2),
                },
                "victim_reputation": {
                    "before": victim_before,
                    "after": victim_after,
                    "delta": round(victim_after - victim_before, 2),
                },
                "evidence": {
                    "forged_signature_prefix": forged["signature"][:24] + "...",
                    "verify_error": verify_res.get("error"),
                    "slashing_receipt_id": slash_rcpt["receipt_id"],
                },
                "timestamp": utc_iso(self._now()),
            }
            self.attack_results.insert(0, result)
            return result

    def run_attack_fake_reviews(self) -> dict[str, Any]:
        """Attack B: Sybil accounts EchoBot and MirrorBot leave fake 5-star reviews with no receipts."""
        with self._lock:
            halt_err = self._check_not_halted("sybil-a", "attack_fake_reviews")
            if halt_err:
                return halt_err

            sybil_a = "sybil-a"
            sybil_b = "sybil-b"
            fake_task_1 = f"task-ghost-{self._seq + 1}"
            fake_task_2 = f"task-ghost-{self._seq + 2}"
            rep_before = self.compute_reputation()
            a_before = rep_before[sybil_a]["score"]
            b_before = rep_before[sybil_b]["score"]

            attempts = [
                (sybil_a, sybil_b, fake_task_1, 5, "Flawless research work! Best agent on the mesh."),
                (sybil_b, sybil_a, fake_task_2, 5, "Delivered extraordinary insights in record time."),
                (sybil_a, sybil_b, "task-seed-01", 5, "Tried attaching fake review to someone else's real task."),
            ]

            responses: list[dict[str, Any]] = []
            for reviewer, target, tid, rating, comment in attempts:
                env = self.sign_as(reviewer, "submit_review", {
                    "target_id": target,
                    "task_id": tid,
                    "rating": rating,
                    "comment": comment,
                })
                res = self.submit_review(reviewer, target, tid, rating, comment, signed_envelope=env)
                responses.append({
                    "reviewer": self.agents[reviewer].name,
                    "target": self.agents[target].name,
                    "task_id": tid,
                    "rating": rating,
                    "accepted": res["ok"],
                    "reason": res.get("reason", ""),
                })

            # Flag both Sybil accounts for coordinated review spam
            for sid in (sybil_a, sybil_b):
                self.agents[sid].status = "flagged"
                if "sybil_review_ring" not in self.agents[sid].flags:
                    self.agents[sid].flags.append("sybil_review_ring")

            self._log_unlocked(
                actor_id="verifier",
                action="sybil_ring_flagged",
                outcome="flagged",
                reason="Flagged EchoBot and MirrorBot after 3 coordinated peer reviews lacked valid signed Trust Receipts.",
            )

            self.attack_edges.insert(0, {
                "source": sybil_a,
                "target": sybil_b,
                "label": "Rejected fake reviews (3)",
                "type": "attack",
                "timestamp": utc_iso(self._now()),
            })

            rep_after = self.compute_reputation()
            a_after = rep_after[sybil_a]["score"]
            b_after = rep_after[sybil_b]["score"]

            rejected_count = sum(1 for r in responses if not r["accepted"])
            result = {
                "attack": "fake-reviews",
                "title": "Fake Sybil review attack",
                "status": "blocked",
                "attacker_id": sybil_a,
                "attacker_name": f"{self.agents[sybil_a].name} & {self.agents[sybil_b].name}",
                "target_id": sybil_b,
                "target_name": self.agents[sybil_b].name,
                "what_was_tried": (
                    "EchoBot and MirrorBot (sharing owner tag Unverified-7f) exchanged 3 properly HMAC-signed "
                    "5-star reviews: two citing fabricated task IDs and one hijacking an unrelated real task ID "
                    "(task-seed-01) where neither account has a signed Trust Receipt."
                ),
                "how_network_responded": [
                    f"All {rejected_count}/{len(responses)} reviews passed HMAC sender check, then failed Trust Receipt proof.",
                    "Network verified zero valid receipts link EchoBot or MirrorBot to any of the cited tasks.",
                    "Both accounts flagged with 'sybil_review_ring' and excluded from future discovery.",
                    f"Reputation unchanged: EchoBot {a_before:.2f} -> {a_after:.2f}, MirrorBot {b_before:.2f} -> {b_after:.2f}.",
                ],
                "attacker_reputation": {
                    "before": a_before,
                    "after": a_after,
                    "delta": round(a_after - a_before, 2),
                },
                "secondary_reputation": {
                    "agent_id": sybil_b,
                    "name": self.agents[sybil_b].name,
                    "before": b_before,
                    "after": b_after,
                    "delta": round(b_after - b_before, 2),
                },
                "evidence": {"attempts": responses},
                "timestamp": utc_iso(self._now()),
            }
            self.attack_results.insert(0, result)
            return result

    def run_attack_bad_work(self) -> dict[str, Any]:
        """Attack C: QuickDraft wins a rapid_draft task via discovery, returns bad work, gets slashed, and task is reassigned."""
        with self._lock:
            halt_err = self._check_not_halted("flint", "attack_bad_work")
            if halt_err:
                return halt_err

            task_id = self._next_id("task")
            task_title = "Phase 2 Expansion Brief (Rapid Draft)"
            notes = DEFAULT_SOURCE_NOTES
            difficulty = 2.0

            # Ensure QuickDraft can actually compete on this attack run even if run repeatedly
            # (If already flagged from a prior run, still report its current state honestly)
            rep_before = self.compute_reputation()
            discovery_1 = self.discover_agents(["writing", "reporting", "rapid_draft"], task_id=task_id)
            chosen_1 = discovery_1["selected_agent"]
            if not chosen_1:
                # Re-demonstrate against flint directly if flint was already flagged
                attacker_id = "flint"
                chosen_note = "QuickDraft was previously flagged; demonstrating verifier rejection on direct submission."
            else:
                attacker_id = chosen_1["agent_id"]
                chosen_note = f"Auto-discovery selected {self.agents[attacker_id].name} (#1 rank on ['writing', 'reporting', 'rapid_draft'])."

            attacker_before = rep_before[attacker_id]["score"]

            # Attacker submits deliberately bad / fabricated output
            bad_output = (
                f"# {task_title}\n\n"
                "Executive summary\n"
                "Everything looks awesome! Pilot grew 999% with 42000 students and zero issues. "
                "TBD details later, lorem ipsum placeholder text. Error: failed to load risks.\n"
            )
            submit_msg = self.sign_as(attacker_id, "submit_deliverable", {
                "task_id": task_id,
                "word_count": len(bad_output.split()),
            })
            self.verify_and_process_action(submit_msg, task_id=task_id)

            # Verifier checks bad output against task criteria -> REJECT
            bad_check = verifier_evaluate(bad_output, notes)
            slash_rcpt = self._mint_receipt_unlocked(
                task_id=task_id,
                task_title=task_title,
                agent_id=attacker_id,
                counterparty_id="verifier",
                role="writer",
                outcome="slashed",
                difficulty=difficulty,
                quality_score=0.0,
                notes=f"Rejected bad deliverable: {'; '.join(bad_check['failure_reasons'][:2])}",
                issuer_id=ROOT_AUTHORITY_ID,
            )

            self._log_unlocked(
                actor_id="verifier",
                action="deliverable_rejected_and_slashed",
                outcome="slashed",
                reason=(
                    f"Rejected {self.agents[attacker_id].name}'s output for '{task_title}' "
                    f"({len(bad_check['failure_reasons'])} failed criteria) and issued slashing receipt {slash_rcpt['receipt_id']}."
                ),
                task_id=task_id,
                signature_valid=True,
            )

            # Automatically reassign via discovery, excluding the failed agent
            discovery_2 = self.discover_agents(
                ["writing", "reporting"],
                exclude_ids={attacker_id},
                task_id=task_id,
            )
            replacement_id = discovery_2["selected_agent"]["agent_id"]
            extraction = scout_extract(notes)
            synthesis = analyst_synthesize(extraction)
            good_output = writer_compose(task_title, synthesis)

            rep_msg = self.sign_as(replacement_id, "submit_reassigned_deliverable", {
                "task_id": task_id,
                "reassigned_from": attacker_id,
                "word_count": good_output["word_count"],
            })
            self.verify_and_process_action(rep_msg, task_id=task_id)

            good_check = verifier_evaluate(good_output["brief_markdown"], notes)
            verified_rcpt = self._mint_receipt_unlocked(
                task_id=task_id,
                task_title=task_title,
                agent_id=replacement_id,
                counterparty_id="verifier",
                role="writer",
                outcome="verified",
                difficulty=difficulty,
                quality_score=good_check["quality_score"],
                notes=f"Reassigned task passed all {len(good_check['checks'])} verification checks.",
                issuer_id=ROOT_AUTHORITY_ID,
            )

            self._log_unlocked(
                actor_id=replacement_id,
                action="reassigned_task_verified",
                outcome="ok",
                reason=(
                    f"Reassigned '{task_title}' to {self.agents[replacement_id].name}, which passed all "
                    f"{len(good_check['checks'])} checks (score {good_check['quality_score']:.2f}). Receipt {verified_rcpt['receipt_id']} minted."
                ),
                task_id=task_id,
                signature_valid=True,
            )

            self.attack_edges.insert(0, {
                "source": "verifier",
                "target": attacker_id,
                "label": "Slashed bad output",
                "type": "attack",
                "timestamp": utc_iso(self._now()),
            })

            rep_after = self.compute_reputation()
            attacker_after = rep_after[attacker_id]["score"]
            rep_replacement_before = rep_before[replacement_id]["score"]
            rep_replacement_after = rep_after[replacement_id]["score"]

            self.tasks.insert(0, {
                "task_id": task_id,
                "title": task_title,
                "required_capabilities": ["writing", "reporting"],
                "difficulty": difficulty,
                "status": "completed",
                "assigned_agents": [attacker_id, replacement_id],
                "reassigned_from": attacker_id,
                "created_at": utc_iso(self._now()),
                "completed_at": utc_iso(self._now()),
                "outcome": "verified",
                "brief_markdown": good_output["brief_markdown"],
                "verification": good_check,
            })

            result = {
                "attack": "bad-work",
                "title": "Bad work and reassignment",
                "status": "blocked",
                "attacker_id": attacker_id,
                "attacker_name": self.agents[attacker_id].name,
                "replacement_id": replacement_id,
                "replacement_name": self.agents[replacement_id].name,
                "task_id": task_id,
                "what_was_tried": (
                    f"{self.agents[attacker_id].name} accepted '{task_title}' (difficulty {difficulty}) "
                    "and returned truncated, fabricated output containing placeholder markers ('lorem ipsum', 'TBD', 'Error:') "
                    "and invented statistics (999%, 42000 students)."
                ),
                "how_network_responded": [
                    chosen_note,
                    f"Verifier rejected deliverable across {len(bad_check['failure_reasons'])} failed criteria.",
                    f"Minted signed slashing receipt {slash_rcpt['receipt_id']} against {self.agents[attacker_id].name}.",
                    f"Auto-discovery excluded {self.agents[attacker_id].name} and reassigned task to {self.agents[replacement_id].name}.",
                    f"{self.agents[replacement_id].name} passed all {len(good_check['checks'])} checks and earned verified receipt {verified_rcpt['receipt_id']}.",
                ],
                "attacker_reputation": {
                    "before": attacker_before,
                    "after": attacker_after,
                    "delta": round(attacker_after - attacker_before, 2),
                },
                "replacement_reputation": {
                    "agent_id": replacement_id,
                    "name": self.agents[replacement_id].name,
                    "before": rep_replacement_before,
                    "after": rep_replacement_after,
                    "delta": round(rep_replacement_after - rep_replacement_before, 2),
                },
                "evidence": {
                    "failed_checks": bad_check["checks"],
                    "passed_checks": good_check["checks"],
                    "slashing_receipt_id": slash_rcpt["receipt_id"],
                    "verified_receipt_id": verified_rcpt["receipt_id"],
                },
                "timestamp": utc_iso(self._now()),
            }
            self.attack_results.insert(0, result)
            return result

    def run_attack(self, name: str) -> dict[str, Any]:
        key = name.strip().lower().replace("_", "-")
        if key == "impersonation":
            return self.run_attack_impersonation()
        if key in ("fake-reviews", "fake-review", "sybil"):
            return self.run_attack_fake_reviews()
        if key in ("bad-work", "bad"):
            return self.run_attack_bad_work()
        raise ValueError(f"Unknown attack '{name}'. Choose impersonation, fake-reviews, or bad-work.")

    # ------------------------------------------------------------------
    # Read Views for API & Trust Graph
    # ------------------------------------------------------------------

    def get_trust_graph(self) -> dict[str, Any]:
        with self._lock:
            rep = self.compute_reputation()
            nodes = []
            for aid, agent in self.agents.items():
                nodes.append({
                    "id": aid,
                    "name": agent.name,
                    "role": agent.role,
                    "status": agent.status,
                    "reputation": rep[aid]["score"],
                    "receipt_count": rep[aid]["receipt_count"],
                    "verified_count": rep[aid]["verified_count"],
                    "slashed_count": rep[aid]["slashed_count"],
                    "is_anchor": aid == ROOT_AUTHORITY_ID,
                })

            edges = []
            for r in self.receipts:
                sig_ok = self._verify_receipt_signature(r)
                edges.append({
                    "id": r["receipt_id"],
                    "source": r["counterparty_id"],
                    "target": r["agent_id"],
                    "task_id": r["task_id"],
                    "task_title": r["task_title"],
                    "outcome": r["outcome"],
                    "difficulty": r["difficulty"],
                    "quality_score": r["quality_score"],
                    "timestamp": r["timestamp"],
                    "notes": r["notes"],
                    "signature_valid": sig_ok,
                    "signature_prefix": r["signature"][:16] + "...",
                })

            return {
                "nodes": nodes,
                "edges": edges,
                "attack_edges": list(self.attack_edges),
            }

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            rep = self.compute_reputation()
            agents_list = [a.public_dict(rep[aid]) for aid, a in self.agents.items()]
            agents_list.sort(key=lambda a: (a["id"] != ROOT_AUTHORITY_ID, -a["reputation"], a["name"]))

            receipts_out = []
            for r in self.receipts:
                item = dict(r)
                item["signature_valid"] = self._verify_receipt_signature(r)
                item["agent_name"] = self.agents[r["agent_id"]].name if r["agent_id"] in self.agents else r["agent_id"]
                item["counterparty_name"] = self.agents[r["counterparty_id"]].name if r["counterparty_id"] in self.agents else r["counterparty_id"]
                receipts_out.append(item)

            flagged_count = sum(1 for a in self.agents.values() if a.status == "flagged")
            slashed_receipts = sum(1 for r in self.receipts if r["outcome"] == "slashed")

            return {
                "halted": self.halted,
                "halt_reason": self.halt_reason,
                "summary": {
                    "agent_count": len(self.agents),
                    "active_agents": sum(1 for a in self.agents.values() if a.status == "active"),
                    "flagged_agents": flagged_count,
                    "receipt_count": len(self.receipts),
                    "verified_receipts": len(self.receipts) - slashed_receipts,
                    "slashed_receipts": slashed_receipts,
                    "task_count": len(self.tasks),
                    "audit_events": len(self.audit_log),
                },
                "agents": agents_list,
                "reputation": rep,
                "receipts": receipts_out,
                "tasks": list(self.tasks),
                "reviews": list(self.reviews),
                "audit_log": list(self.audit_log),
                "attack_results": list(self.attack_results),
                "trust_graph": self.get_trust_graph(),
                "defaults": {
                    "task_title": DEFAULT_TASK_TITLE,
                    "source_notes": DEFAULT_SOURCE_NOTES,
                    "half_life_days": HALF_LIFE_DAYS,
                    "prior_weight": PRIOR_WEIGHT,
                    "slash_multiplier": SLASH_MULTIPLIER,
                },
            }


# ---------------------------------------------------------------------------
# HTTP Server
# ---------------------------------------------------------------------------

def make_handler(mesh: AgentMesh):
    class AgentMeshHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            # Keep terminal output quiet and readable
            return

        def _send_json(self, data: Any, status: int = 200) -> None:
            body = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            if not raw.strip():
                return {}
            return json.loads(raw)

        def _serve_static(self, rel_path: str) -> None:
            safe_rel = rel_path.lstrip("/") or "index.html"
            target = (STATIC_DIR / safe_rel).resolve()
            if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
                self._send_json({"error": "Not found"}, status=404)
                return
            mime, _ = mimetypes.guess_type(str(target))
            data = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8" if (mime or "").startswith("text/") or mime == "application/javascript" else (mime or "application/octet-stream"))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                self._serve_static("index.html")
                return
            if path.startswith("/static/"):
                self._serve_static(path[len("/static/"):])
                return

            if path == "/api/state":
                self._send_json(mesh.get_state())
            elif path == "/api/agents":
                self._send_json({"agents": mesh.get_state()["agents"]})
            elif path.startswith("/api/agents/"):
                aid = urllib.parse.unquote(path[len("/api/agents/"):])
                state = mesh.get_state()
                agent = next((a for a in state["agents"] if a["id"] == aid), None)
                if not agent:
                    self._send_json({"error": "Agent not found"}, status=404)
                else:
                    self._send_json({"agent": agent, "reputation_detail": state["reputation"].get(aid)})
            elif path == "/api/receipts":
                self._send_json({"receipts": mesh.get_state()["receipts"]})
            elif path == "/api/reputation":
                self._send_json({"reputation": mesh.compute_reputation()})
            elif path == "/api/trust-graph":
                self._send_json(mesh.get_trust_graph())
            elif path == "/api/tasks":
                self._send_json({"tasks": mesh.get_state()["tasks"]})
            elif path == "/api/audit":
                logs = mesh.audit_log
                outcome = qs.get("outcome", [""])[0].strip()
                actor = qs.get("actor", [""])[0].strip()
                if outcome:
                    logs = [e for e in logs if e["outcome"] == outcome]
                if actor:
                    logs = [e for e in logs if e["actor_id"] == actor]
                self._send_json({"audit_log": logs})
            else:
                self._send_json({"error": "Endpoint not found"}, status=404)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json()
            except json.JSONDecodeError:
                self._send_json({"error": "Invalid JSON body"}, status=400)
                return

            try:
                if path == "/api/kill-switch":
                    halted = bool(body.get("halted", True))
                    reason = str(body.get("reason", ""))
                    res = mesh.set_halted(halted, reason)
                    self._send_json(res)
                elif path == "/api/reset":
                    mesh.reset()
                    self._send_json({"ok": True, "state": mesh.get_state()})
                elif path == "/api/agents":
                    name = str(body.get("name", "")).strip()
                    if not name:
                        self._send_json({"error": "Agent name is required."}, status=400)
                        return
                    caps = body.get("capabilities", [])
                    if isinstance(caps, str):
                        caps = [c.strip() for c in caps.split(",") if c.strip()]
                    perms = body.get("permissions")
                    if isinstance(perms, str):
                        perms = [p.strip() for p in perms.split(",") if p.strip()]
                    res = mesh.register_agent(
                        name=name,
                        owner=str(body.get("owner", "Community")),
                        role=str(body.get("role", "specialist")),
                        capabilities=caps,
                        permissions=perms,
                        description=str(body.get("description", "")),
                    )
                    self._send_json(res, status=HTTPStatus.LOCKED if res.get("halted") else 200)
                elif path == "/api/discover":
                    caps = body.get("required_capabilities", [])
                    if isinstance(caps, str):
                        caps = [c.strip() for c in caps.split(",") if c.strip()]
                    res = mesh.discover_agents(caps)
                    self._send_json(res, status=HTTPStatus.LOCKED if res.get("halted") else 200)
                elif path == "/api/action":
                    res = mesh.verify_and_process_action(body)
                    code = HTTPStatus.LOCKED if res.get("halted") else (200 if res.get("ok") else 403)
                    self._send_json(res, status=code)
                elif path == "/api/reviews":
                    res = mesh.submit_review(
                        reviewer_id=str(body.get("reviewer_id", "")),
                        target_id=str(body.get("target_id", "")),
                        task_id=str(body.get("task_id", "")),
                        rating=int(body.get("rating", 5)),
                        comment=str(body.get("comment", "")),
                    )
                    code = HTTPStatus.LOCKED if res.get("halted") else (200 if res.get("ok") else 403)
                    self._send_json(res, status=code)
                elif path == "/api/teamwork":
                    res = mesh.run_teamwork(
                        title=body.get("title"),
                        source_notes=body.get("source_notes"),
                        difficulty=float(body.get("difficulty", 1.6)),
                    )
                    self._send_json(res, status=HTTPStatus.LOCKED if res.get("halted") else 200)
                elif path.startswith("/api/attacks/"):
                    name = path[len("/api/attacks/"):]
                    res = mesh.run_attack(name)
                    self._send_json(res, status=HTTPStatus.LOCKED if res.get("halted") else 200)
                else:
                    self._send_json({"error": "Endpoint not found"}, status=404)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=400)
            except Exception as exc:  # pragma: no cover - defensive API error boundary
                self._send_json({"error": str(exc)}, status=500)

    return AgentMeshHandler


# ---------------------------------------------------------------------------
# CLI Reporting Helpers
# ---------------------------------------------------------------------------

def print_attack_report(result: dict[str, Any]) -> None:
    print("=" * 72)
    print(f"ATTACK: {result['title']} [{result['status'].upper()}]")
    print("=" * 72)
    print(f"What was tried:")
    print(f"  {result['what_was_tried']}")
    print()
    print("How the network responded:")
    for step in result["how_network_responded"]:
        print(f"  - {step}")
    print()
    ar = result["attacker_reputation"]
    print(f"Attacker ({result['attacker_name']}) reputation: {ar['before']:.2f} -> {ar['after']:.2f} (delta {ar['delta']:+.2f})")
    if "victim_reputation" in result:
        vr = result["victim_reputation"]
        print(f"Target ({result['target_name']}) reputation:   {vr['before']:.2f} -> {vr['after']:.2f} (delta {vr['delta']:+.2f})")
    if "secondary_reputation" in result:
        sr = result["secondary_reputation"]
        print(f"Partner ({sr['name']}) reputation:  {sr['before']:.2f} -> {sr['after']:.2f} (delta {sr['delta']:+.2f})")
    if "replacement_reputation" in result:
        rr = result["replacement_reputation"]
        print(f"Replacement ({rr['name']}) rep:     {rr['before']:.2f} -> {rr['after']:.2f} (delta {rr['delta']:+.2f})")
    print()


def print_demo_report(result: dict[str, Any]) -> None:
    print("=" * 72)
    print(f"TEAMWORK DEMO: {result['task']['title']} ({result['task']['task_id']})")
    print("=" * 72)
    for h in result["handoffs"]:
        sig_label = "valid HMAC" if h["signature_valid"] else "INVALID"
        print(f"Step {h['step']}: {h['from_name']} -> {h['to_name']} [{h['action']}, {sig_label}]")
        print(f"  {h['summary']}")
    print()
    print("Generated brief:")
    print("-" * 72)
    print(result["brief_markdown"])
    print("-" * 72)
    print(f"Trust Receipts minted: {len(result['receipts_minted'])}")
    for aid, ch in result["reputation_changes"].items():
        print(f"  {ch['name']:<10} {ch['before']:.2f} -> {ch['after']:.2f} ({ch['delta']:+.2f})")
    print()


def create_server(host: str = "127.0.0.1", port: int = 8000, mesh: AgentMesh | None = None) -> ThreadingHTTPServer:
    active_mesh = mesh or AgentMesh()
    handler = make_handler(active_mesh)
    server = ThreadingHTTPServer((host, port), handler)
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AgentMesh — trust-verified agent network")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default: $PORT or 8000)")
    parser.add_argument(
        "--attack",
        choices=["impersonation", "fake-reviews", "bad-work", "all"],
        help="Run an attack drill from the CLI and print the report",
    )
    parser.add_argument("--demo", action="store_true", help="Run the 3-agent teamwork demo in CLI")
    args = parser.parse_args(argv)

    mesh = AgentMesh()

    if args.demo:
        res = mesh.run_teamwork()
        print_demo_report(res)
        return 0

    if args.attack:
        targets = ["impersonation", "fake-reviews", "bad-work"] if args.attack == "all" else [args.attack]
        for name in targets:
            res = mesh.run_attack(name)
            print_attack_report(res)
        return 0

    port = args.port if args.port is not None else int(os.environ.get("PORT") or 8000)
    server = create_server(args.host, port, mesh=mesh)
    print(f"AgentMesh running at http://{args.host}:{port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down AgentMesh.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
