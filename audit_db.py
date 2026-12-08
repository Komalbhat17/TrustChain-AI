"""
audit_db.py
-----------
SQLite persistence layer for TrustChain AI.
Stores machine-readable JSON audit records, incident summaries, outcome feedback,
and computes honest self-auditing performance metrics without silently altering rules.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_DB_PATH = str(Path(__file__).resolve().parent / "trustchain_audit.db")

OUTCOME_OPTIONS = [
    "Confirmed security incident",
    "False alarm",
    "Unresolved",
    "Other / manually reviewed",
]


class AuditDatabaseError(Exception):
    """Raised when an unrecoverable SQLite persistence error occurs."""


def _connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: str = DEFAULT_DB_PATH) -> None:
    """Initialize SQLite tables for incidents and outcome feedback if they do not exist."""
    try:
        with _connect(db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    risk_category TEXT NOT NULL,
                    evidence_confidence REAL NOT NULL,
                    final_decision TEXT NOT NULL,
                    conflicts_count INTEGER NOT NULL DEFAULT 0,
                    triggered_policies_count INTEGER NOT NULL DEFAULT 0,
                    explanation_mode TEXT NOT NULL DEFAULT 'rule_based_fallback',
                    is_sample INTEGER NOT NULL DEFAULT 0,
                    audit_json TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS feedback (
                    feedback_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    original_decision TEXT NOT NULL,
                    actual_outcome TEXT NOT NULL,
                    is_correct INTEGER,
                    error_classification TEXT NOT NULL,
                    notes TEXT DEFAULT '',
                    feedback_timestamp TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents (incident_id) ON DELETE CASCADE
                );
                """
            )
            conn.commit()
    except sqlite3.Error as exc:
        raise AuditDatabaseError(f"Failed to initialize SQLite database: {exc}") from exc


def build_machine_readable_audit_record(
    assessment: Dict[str, Any],
    explanation_result: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Construct the canonical JSON audit record preserving the exact evidence,
    sources, reliability, conflicts, policies, decision, and explanation used.
    """
    ea = assessment["evidence_analysis"]
    ra = assessment["risk_assessment"]
    ca = assessment["confidence_assessment"]
    pe = assessment["policy_evaluation"]

    return {
        "schema_version": "1.0",
        "incident_id": assessment["incident_id"],
        "timestamp": assessment["evaluated_at"],
        "is_sample": bool(assessment.get("is_sample", False)),
        "incident_details": assessment["incident_details"],
        "evidence_records": ea["all_records"],
        "evidence_sources": ea["sources_summary"],
        "source_reliability": {
            "average_reliability": ea["avg_source_reliability"],
            "low_reliability_sources": ea["low_reliability_sources"],
        },
        "detected_conflicts": ea["conflicts"],
        "duplicate_evidence": ea["duplicate_records"],
        "invalid_evidence": ea["invalid_records"],
        "missing_evidence": ea["missing_evidence"],
        "effective_metrics": ea["effective_metrics"],
        "risk_score": ra["risk_score"],
        "risk_category": ra["risk_category"],
        "risk_factors": ra["risk_factors"],
        "risk_methodology_note": ra["methodology_note"],
        "evidence_confidence": ca["evidence_confidence"],
        "confidence_category": ca["confidence_category"],
        "confidence_breakdown": ca["confidence_breakdown"],
        "policy_evaluation_results": pe["policies"],
        "triggered_policies_count": pe["triggered_count"],
        "final_decision": assessment["final_decision"],
        "decision_rationale": assessment["decision_rationale"],
        "decision_explanation": {
            "mode": explanation_result.get("mode", "rule_based_fallback"),
            "model": explanation_result.get("model", "deterministic-template"),
            "notice": explanation_result.get("notice", ""),
            "text": explanation_result.get("explanation", ""),
        },
        "recommended_actions": assessment["recommended_actions"],
    }


def save_incident_audit(
    audit_record: Dict[str, Any],
    db_path: str = DEFAULT_DB_PATH,
) -> None:
    """Persist an incident audit record into SQLite."""
    init_db(db_path)
    try:
        serialized = json.dumps(audit_record, indent=2, ensure_ascii=False)
        details = audit_record.get("incident_details", {})
        expl = audit_record.get("decision_explanation", {})
        with _connect(db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    incident_id, created_at, title, description,
                    risk_score, risk_category, evidence_confidence,
                    final_decision, conflicts_count, triggered_policies_count,
                    explanation_mode, is_sample, audit_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    audit_record["incident_id"],
                    audit_record["timestamp"],
                    details.get("title", "Untitled Incident"),
                    details.get("description", ""),
                    float(audit_record["risk_score"]),
                    audit_record["risk_category"],
                    float(audit_record["evidence_confidence"]),
                    audit_record["final_decision"],
                    len(audit_record.get("detected_conflicts", [])),
                    int(audit_record.get("triggered_policies_count", 0)),
                    expl.get("mode", "rule_based_fallback"),
                    1 if audit_record.get("is_sample") else 0,
                    serialized,
                ),
            )
            conn.commit()
    except (sqlite3.Error, TypeError, KeyError) as exc:
        raise AuditDatabaseError(f"Failed to save incident audit record: {exc}") from exc


def list_incidents(
    db_path: str = DEFAULT_DB_PATH,
    limit: int = 200,
) -> List[Dict[str, Any]]:
    """Retrieve stored incident summaries ordered newest-first."""
    init_db(db_path)
    try:
        with _connect(db_path) as conn:
            rows = conn.execute(
                """
                SELECT
                    i.incident_id,
                    i.created_at,
                    i.title,
                    i.risk_score,
                    i.risk_category,
                    i.evidence_confidence,
                    i.final_decision,
                    i.conflicts_count,
                    i.triggered_policies_count,
                    i.explanation_mode,
                    i.is_sample,
                    (
                        SELECT f.actual_outcome
                        FROM feedback f
                        WHERE f.incident_id = i.incident_id
                        ORDER BY f.feedback_id DESC
                        LIMIT 1
                    ) AS latest_outcome
                FROM incidents i
                ORDER BY i.created_at DESC
                LIMIT ?;
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error as exc:
        raise AuditDatabaseError(f"Failed to list incidents: {exc}") from exc


def get_incident_audit(
    incident_id: str,
    db_path: str = DEFAULT_DB_PATH,
) -> Optional[Dict[str, Any]]:
    """Retrieve the full parsed JSON audit record for a given incident_id."""
    init_db(db_path)
    try:
        with _connect(db_path) as conn:
            row = conn.execute(
                "SELECT audit_json FROM incidents WHERE incident_id = ?;",
                (incident_id,),
            ).fetchone()
        if not row:
            return None
        return json.loads(row["audit_json"])
    except (sqlite3.Error, json.JSONDecodeError) as exc:
        raise AuditDatabaseError(f"Failed to load audit record '{incident_id}': {exc}") from exc


def classify_outcome_comparison(
    original_decision: str,
    actual_outcome: str,
) -> Tuple[Optional[bool], str]:
    """
    Compare original decision against ground-truth outcome.
    Returns (is_correct, error_classification).
    Only tracks True/False Positives and Negatives when labels make comparison meaningful.
    """
    decision_upper = original_decision.upper()
    predicted_positive = ("ESCALATE" in decision_upper) or ("INVESTIGATE" in decision_upper)

    if actual_outcome == "Confirmed security incident":
        if predicted_positive:
            return True, "True Positive"
        return False, "False Negative"

    if actual_outcome == "False alarm":
        if not predicted_positive:
            return True, "True Negative"
        return False, "False Positive"

    if actual_outcome == "Unresolved":
        return None, "Not Applicable (Unresolved)"

    return None, "Manual Review / Other"


def submit_feedback(
    incident_id: str,
    actual_outcome: str,
    notes: str = "",
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """Record analyst outcome feedback and self-audit classification for an incident."""
    if actual_outcome not in OUTCOME_OPTIONS:
        raise ValueError(f"Invalid outcome '{actual_outcome}'. Must be one of {OUTCOME_OPTIONS}.")

    init_db(db_path)
    try:
        with _connect(db_path) as conn:
            row = conn.execute(
                "SELECT final_decision FROM incidents WHERE incident_id = ?;",
                (incident_id,),
            ).fetchone()
            if not row:
                raise AuditDatabaseError(f"Incident '{incident_id}' not found.")

            original_decision = row["final_decision"]
            is_correct, error_class = classify_outcome_comparison(original_decision, actual_outcome)
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            is_correct_int = None if is_correct is None else (1 if is_correct else 0)

            cur = conn.execute(
                """
                INSERT INTO feedback (
                    incident_id, original_decision, actual_outcome,
                    is_correct, error_classification, notes, feedback_timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    incident_id,
                    original_decision,
                    actual_outcome,
                    is_correct_int,
                    error_class,
                    notes.strip()[:1000],
                    ts,
                ),
            )
            conn.commit()
            return {
                "feedback_id": cur.lastrowid,
                "incident_id": incident_id,
                "original_decision": original_decision,
                "actual_outcome": actual_outcome,
                "is_correct": is_correct,
                "error_classification": error_class,
                "notes": notes.strip()[:1000],
                "feedback_timestamp": ts,
            }
    except sqlite3.Error as exc:
        raise AuditDatabaseError(f"Failed to submit feedback: {exc}") from exc


def list_feedback(
    db_path: str = DEFAULT_DB_PATH,
    limit: int = 200,
) -> List[Dict[str, Any]]:
    """Retrieve all feedback entries joined with incident title and risk metadata."""
    init_db(db_path)
    try:
        with _connect(db_path) as conn:
            rows = conn.execute(
                """
                SELECT
                    f.feedback_id,
                    f.incident_id,
                    i.title,
                    i.risk_score,
                    i.evidence_confidence,
                    f.original_decision,
                    f.actual_outcome,
                    f.is_correct,
                    f.error_classification,
                    f.notes,
                    f.feedback_timestamp
                FROM feedback f
                JOIN incidents i ON i.incident_id = f.incident_id
                ORDER BY f.feedback_timestamp DESC, f.feedback_id DESC
                LIMIT ?;
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error as exc:
        raise AuditDatabaseError(f"Failed to list feedback: {exc}") from exc


def get_feedback_performance_summary(db_path: str = DEFAULT_DB_PATH) -> Dict[str, Any]:
    """
    Compute self-auditing accuracy and error counts from recorded feedback.
    Uses latest feedback per incident to avoid double-counting re-submissions.
    """
    init_db(db_path)
    try:
        with _connect(db_path) as conn:
            total_incidents = conn.execute("SELECT COUNT(*) FROM incidents;").fetchone()[0]
            latest_rows = conn.execute(
                """
                SELECT f.*
                FROM feedback f
                INNER JOIN (
                    SELECT incident_id, MAX(feedback_id) AS max_id
                    FROM feedback
                    GROUP BY incident_id
                ) latest ON f.feedback_id = latest.max_id;
                """
            ).fetchall()

        records = [dict(r) for r in latest_rows]
        tp = sum(1 for r in records if r["error_classification"] == "True Positive")
        tn = sum(1 for r in records if r["error_classification"] == "True Negative")
        fp = sum(1 for r in records if r["error_classification"] == "False Positive")
        fn = sum(1 for r in records if r["error_classification"] == "False Negative")
        unresolved = sum(1 for r in records if r["actual_outcome"] == "Unresolved")
        other = sum(1 for r in records if r["actual_outcome"] == "Other / manually reviewed")

        evaluated = tp + tn + fp + fn
        correct = tp + tn
        accuracy = round((correct / evaluated) * 100.0, 1) if evaluated > 0 else None

        insights: List[str] = []
        if evaluated < 3:
            insights.append(
                f"Only {evaluated} definitively labeled outcome(s) recorded so far. "
                "Collect at least 3 confirmed/false-alarm evaluations before reviewing threshold adjustments."
            )
        else:
            if fp > fn and fp >= 2:
                insights.append(
                    f"False positives ({fp}) exceed false negatives ({fn}). "
                    "Analysts may review whether policy thresholds or conflict tolerances are overly sensitive."
                )
            elif fn > fp and fn >= 1:
                insights.append(
                    f"False negatives ({fn}) detected. Analysts should review low-risk thresholds "
                    "and missing-telemetry assumptions for missed incidents."
                )
            else:
                insights.append(
                    f"Deterministic rules achieved {accuracy}% accuracy across {evaluated} labeled outcome(s)."
                )
        insights.append(
            "Governance Note: Feedback is stored strictly for human-in-the-loop auditing; "
            "TrustChain AI never silently changes decision weights or policy thresholds."
        )

        return {
            "total_incidents": total_incidents,
            "incidents_with_feedback": len(records),
            "evaluated_count": evaluated,
            "correct_count": correct,
            "accuracy_pct": accuracy,
            "true_positives": tp,
            "true_negatives": tn,
            "false_positives": fp,
            "false_negatives": fn,
            "unresolved_count": unresolved,
            "other_count": other,
            "rule_improvement_insights": insights,
        }
    except sqlite3.Error as exc:
        raise AuditDatabaseError(f"Failed to compute performance summary: {exc}") from exc
