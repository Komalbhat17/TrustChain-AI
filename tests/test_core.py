"""
Automated test suite for TrustChain AI core engines, persistence, and fallback behavior.
Covers all scenarios specified in SNH-AI-05 Section 8.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ai_explainer import generate_ai_explanation
from audit_db import (
    build_machine_readable_audit_record,
    get_feedback_performance_summary,
    get_incident_audit,
    init_db,
    list_incidents,
    save_incident_audit,
    submit_feedback,
)
from decision_engine import DECISION_HIGH, DECISION_LOW, DECISION_MEDIUM, evaluate_incident
from sample_data import get_sample_by_key


def test_1_low_risk_incident():
    sample = get_sample_by_key("normal_operation")
    res = evaluate_incident(sample)
    assert res["risk_assessment"]["risk_category"] == "LOW"
    assert res["confidence_assessment"]["evidence_confidence"] >= 90.0
    assert res["policy_evaluation"]["triggered_count"] == 0
    assert res["final_decision"] == DECISION_LOW


def test_2_medium_risk_and_policy_override():
    sample = get_sample_by_key("brute_force_logins")
    res = evaluate_incident(sample)
    # Risk score from logins alone is moderate/low, but POL-01 triggers investigation
    triggered_ids = {p["policy_id"] for p in res["policy_evaluation"]["triggered_policies"]}
    assert "POL-01" in triggered_ids
    assert res["final_decision"] == DECISION_MEDIUM


def test_3_high_risk_incident():
    sample = get_sample_by_key("high_cpu_memory")
    res = evaluate_incident(sample)
    assert res["risk_assessment"]["risk_category"] == "HIGH"
    assert res["risk_assessment"]["risk_score"] >= 70.0
    assert res["final_decision"] == DECISION_HIGH


def test_4_missing_evidence_vs_normal_zero():
    # Missing evidence must be tracked in missing_evidence, whereas 0/False is valid evidence
    payload_missing = get_sample_by_key("suspicious_network_missing_data")
    res_missing = evaluate_incident(payload_missing)
    missing_attrs = {m["attribute"] for m in res_missing["evidence_analysis"]["missing_evidence"]}
    assert {"cpu_utilization", "memory_utilization", "failed_logins", "response_time_ms"} <= missing_attrs
    assert res_missing["confidence_assessment"]["evidence_confidence"] < 60.0

    # Normal 0 / False values should NOT appear as missing
    payload_normal = get_sample_by_key("normal_operation")
    res_normal = evaluate_incident(payload_normal)
    assert res_normal["evidence_analysis"]["missing_evidence"] == []


def test_5_contradictory_evidence_and_no_fake_conflicts():
    conflict_sample = get_sample_by_key("conflicting_reports")
    res = evaluate_incident(conflict_sample)
    conflicts = res["evidence_analysis"]["conflicts"]
    assert len(conflicts) >= 2
    conflict_attrs = {c["attribute"] for c in conflicts}
    assert "cpu_utilization" in conflict_attrs
    assert "suspicious_activity" in conflict_attrs
    triggered_ids = {p["policy_id"] for p in res["policy_evaluation"]["triggered_policies"]}
    assert "POL-06" in triggered_ids

    # Consistent sample must have zero conflicts
    consistent = get_sample_by_key("normal_operation")
    res_consistent = evaluate_incident(consistent)
    assert res_consistent["evidence_analysis"]["conflicts"] == []


def test_6_unreliable_evidence_source_and_duplicates():
    unreliable = get_sample_by_key("unreliable_source_tip")
    res = evaluate_incident(unreliable)
    assert len(res["evidence_analysis"]["low_reliability_sources"]) >= 1
    assert len(res["evidence_analysis"]["duplicate_records"]) == 1
    assert res["confidence_assessment"]["evidence_confidence"] < 60.0
    triggered_ids = {p["policy_id"] for p in res["policy_evaluation"]["triggered_policies"]}
    assert "POL-05" in triggered_ids
    assert res["final_decision"] == DECISION_MEDIUM


def test_7_input_validation_rejects_impossible_values():
    bad_payload = get_sample_by_key("normal_operation")
    bad_payload["cpu_utilization"] = 145.0  # > 100%
    with pytest.raises(ValueError, match="CPU Utilization"):
        evaluate_incident(bad_payload)

    bad_payload2 = get_sample_by_key("normal_operation")
    bad_payload2["failed_logins"] = -3
    with pytest.raises(ValueError, match="Failed Login Attempts"):
        evaluate_incident(bad_payload2)

    bad_payload3 = get_sample_by_key("normal_operation")
    bad_payload3["source_reliability"] = 1.5
    with pytest.raises(ValueError, match="Reliability score"):
        evaluate_incident(bad_payload3)


def test_8_groq_unavailable_graceful_fallback(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "")
    assessment = evaluate_incident(get_sample_by_key("high_cpu_memory"))
    expl = generate_ai_explanation(assessment)
    assert expl["mode"] == "rule_based_fallback"
    assert "1. Incident Summary" in expl["explanation"]
    assert "5. Reason for the Final Decision" in expl["explanation"]

    # Also test simulated bad key / API failure does not crash or leak key
    fake_secret = "gsk_super_secret_test_token_12345"
    monkeypatch.setenv("GROQ_API_KEY", fake_secret)
    expl2 = generate_ai_explanation(assessment)
    assert expl2["mode"] == "rule_based_fallback"
    assert fake_secret not in expl2["explanation"]
    assert fake_secret not in expl2["notice"]


def test_9_and_10_sqlite_audit_and_feedback(tmp_path):
    db_file = str(tmp_path / "test_audit.db")
    init_db(db_file)

    # Save 3 distinct incidents
    inc_low = evaluate_incident(get_sample_by_key("normal_operation"))
    inc_med = evaluate_incident(get_sample_by_key("brute_force_logins"))
    inc_high = evaluate_incident(get_sample_by_key("high_cpu_memory"))

    for inc in (inc_low, inc_med, inc_high):
        expl = generate_ai_explanation(inc)
        audit_rec = build_machine_readable_audit_record(inc, expl)
        save_incident_audit(audit_rec, db_path=db_file)

    rows = list_incidents(db_path=db_file)
    assert len(rows) == 3

    loaded = get_incident_audit(inc_high["incident_id"], db_path=db_file)
    assert loaded is not None
    assert loaded["final_decision"] == DECISION_HIGH
    assert loaded["risk_score"] == inc_high["risk_assessment"]["risk_score"]

    # Feedback checks: TP, TN, Unresolved
    fb_tp = submit_feedback(inc_high["incident_id"], "Confirmed security incident", "Verified", db_path=db_file)
    assert fb_tp["error_classification"] == "True Positive"
    assert fb_tp["is_correct"] is True

    fb_tn = submit_feedback(inc_low["incident_id"], "False alarm", "Routine check", db_path=db_file)
    assert fb_tn["error_classification"] == "True Negative"
    assert fb_tn["is_correct"] is True

    fb_unres = submit_feedback(inc_med["incident_id"], "Unresolved", "Still investigating", db_path=db_file)
    assert fb_unres["error_classification"] == "Not Applicable (Unresolved)"
    assert fb_unres["is_correct"] is None

    summary = get_feedback_performance_summary(db_path=db_file)
    assert summary["total_incidents"] == 3
    assert summary["evaluated_count"] == 2
    assert summary["correct_count"] == 2
    assert summary["accuracy_pct"] == 100.0
    assert summary["unresolved_count"] == 1
