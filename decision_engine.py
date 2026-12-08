"""
decision_engine.py
------------------
Transparent, deterministic risk scoring, evidence confidence calculation,
and final incident decision engine for TrustChain AI.

Note: The risk score (0-100) is a deterministic rule-based weighted score
for triage prioritization, NOT a scientifically calibrated probability.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import uuid

from evidence_analyzer import analyze_evidence, validate_incident_payload
from policy_engine import evaluate_policies


# ---------------------------------------------------------------------------
# Configurable Scoring Weights (Total Risk Max = 100)
# ---------------------------------------------------------------------------
RISK_WEIGHTS: Dict[str, float] = {
    "cpu_utilization": 18.0,
    "memory_utilization": 15.0,
    "failed_logins": 20.0,
    "response_time_ms": 12.0,
    "unusual_network_connections": 15.0,
    "suspicious_activity": 10.0,
    "uncertainty_and_reliability": 10.0,  # low reliability (4) + conflict (4) + missing (2)
}

CONFIDENCE_WEIGHTS: Dict[str, float] = {
    "completeness_max": 40.0,
    "reliability_max": 35.0,
    "consistency_max": 25.0,
}

DECISION_LOW = "LOW RISK – MONITOR"
DECISION_MEDIUM = "MEDIUM RISK – INVESTIGATE"
DECISION_HIGH = "HIGH RISK – ESCALATE"


def _piecewise_linear(val: float, bands: List[tuple]) -> float:
    """
    Evaluate a monotonically increasing piecewise linear curve.
    bands: list of (threshold, cumulative_ratio_0_to_1).
    """
    prev_x, prev_r = 0.0, 0.0
    for x, r in bands:
        if val <= x:
            if x == prev_x:
                return r
            frac = (val - prev_x) / (x - prev_x)
            return prev_r + frac * (r - prev_r)
        prev_x, prev_r = x, r
    return 1.0


def calculate_risk_score(
    evidence_analysis: Dict[str, Any],
    weights: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """
    Calculate a deterministic 0-100 risk score and category (LOW, MEDIUM, HIGH)
    with full per-factor attribution.
    """
    w = weights or RISK_WEIGHTS
    metrics = evidence_analysis.get("effective_metrics", {})
    factors: List[Dict[str, Any]] = []

    # 1. CPU Utilization
    cpu_info = metrics.get("cpu_utilization", {})
    cpu_max = w["cpu_utilization"]
    if not cpu_info.get("present"):
        cpu_pts = 0.0
        cpu_reason = "Missing evidence (no telemetry points assigned; uncertainty handled separately)."
        cpu_display = "Missing"
    else:
        val = float(cpu_info["consensus_value"])
        if val <= 60.0:
            ratio = 0.0
        else:
            ratio = _piecewise_linear(val, [(60.0, 0.0), (80.0, 0.45), (90.0, 0.72), (100.0, 1.0)])
        cpu_pts = round(cpu_max * ratio, 2)
        cpu_display = f"{val:g}%"
        cpu_reason = (
            f"Consensus CPU at {val:g}% (<= 60% normal)."
            if cpu_pts == 0
            else f"Elevated CPU at {val:g}% contributed {cpu_pts}/{cpu_max} risk points."
        )
    factors.append({
        "factor": "CPU Utilization",
        "value": cpu_display,
        "points": cpu_pts,
        "max_points": cpu_max,
        "reason": cpu_reason,
    })

    # 2. Memory Utilization
    mem_info = metrics.get("memory_utilization", {})
    mem_max = w["memory_utilization"]
    if not mem_info.get("present"):
        mem_pts = 0.0
        mem_reason = "Missing evidence (no telemetry points assigned)."
        mem_display = "Missing"
    else:
        val = float(mem_info["consensus_value"])
        if val <= 65.0:
            ratio = 0.0
        else:
            ratio = _piecewise_linear(val, [(65.0, 0.0), (85.0, 0.50), (90.0, 0.75), (100.0, 1.0)])
        mem_pts = round(mem_max * ratio, 2)
        mem_display = f"{val:g}%"
        mem_reason = (
            f"Consensus Memory at {val:g}% (<= 65% normal)."
            if mem_pts == 0
            else f"Elevated Memory at {val:g}% contributed {mem_pts}/{mem_max} risk points."
        )
    factors.append({
        "factor": "Memory Utilization",
        "value": mem_display,
        "points": mem_pts,
        "max_points": mem_max,
        "reason": mem_reason,
    })

    # 3. Failed Login Attempts
    fl_info = metrics.get("failed_logins", {})
    fl_max = w["failed_logins"]
    if not fl_info.get("present"):
        fl_pts = 0.0
        fl_reason = "Missing evidence (no authentication telemetry provided)."
        fl_display = "Missing"
    else:
        val = float(fl_info["consensus_value"])
        if val <= 3:
            ratio = 0.0
        else:
            ratio = _piecewise_linear(val, [(3.0, 0.0), (10.0, 0.50), (25.0, 0.80), (60.0, 1.0)])
        fl_pts = round(fl_max * ratio, 2)
        fl_display = f"{int(round(val))}"
        fl_reason = (
            f"Failed logins at {fl_display} (<= 3 normal)."
            if fl_pts == 0
            else f"{fl_display} failed login attempts indicate credential attack pressure (+{fl_pts} pts)."
        )
    factors.append({
        "factor": "Failed Login Attempts",
        "value": fl_display,
        "points": fl_pts,
        "max_points": fl_max,
        "reason": fl_reason,
    })

    # 4. Response Time (ms)
    rt_info = metrics.get("response_time_ms", {})
    rt_max = w["response_time_ms"]
    if not rt_info.get("present"):
        rt_pts = 0.0
        rt_reason = "Missing evidence (no latency telemetry provided)."
        rt_display = "Missing"
    else:
        val = float(rt_info["consensus_value"])
        if val <= 300.0:
            ratio = 0.0
        else:
            ratio = _piecewise_linear(val, [(300.0, 0.0), (1000.0, 0.40), (2500.0, 0.78), (5000.0, 1.0)])
        rt_pts = round(rt_max * ratio, 2)
        rt_display = f"{val:g} ms"
        rt_reason = (
            f"Response time {val:g} ms is within normal bounds (<= 300 ms)."
            if rt_pts == 0
            else f"High latency ({val:g} ms) indicates service degradation (+{rt_pts} pts)."
        )
    factors.append({
        "factor": "Response Time (ms)",
        "value": rt_display,
        "points": rt_pts,
        "max_points": rt_max,
        "reason": rt_reason,
    })

    # 5. Unusual Network Connections
    net_info = metrics.get("unusual_network_connections", {})
    net_max = w["unusual_network_connections"]
    if not net_info.get("present"):
        net_pts = 0.0
        net_reason = "Missing evidence (no network flow telemetry provided)."
        net_display = "Missing"
    else:
        val = float(net_info["consensus_value"])
        if val <= 0:
            ratio = 0.0
        else:
            ratio = _piecewise_linear(val, [(0.0, 0.0), (3.0, 0.40), (10.0, 0.80), (25.0, 1.0)])
        net_pts = round(net_max * ratio, 2)
        net_display = f"{int(round(val))}"
        net_reason = (
            "0 unusual network connections reported."
            if net_pts == 0
            else f"{net_display} unusual network connections detected (+{net_pts} pts)."
        )
    factors.append({
        "factor": "Unusual Network Connections",
        "value": net_display,
        "points": net_pts,
        "max_points": net_max,
        "reason": net_reason,
    })

    # 6. Suspicious Activity Indicator
    susp_info = metrics.get("suspicious_activity", {})
    susp_max = w["suspicious_activity"]
    if not susp_info.get("present"):
        susp_pts = 0.0
        susp_reason = "Missing evidence (suspicious activity flag not reported)."
        susp_display = "Missing"
    else:
        flag = bool(susp_info["consensus_value"])
        susp_pts = susp_max if flag else 0.0
        susp_display = "Detected (True)" if flag else "None (False)"
        susp_reason = (
            f"Explicit suspicious activity indicator flagged (+{susp_pts} pts)."
            if flag
            else "No suspicious activity flagged."
        )
    factors.append({
        "factor": "Suspicious Activity Indicator",
        "value": susp_display,
        "points": susp_pts,
        "max_points": susp_max,
        "reason": susp_reason,
    })

    # 7. Evidence Uncertainty & Reliability Penalty
    unc_max = w["uncertainty_and_reliability"]
    avg_rel = float(evidence_analysis.get("avg_source_reliability", 0.0))
    conflicts_count = len(evidence_analysis.get("conflicts", []))
    missing_count = len(evidence_analysis.get("missing_evidence", []))
    total_core = int(evidence_analysis.get("total_core_count", 6))

    rel_penalty = max(0.0, (0.70 - avg_rel) / 0.70) * 4.0 if avg_rel < 0.70 else 0.0
    conflict_penalty = min(4.0, conflicts_count * 2.5)
    missing_penalty = (missing_count / total_core) * 2.0 if total_core > 0 else 0.0
    unc_pts = round(min(unc_max, rel_penalty + conflict_penalty + missing_penalty), 2)

    unc_notes = []
    if rel_penalty > 0:
        unc_notes.append(f"low source reliability ({avg_rel:.2f})")
    if conflict_penalty > 0:
        unc_notes.append(f"{conflicts_count} source conflict(s)")
    if missing_penalty > 0:
        unc_notes.append(f"{missing_count}/{total_core} missing telemetry metric(s)")

    unc_reason = (
        "Evidence is complete, consistent, and from reliable sources (0 penalty)."
        if unc_pts == 0
        else f"Operational uncertainty penalty (+{unc_pts} pts) from {', '.join(unc_notes)}."
    )
    factors.append({
        "factor": "Evidence Uncertainty & Reliability",
        "value": f"Rel {avg_rel:.2f} | Conflicts {conflicts_count} | Missing {missing_count}",
        "points": unc_pts,
        "max_points": unc_max,
        "reason": unc_reason,
    })

    total_score = round(min(100.0, max(0.0, sum(f["points"] for f in factors))), 1)
    if total_score >= 70.0:
        category = "HIGH"
    elif total_score >= 35.0:
        category = "MEDIUM"
    else:
        category = "LOW"

    return {
        "risk_score": total_score,
        "risk_category": category,
        "risk_factors": factors,
        "methodology_note": (
            "Risk score (0-100) is a transparent, rule-based weighted triage score, "
            "not a scientifically calibrated probability."
        ),
    }


def calculate_evidence_confidence(evidence_analysis: Dict[str, Any]) -> Dict[str, Any]:
    """
    Calculate a separate 0-100 Evidence Confidence score measuring how trustworthy
    and complete the available evidence is (independent of incident risk severity).
    """
    cw = CONFIDENCE_WEIGHTS
    completeness_ratio = float(evidence_analysis.get("completeness_ratio", 0.0))
    present_core = int(evidence_analysis.get("present_core_count", 0))
    total_core = int(evidence_analysis.get("total_core_count", 6))
    avg_rel = float(evidence_analysis.get("avg_source_reliability", 0.0))
    valid_count = len(evidence_analysis.get("valid_records", []))
    invalid_count = len(evidence_analysis.get("invalid_records", []))
    dup_count = len(evidence_analysis.get("duplicate_records", []))
    conflicts = evidence_analysis.get("conflicts", [])
    critical_conflicts = sum(1 for c in conflicts if c["is_critical"])
    minor_conflicts = len(conflicts) - critical_conflicts

    # 1. Completeness (0..40)
    comp_pts = round(completeness_ratio * cw["completeness_max"], 1)

    # 2. Source Reliability (0..35), plus explicit penalty if average reliability < 0.60
    rel_pts = round((avg_rel if valid_count > 0 else 0.0) * cw["reliability_max"], 1)
    low_rel_penalty = 0.0
    if valid_count > 0 and avg_rel < 0.60:
        low_rel_penalty = round(((0.60 - avg_rel) / 0.60) * 20.0 + 10.0, 1)

    # 3. Consistency (0..25), scaled by completeness so missing metrics don't get full consistency credit
    cons_ceiling = cw["consistency_max"] * completeness_ratio
    deductions = (critical_conflicts * 18.0) + (minor_conflicts * 10.0) + min(10.0, invalid_count * 3.0)
    cons_pts = round(max(0.0, cons_ceiling - deductions), 1)
    multi_conflict_penalty = 10.0 if critical_conflicts >= 2 else 0.0

    raw_score = comp_pts + rel_pts + cons_pts - low_rel_penalty - multi_conflict_penalty
    confidence_score = round(min(100.0, max(0.0, raw_score)), 1)
    if confidence_score >= 75.0:
        conf_category = "HIGH"
    elif confidence_score >= 50.0:
        conf_category = "MEDIUM"
    else:
        conf_category = "LOW"

    breakdown = [
        {
            "component": "Evidence Completeness",
            "points": comp_pts,
            "max_points": cw["completeness_max"],
            "direction": "positive" if present_core >= 4 else "negative",
            "detail": f"{present_core} of {total_core} core telemetry attributes reported.",
        },
        {
            "component": "Source Reliability",
            "points": round(rel_pts - low_rel_penalty, 1),
            "max_points": cw["reliability_max"],
            "direction": "positive" if avg_rel >= 0.70 else "negative",
            "detail": (
                f"Average valid source reliability is {avg_rel:.2f} across {valid_count} unique valid record(s)."
                + (f" Unreliable-source penalty (-{low_rel_penalty} pts) applied (< 0.60)." if low_rel_penalty > 0 else "")
            ),
        },
        {
            "component": "Evidence Consistency",
            "points": round(cons_pts - multi_conflict_penalty, 1),
            "max_points": cw["consistency_max"],
            "direction": "positive" if (deductions == 0 and multi_conflict_penalty == 0 and present_core >= 4) else "negative",
            "detail": (
                f"Sources consistent across {present_core}/{total_core} core attributes (ceiling {cons_ceiling:.1f} pts)."
                if deductions == 0 and multi_conflict_penalty == 0
                else (
                    f"Deducted {deductions + multi_conflict_penalty:.1f} pts due to {critical_conflicts} critical conflict(s), "
                    f"{minor_conflicts} minor conflict(s), and {invalid_count} invalid record(s)."
                )
            ),
        },
    ]

    if dup_count > 0:
        breakdown.append({
            "component": "Duplicate Filtering",
            "points": 0.0,
            "max_points": 0.0,
            "direction": "neutral",
            "detail": f"{dup_count} duplicate record(s) excluded so repeated claims do not artificially inflate confidence.",
        })

    return {
        "evidence_confidence": confidence_score,
        "confidence_category": conf_category,
        "confidence_breakdown": breakdown,
    }


def evaluate_incident(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Run the complete deterministic TrustChain AI pipeline on an incident payload.
    Returns a complete machine-readable assessment dictionary (ready for audit storage).
    """
    errors, sanitized = validate_incident_payload(payload)
    if errors:
        raise ValueError(" | ".join(errors))

    evidence_analysis = analyze_evidence(sanitized)
    confidence_result = calculate_evidence_confidence(evidence_analysis)
    risk_result = calculate_risk_score(evidence_analysis)
    policy_result = evaluate_policies(
        evidence_analysis,
        confidence_result["evidence_confidence"],
    )

    risk_score = risk_result["risk_score"]
    risk_category = risk_result["risk_category"]
    confidence_score = confidence_result["evidence_confidence"]
    triggered = policy_result["triggered_policies"]

    high_security_triggered = [
        p for p in triggered
        if p["category"] == "security" and p["severity"] == "HIGH"
    ]
    any_security_triggered = [p for p in triggered if p["category"] == "security"]
    conflict_hold = any(p["policy_id"] == "POL-06" for p in triggered)
    low_conf_hold = any(p["policy_id"] == "POL-05" for p in triggered)

    rationale: List[str] = []

    # Deterministic Decision Selection Rules
    if risk_category == "HIGH":
        final_decision = DECISION_HIGH
        rationale.append(
            f"Overall risk score is {risk_score}/100 (HIGH >= 70), requiring immediate escalation."
        )
    elif len(high_security_triggered) >= 2:
        final_decision = DECISION_HIGH
        names = ", ".join(p["policy_id"] for p in high_security_triggered)
        rationale.append(
            f"Multiple HIGH-severity security policies triggered ({names}), escalating despite risk score {risk_score}/100."
        )
    elif len(high_security_triggered) == 1 and risk_score >= 55.0:
        final_decision = DECISION_HIGH
        rationale.append(
            f"HIGH-severity policy {high_security_triggered[0]['policy_id']} triggered alongside elevated risk ({risk_score}/100 >= 55)."
        )
    elif risk_category == "MEDIUM" or any_security_triggered or conflict_hold or low_conf_hold:
        final_decision = DECISION_MEDIUM
        if risk_category == "MEDIUM":
            rationale.append(f"Risk score is {risk_score}/100 (MEDIUM 35-69.9).")
        if any_security_triggered:
            names = ", ".join(p["policy_id"] for p in any_security_triggered)
            rationale.append(
                f"Security policy violation(s) triggered ({names}); cannot be ignored regardless of average risk score."
            )
        if conflict_hold:
            rationale.append(
                "Critical unresolved evidence conflict detected (POL-06); manual investigation mandatory before resolution."
            )
        if low_conf_hold:
            rationale.append(
                f"Evidence confidence is {confidence_score}/100 (< 60, POL-05); manual verification required."
            )
    else:
        final_decision = DECISION_LOW
        rationale.append(
            f"Risk score is {risk_score}/100 (LOW), zero security/governance policies triggered, "
            f"no critical conflicts, and evidence confidence is sufficient ({confidence_score}/100)."
        )

    # Recommended actions (deduplicated)
    recommended_actions: List[str] = []
    seen_actions = set()
    for p in triggered:
        act = p["recommended_action"]
        if act not in seen_actions:
            recommended_actions.append(act)
            seen_actions.add(act)

    if final_decision == DECISION_HIGH:
        default_act = "Escalate to Tier-2/SOC Incident Response Lead and isolate affected assets if compromise is confirmed."
    elif final_decision == DECISION_MEDIUM:
        default_act = "Assign to security/IT analyst for targeted triage, log verification, and conflict resolution."
    else:
        default_act = "Log incident for baseline telemetry and continue automated monitoring."
    if default_act not in seen_actions:
        recommended_actions.append(default_act)

    now_utc = datetime.now(timezone.utc)
    incident_id = f"INC-{now_utc.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"

    return {
        "incident_id": incident_id,
        "evaluated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "is_sample": bool(payload.get("is_sample", False)),
        "incident_details": {
            "title": sanitized["title"],
            "description": sanitized["description"],
            "incident_source": sanitized["incident_source"],
            "source_type": sanitized["source_type"],
            "source_reliability": sanitized["source_reliability"],
            "timestamp": sanitized["timestamp"],
        },
        "evidence_analysis": evidence_analysis,
        "risk_assessment": risk_result,
        "confidence_assessment": confidence_result,
        "policy_evaluation": policy_result,
        "final_decision": final_decision,
        "decision_rationale": rationale,
        "recommended_actions": recommended_actions,
    }
