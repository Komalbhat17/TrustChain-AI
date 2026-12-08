"""
policy_engine.py
----------------
Applies deterministic, predefined IT security and evidence-governance policies
to analyzed incident data. Policies are strictly rule-based in Python.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


POLICY_THRESHOLDS: Dict[str, Any] = {
    "failed_logins_brute_force": 10,
    "cpu_critical_pct": 90.0,
    "memory_critical_pct": 90.0,
    "unusual_connections_threshold": 3,
    "response_time_severe_ms": 2000.0,
    "min_evidence_confidence": 60.0,
}


def _metric_value_for_policy(
    effective_metrics: Dict[str, Dict[str, Any]],
    attr: str,
) -> Tuple[Any, Any, bool]:
    """
    Use the conservative peak value when evaluating critical safety thresholds,
    while recording whether the attribute has conflicting evidence.
    """
    info = effective_metrics.get(attr, {})
    if not info.get("present"):
        return None, None, False
    return info.get("peak_value"), info.get("consensus_value"), bool(info.get("has_conflict"))


def evaluate_policies(
    evidence_analysis: Dict[str, Any],
    evidence_confidence: float,
    thresholds: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Evaluate all predefined security and governance policies.
    Returns structured policy results, counts, and recommended actions.
    """
    cfg = thresholds or POLICY_THRESHOLDS
    metrics = evidence_analysis.get("effective_metrics", {})
    conflicts = evidence_analysis.get("conflicts", [])
    critical_conflicts_count = int(evidence_analysis.get("critical_conflicts_count", 0))

    results: List[Dict[str, Any]] = []

    # POL-01: Brute-force detection
    fl_peak, fl_cons, fl_conf = _metric_value_for_policy(metrics, "failed_logins")
    fl_limit = cfg["failed_logins_brute_force"]
    if fl_peak is None:
        results.append({
            "policy_id": "POL-01",
            "policy_name": "Brute-Force Login Detection",
            "category": "security",
            "severity": "HIGH",
            "condition": f"failed_logins > {fl_limit}",
            "status": "PASS",
            "explanation": "Failed login count not reported (missing evidence; cannot confirm threshold breach).",
            "recommended_action": "Collect authentication log telemetry to verify login activity.",
            "evidence_used": "failed_logins = Missing",
        })
    elif fl_peak > fl_limit:
        conflict_note = " (conflict present across sources; evaluated peak reported value)" if fl_conf else ""
        results.append({
            "policy_id": "POL-01",
            "policy_name": "Brute-Force Login Detection",
            "category": "security",
            "severity": "HIGH",
            "condition": f"failed_logins > {fl_limit}",
            "status": "TRIGGERED",
            "explanation": f"Failed login attempts reached {fl_peak} (consensus: {fl_cons}), exceeding threshold {fl_limit}{conflict_note}. Potential brute-force attack.",
            "recommended_action": "Block source IPs, enforce rate-limiting/MFA, and audit targeted accounts.",
            "evidence_used": f"failed_logins = {fl_peak}",
        })
    else:
        results.append({
            "policy_id": "POL-01",
            "policy_name": "Brute-Force Login Detection",
            "category": "security",
            "severity": "HIGH",
            "condition": f"failed_logins > {fl_limit}",
            "status": "PASS",
            "explanation": f"Failed login attempts ({fl_peak}) remain within acceptable limit (<= {fl_limit}).",
            "recommended_action": "Continue standard authentication monitoring.",
            "evidence_used": f"failed_logins = {fl_peak}",
        })

    # POL-02: Critical CPU usage
    cpu_peak, cpu_cons, cpu_conf = _metric_value_for_policy(metrics, "cpu_utilization")
    cpu_limit = cfg["cpu_critical_pct"]
    if cpu_peak is None:
        results.append({
            "policy_id": "POL-02",
            "policy_name": "Critical CPU Resource Usage",
            "category": "security",
            "severity": "HIGH",
            "condition": f"cpu_utilization > {cpu_limit:.0f}%",
            "status": "PASS",
            "explanation": "CPU utilization not reported (missing evidence; policy not triggered).",
            "recommended_action": "Verify host CPU metrics from system monitoring.",
            "evidence_used": "cpu_utilization = Missing",
        })
    elif cpu_peak > cpu_limit:
        conflict_note = " (conflicting source values detected; peak exceeds critical limit)" if cpu_conf else ""
        results.append({
            "policy_id": "POL-02",
            "policy_name": "Critical CPU Resource Usage",
            "category": "security",
            "severity": "HIGH",
            "condition": f"cpu_utilization > {cpu_limit:.0f}%",
            "status": "TRIGGERED",
            "explanation": f"CPU utilization reached {cpu_peak}% (consensus: {cpu_cons}%), exceeding {cpu_limit:.0f}%{conflict_note}.",
            "recommended_action": "Inspect top CPU processes, check for cryptomining/DoS, and scale or throttle workloads.",
            "evidence_used": f"cpu_utilization = {cpu_peak}%",
        })
    else:
        results.append({
            "policy_id": "POL-02",
            "policy_name": "Critical CPU Resource Usage",
            "category": "security",
            "severity": "HIGH",
            "condition": f"cpu_utilization > {cpu_limit:.0f}%",
            "status": "PASS",
            "explanation": f"CPU utilization ({cpu_peak}%) is below the {cpu_limit:.0f}% critical threshold.",
            "recommended_action": "No immediate CPU remediation required.",
            "evidence_used": f"cpu_utilization = {cpu_peak}%",
        })

    # POL-03: Critical Memory usage
    mem_peak, mem_cons, mem_conf = _metric_value_for_policy(metrics, "memory_utilization")
    mem_limit = cfg["memory_critical_pct"]
    if mem_peak is None:
        results.append({
            "policy_id": "POL-03",
            "policy_name": "Critical Memory Resource Usage",
            "category": "security",
            "severity": "HIGH",
            "condition": f"memory_utilization > {mem_limit:.0f}%",
            "status": "PASS",
            "explanation": "Memory utilization not reported (missing evidence; policy not triggered).",
            "recommended_action": "Gather host RAM usage telemetry.",
            "evidence_used": "memory_utilization = Missing",
        })
    elif mem_peak > mem_limit:
        conflict_note = " (conflicting reports detected; peak exceeds threshold)" if mem_conf else ""
        results.append({
            "policy_id": "POL-03",
            "policy_name": "Critical Memory Resource Usage",
            "category": "security",
            "severity": "HIGH",
            "condition": f"memory_utilization > {mem_limit:.0f}%",
            "status": "TRIGGERED",
            "explanation": f"Memory utilization reached {mem_peak}% (consensus: {mem_cons}%), exceeding {mem_limit:.0f}%{conflict_note}.",
            "recommended_action": "Check for memory exhaustion, OOM risks, or suspicious in-memory payloads.",
            "evidence_used": f"memory_utilization = {mem_peak}%",
        })
    else:
        results.append({
            "policy_id": "POL-03",
            "policy_name": "Critical Memory Resource Usage",
            "category": "security",
            "severity": "HIGH",
            "condition": f"memory_utilization > {mem_limit:.0f}%",
            "status": "PASS",
            "explanation": f"Memory utilization ({mem_peak}%) is below the {mem_limit:.0f}% critical threshold.",
            "recommended_action": "No immediate memory remediation required.",
            "evidence_used": f"memory_utilization = {mem_peak}%",
        })

    # POL-04: Unusual network activity or suspicious indicator
    net_peak, net_cons, _ = _metric_value_for_policy(metrics, "unusual_network_connections")
    susp_peak, _, _ = _metric_value_for_policy(metrics, "suspicious_activity")
    net_limit = cfg["unusual_connections_threshold"]
    net_triggered = (net_peak is not None and net_peak > net_limit) or (susp_peak is True)
    if net_triggered:
        reasons = []
        if net_peak is not None and net_peak > net_limit:
            reasons.append(f"unusual network connections = {net_peak} (> {net_limit})")
        if susp_peak is True:
            reasons.append("suspicious activity flag = True")
        results.append({
            "policy_id": "POL-04",
            "policy_name": "Unusual Network & Suspicious Activity",
            "category": "security",
            "severity": "HIGH" if (net_peak is not None and net_peak > 10) or (net_peak is not None and net_peak > net_limit and susp_peak is True) else "MEDIUM",
            "condition": f"unusual_network_connections > {net_limit} OR suspicious_activity == True",
            "status": "TRIGGERED",
            "explanation": f"Anomaly detected: {', '.join(reasons)}. Further security investigation required.",
            "recommended_action": "Inspect outbound/inbound flows, check IDS/firewall logs, and isolate affected host if C2 traffic is confirmed.",
            "evidence_used": f"unusual_network_connections={net_peak if net_peak is not None else 'Missing'}, suspicious_activity={susp_peak if susp_peak is not None else 'Missing'}",
        })
    else:
        results.append({
            "policy_id": "POL-04",
            "policy_name": "Unusual Network & Suspicious Activity",
            "category": "security",
            "severity": "MEDIUM",
            "condition": f"unusual_network_connections > {net_limit} OR suspicious_activity == True",
            "status": "PASS",
            "explanation": "No threshold-breaching unusual network connections or suspicious activity flags detected.",
            "recommended_action": "Maintain normal network intrusion monitoring.",
            "evidence_used": f"unusual_network_connections={net_peak if net_peak is not None else 'Missing'}, suspicious_activity={susp_peak if susp_peak is not None else 'Missing'}",
        })

    # POL-05: Low evidence confidence -> require manual review
    min_conf = cfg["min_evidence_confidence"]
    if evidence_confidence < min_conf:
        results.append({
            "policy_id": "POL-05",
            "policy_name": "Low Evidence Confidence Manual Review",
            "category": "governance",
            "severity": "MEDIUM",
            "condition": f"evidence_confidence < {min_conf:.0f}",
            "status": "TRIGGERED",
            "explanation": f"Evidence confidence is {evidence_confidence:.1f}/100 (below {min_conf:.0f}) due to missing, unreliable, or conflicting data.",
            "recommended_action": "Require manual analyst review and gather corroborating telemetry before closure.",
            "evidence_used": f"evidence_confidence = {evidence_confidence:.1f}/100",
        })
    else:
        results.append({
            "policy_id": "POL-05",
            "policy_name": "Low Evidence Confidence Manual Review",
            "category": "governance",
            "severity": "MEDIUM",
            "condition": f"evidence_confidence < {min_conf:.0f}",
            "status": "PASS",
            "explanation": f"Evidence confidence ({evidence_confidence:.1f}/100) meets the minimum threshold (>= {min_conf:.0f}).",
            "recommended_action": "Evidence quality sufficient for decisioning.",
            "evidence_used": f"evidence_confidence = {evidence_confidence:.1f}/100",
        })

    # POL-06: Critical evidence conflict hold
    if critical_conflicts_count > 0:
        conflict_attrs = ", ".join(c["attribute"] for c in conflicts if c["is_critical"])
        results.append({
            "policy_id": "POL-06",
            "policy_name": "Critical Evidence Conflict Hold",
            "category": "governance",
            "severity": "HIGH",
            "condition": "critical_conflicts_count > 0",
            "status": "TRIGGERED",
            "explanation": f"Detected {critical_conflicts_count} critical evidence conflict(s) on [{conflict_attrs}]. Incident cannot be auto-resolved.",
            "recommended_action": "Do not mark resolved; verify ground truth directly on host/SIEM and reconcile conflicting sources.",
            "evidence_used": f"critical_conflicts = {critical_conflicts_count} ({conflict_attrs})",
        })
    else:
        results.append({
            "policy_id": "POL-06",
            "policy_name": "Critical Evidence Conflict Hold",
            "category": "governance",
            "severity": "HIGH",
            "condition": "critical_conflicts_count > 0",
            "status": "PASS",
            "explanation": "No critical conflicts detected across evidence sources.",
            "recommended_action": "No conflict reconciliation hold required.",
            "evidence_used": "critical_conflicts = 0",
        })

    # POL-07: Severe service latency degradation
    rt_peak, rt_cons, _ = _metric_value_for_policy(metrics, "response_time_ms")
    rt_limit = cfg["response_time_severe_ms"]
    if rt_peak is not None and rt_peak > rt_limit:
        results.append({
            "policy_id": "POL-07",
            "policy_name": "Severe Response Latency Degradation",
            "category": "security",
            "severity": "MEDIUM",
            "condition": f"response_time_ms > {rt_limit:.0f} ms",
            "status": "TRIGGERED",
            "explanation": f"Response time reached {rt_peak} ms (consensus: {rt_cons} ms), exceeding {rt_limit:.0f} ms.",
            "recommended_action": "Investigate service availability, upstream dependencies, and potential DDoS/resource starvation.",
            "evidence_used": f"response_time_ms = {rt_peak} ms",
        })
    else:
        results.append({
            "policy_id": "POL-07",
            "policy_name": "Severe Response Latency Degradation",
            "category": "security",
            "severity": "MEDIUM",
            "condition": f"response_time_ms > {rt_limit:.0f} ms",
            "status": "PASS",
            "explanation": (
                f"Response time ({rt_peak} ms) is within normal latency bounds (<= {rt_limit:.0f} ms)."
                if rt_peak is not None
                else "Response time not reported (missing evidence; policy not triggered)."
            ),
            "recommended_action": "No immediate latency action required.",
            "evidence_used": f"response_time_ms = {rt_peak if rt_peak is not None else 'Missing'}",
        })

    triggered = [p for p in results if p["status"] == "TRIGGERED"]
    return {
        "policies": results,
        "triggered_policies": triggered,
        "triggered_count": len(triggered),
        "passed_count": len(results) - len(triggered),
    }
