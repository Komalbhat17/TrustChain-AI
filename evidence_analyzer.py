"""
evidence_analyzer.py
--------------------
Validates IT incident inputs and supplemental evidence records, detects missing,
invalid, duplicate, and conflicting evidence, evaluates source reliability,
and preserves full evidence provenance for TrustChain AI.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import math
import re
from typing import Any, Dict, List, Optional, Tuple


CORE_ATTRIBUTES: Dict[str, Dict[str, Any]] = {
    "cpu_utilization": {
        "label": "CPU Utilization (%)",
        "type": "float",
        "min": 0.0,
        "max": 100.0,
        "unit": "%",
        "conflict_tolerance": 5.0,
        "critical_threshold": 90.0,
        "critical_spread": 25.0,
    },
    "memory_utilization": {
        "label": "Memory Utilization (%)",
        "type": "float",
        "min": 0.0,
        "max": 100.0,
        "unit": "%",
        "conflict_tolerance": 5.0,
        "critical_threshold": 90.0,
        "critical_spread": 25.0,
    },
    "failed_logins": {
        "label": "Failed Login Attempts",
        "type": "int",
        "min": 0,
        "max": 1_000_000,
        "unit": "attempts",
        "conflict_tolerance": 2,
        "critical_threshold": 10,
        "critical_spread": 10,
    },
    "response_time_ms": {
        "label": "Average Response Time (ms)",
        "type": "float",
        "min": 0.0,
        "max": 3_600_000.0,
        "unit": "ms",
        "conflict_tolerance": 100.0,
        "critical_threshold": 2000.0,
        "critical_spread": 1500.0,
    },
    "unusual_network_connections": {
        "label": "Unusual Network Connections",
        "type": "int",
        "min": 0,
        "max": 1_000_000,
        "unit": "connections",
        "conflict_tolerance": 1,
        "critical_threshold": 3,
        "critical_spread": 5,
    },
    "suspicious_activity": {
        "label": "Suspicious Activity Indicator",
        "type": "bool",
        "unit": "flag",
    },
}

ATTRIBUTE_ALIASES: Dict[str, str] = {
    "cpu": "cpu_utilization",
    "cpu_usage": "cpu_utilization",
    "cpu_utilization": "cpu_utilization",
    "cpu utilization": "cpu_utilization",
    "memory": "memory_utilization",
    "memory_usage": "memory_utilization",
    "memory_utilization": "memory_utilization",
    "memory utilization": "memory_utilization",
    "failed_logins": "failed_logins",
    "failed_login_attempts": "failed_logins",
    "failed logins": "failed_logins",
    "response_time": "response_time_ms",
    "response_time_ms": "response_time_ms",
    "latency": "response_time_ms",
    "average_response_time": "response_time_ms",
    "unusual_network_connections": "unusual_network_connections",
    "network_connections": "unusual_network_connections",
    "unusual_connections": "unusual_network_connections",
    "suspicious_activity": "suspicious_activity",
    "suspicious": "suspicious_activity",
}

SOURCE_TYPES = [
    "Monitoring System",
    "Security Log",
    "Administrator Report",
    "Network IDS",
    "Endpoint Agent",
    "User Ticket",
    "Automated Scanner",
    "Other",
]

LOW_RELIABILITY_THRESHOLD = 0.60


def sanitize_text(value: Any, max_len: int = 1000) -> str:
    """Clean control characters and bound length for user-provided text."""
    if value is None:
        return ""
    text = str(value)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text).strip()
    return text[:max_len]


def normalize_attribute(attr: Any) -> str:
    """Normalize an evidence attribute name to canonical snake_case."""
    cleaned = sanitize_text(attr, max_len=100).lower()
    if cleaned in ATTRIBUTE_ALIASES:
        return ATTRIBUTE_ALIASES[cleaned]
    snake = re.sub(r"[^a-z0-9]+", "_", cleaned).strip("_")
    return ATTRIBUTE_ALIASES.get(snake, snake)


def parse_timestamp(ts: Any) -> Tuple[Optional[str], Optional[str]]:
    """Validate and normalize an ISO-like timestamp string. Returns (iso_str, error)."""
    if ts is None or str(ts).strip() == "":
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), None
    raw = sanitize_text(ts, max_len=64)
    normalized_input = raw.replace(" ", "T")
    if normalized_input.endswith("Z"):
        normalized_input = normalized_input[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized_input)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), None
    except ValueError:
        return None, f"Invalid timestamp format: '{raw}'. Use ISO format (e.g. 2026-12-08T14:30:00Z)."


def parse_bool(val: Any) -> Tuple[Optional[bool], Optional[str]]:
    """Parse boolean evidence strictly without mistaking empty values for False."""
    if isinstance(val, bool):
        return val, None
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        if val == 1:
            return True, None
        if val == 0:
            return False, None
        return None, f"Invalid boolean value '{val}'."
    text = sanitize_text(val, max_len=32).lower()
    if text in {"true", "yes", "1", "detected", "present", "y"}:
        return True, None
    if text in {"false", "no", "0", "none_detected", "absent", "n"}:
        return False, None
    return None, f"Invalid boolean value '{val}'. Expected True/False or Yes/No."


def parse_attribute_value(attribute: str, raw_value: Any) -> Tuple[Any, Optional[str]]:
    """Validate and coerce an evidence value according to its attribute schema."""
    if raw_value is None or (isinstance(raw_value, str) and raw_value.strip() == ""):
        return None, "Evidence value is empty."

    spec = CORE_ATTRIBUTES.get(attribute)
    if spec is None:
        cleaned = sanitize_text(raw_value, max_len=250)
        if not cleaned:
            return None, "Custom evidence value cannot be blank."
        return cleaned, None

    expected_type = spec["type"]
    if expected_type == "bool":
        return parse_bool(raw_value)

    if expected_type == "float":
        if isinstance(raw_value, bool):
            return None, f"{spec['label']} requires a number, got boolean."
        try:
            num = float(raw_value)
        except (TypeError, ValueError):
            return None, f"{spec['label']} must be a valid number (got '{raw_value}')."
        if math.isnan(num) or math.isinf(num):
            return None, f"{spec['label']} must be a finite number."
        if num < spec["min"] or num > spec["max"]:
            return None, (
                f"{spec['label']} must be between {spec['min']} and {spec['max']} "
                f"(got {num})."
            )
        return round(num, 2), None

    if expected_type == "int":
        if isinstance(raw_value, bool):
            return None, f"{spec['label']} requires a whole number, got boolean."
        try:
            fnum = float(raw_value)
        except (TypeError, ValueError):
            return None, f"{spec['label']} must be a whole number (got '{raw_value}')."
        if math.isnan(fnum) or math.isinf(fnum) or not fnum.is_integer():
            return None, f"{spec['label']} must be an integer without decimals (got '{raw_value}')."
        inum = int(fnum)
        if inum < spec["min"] or inum > spec["max"]:
            return None, (
                f"{spec['label']} must be between {spec['min']} and {spec['max']} "
                f"(got {inum})."
            )
        return inum, None

    return sanitize_text(raw_value), None


def validate_reliability(score: Any) -> Tuple[Optional[float], Optional[str]]:
    """Validate a source reliability score in [0.0, 1.0]."""
    if score is None or (isinstance(score, str) and score.strip() == ""):
        return None, "Reliability score is required."
    if isinstance(score, bool):
        return None, "Reliability score must be numeric between 0.0 and 1.0."
    try:
        val = float(score)
    except (TypeError, ValueError):
        return None, f"Reliability score must be numeric (got '{score}')."
    if math.isnan(val) or math.isinf(val) or val < 0.0 or val > 1.0:
        return None, f"Reliability score must be between 0.0 and 1.0 (got {val})."
    return round(val, 3), None


@dataclass
class EvidenceRecord:
    evidence_id: str
    attribute: str
    value: Any
    source_name: str
    source_type: str
    timestamp: str
    reliability_score: float
    origin: str
    status: str = "valid"
    validation_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def validate_incident_payload(payload: Dict[str, Any]) -> Tuple[List[str], Dict[str, Any]]:
    """
    Validate top-level incident fields before analysis.
    Returns (list_of_errors, sanitized_payload).
    """
    errors: List[str] = []
    title = sanitize_text(payload.get("title", ""), max_len=180)
    description = sanitize_text(payload.get("description", ""), max_len=2000)
    incident_source = sanitize_text(payload.get("incident_source", ""), max_len=120)
    source_type = sanitize_text(payload.get("source_type", "Monitoring System"), max_len=60) or "Monitoring System"

    if not title:
        errors.append("Incident title is required.")
    if not description:
        errors.append("Incident description is required.")
    if not incident_source:
        errors.append("Primary incident source is required.")

    rel_val, rel_err = validate_reliability(payload.get("source_reliability"))
    if rel_err:
        errors.append(f"Primary source reliability error: {rel_err}")

    ts_val, ts_err = parse_timestamp(payload.get("timestamp"))
    if ts_err:
        errors.append(ts_err)

    validated_metrics: Dict[str, Any] = {}
    for attr in CORE_ATTRIBUTES:
        raw = payload.get(attr)
        if raw is None or (isinstance(raw, str) and raw.strip() == ""):
            validated_metrics[attr] = None  # Explicit missing evidence
        else:
            parsed, err = parse_attribute_value(attr, raw)
            if err:
                errors.append(err)
            else:
                validated_metrics[attr] = parsed

    sanitized = {
        "title": title,
        "description": description,
        "incident_source": incident_source,
        "source_type": source_type,
        "source_reliability": rel_val if rel_val is not None else 0.0,
        "timestamp": ts_val or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        **validated_metrics,
        "evidence_records": payload.get("evidence_records") or [],
    }
    return errors, sanitized


def _detect_attribute_conflict(attribute: str, records: List[EvidenceRecord]) -> Optional[Dict[str, Any]]:
    """Check whether multiple valid, non-duplicate records for an attribute disagree."""
    if len(records) < 2:
        return None

    spec = CORE_ATTRIBUTES.get(attribute)
    values = [r.value for r in records]

    if spec and spec["type"] in {"float", "int"}:
        nums = [float(v) for v in values]
        min_v, max_v = min(nums), max(nums)
        spread = round(max_v - min_v, 2)
        base_tol = float(spec["conflict_tolerance"])
        if attribute in {"failed_logins", "unusual_network_connections"}:
            tolerance = max(base_tol, 0.15 * max_v)
        elif attribute == "response_time_ms":
            tolerance = max(base_tol, 0.20 * max_v)
        else:
            tolerance = base_tol

        if spread <= tolerance:
            return None

        threshold = float(spec["critical_threshold"])
        crosses_threshold = (min_v <= threshold < max_v)
        is_critical = crosses_threshold or (spread >= float(spec["critical_spread"]))
        unit = spec.get("unit", "")
        summary = (
            f"Conflicting {spec['label']} reports: values range from {min_v:g} {unit} "
            f"to {max_v:g} {unit} (spread: {spread:g} {unit})."
        )
        if crosses_threshold:
            summary += f" Disagreement crosses the critical policy threshold ({threshold:g} {unit})."
    elif spec and spec["type"] == "bool":
        distinct = {bool(v) for v in values}
        if len(distinct) < 2:
            return None
        is_critical = True
        spread = 1.0
        summary = f"Conflicting {spec['label']} reports: sources report both True and False."
    else:
        distinct = {str(v).strip().lower() for v in values}
        if len(distinct) < 2:
            return None
        is_critical = False
        spread = float(len(distinct))
        summary = f"Conflicting reports for '{attribute}': sources report different values ({', '.join(sorted({str(v) for v in values}))})."

    return {
        "attribute": attribute,
        "attribute_label": spec["label"] if spec else attribute.replace("_", " ").title(),
        "is_critical": is_critical,
        "spread": spread,
        "disagreement_summary": summary,
        "reported_values": [
            {
                "evidence_id": r.evidence_id,
                "value": r.value,
                "source_name": r.source_name,
                "source_type": r.source_type,
                "timestamp": r.timestamp,
                "reliability_score": r.reliability_score,
            }
            for r in records
        ],
    }


def analyze_evidence(sanitized_payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Analyze primary incident telemetry and supplemental evidence records.
    Returns structured evidence analysis including provenance, missing/invalid/duplicate
    detection, conflicts, source reliability summary, and consolidated effective metrics.
    """
    all_records: List[EvidenceRecord] = []
    valid_records: List[EvidenceRecord] = []
    invalid_records: List[EvidenceRecord] = []
    duplicate_records: List[EvidenceRecord] = []

    seen_keys = set()
    counter = 1

    def _register_record(
        attr_raw: Any,
        val_raw: Any,
        source_name_raw: Any,
        source_type_raw: Any,
        ts_raw: Any,
        rel_raw: Any,
        origin: str,
    ) -> None:
        nonlocal counter
        ev_id = f"EV-{counter:03d}"
        counter += 1

        attr = normalize_attribute(attr_raw)
        source_name = sanitize_text(source_name_raw, max_len=120)
        source_type = sanitize_text(source_type_raw, max_len=60) or "Other"

        errors: List[str] = []
        if not attr:
            errors.append("Missing attribute name.")
        if not source_name:
            errors.append("Missing source name.")

        parsed_val, val_err = parse_attribute_value(attr, val_raw)
        if val_err:
            errors.append(val_err)

        parsed_ts, ts_err = parse_timestamp(ts_raw)
        if ts_err:
            errors.append(ts_err)

        parsed_rel, rel_err = validate_reliability(rel_raw)
        if rel_err:
            errors.append(rel_err)

        if errors:
            rec = EvidenceRecord(
                evidence_id=ev_id,
                attribute=attr or str(attr_raw),
                value=val_raw,
                source_name=source_name or "Unknown",
                source_type=source_type,
                timestamp=parsed_ts or "",
                reliability_score=parsed_rel if parsed_rel is not None else 0.0,
                origin=origin,
                status="invalid",
                validation_error=" | ".join(errors),
            )
            all_records.append(rec)
            invalid_records.append(rec)
            return

        dedup_val = str(parsed_val).lower() if isinstance(parsed_val, (bool, str)) else f"{float(parsed_val):.4f}"
        dedup_key = (attr, dedup_val, source_name.lower())
        if dedup_key in seen_keys:
            rec = EvidenceRecord(
                evidence_id=ev_id,
                attribute=attr,
                value=parsed_val,
                source_name=source_name,
                source_type=source_type,
                timestamp=parsed_ts,
                reliability_score=parsed_rel,
                origin=origin,
                status="duplicate",
                validation_error="Duplicate attribute/value from the same source; excluded from weighting.",
            )
            all_records.append(rec)
            duplicate_records.append(rec)
            return

        seen_keys.add(dedup_key)
        rec = EvidenceRecord(
            evidence_id=ev_id,
            attribute=attr,
            value=parsed_val,
            source_name=source_name,
            source_type=source_type,
            timestamp=parsed_ts,
            reliability_score=parsed_rel,
            origin=origin,
            status="valid",
        )
        all_records.append(rec)
        valid_records.append(rec)

    # 1. Convert reported primary form telemetry into traceable evidence records
    for attr in CORE_ATTRIBUTES:
        val = sanitized_payload.get(attr)
        if val is not None:
            _register_record(
                attr_raw=attr,
                val_raw=val,
                source_name_raw=sanitized_payload.get("incident_source"),
                source_type_raw=sanitized_payload.get("source_type", "Monitoring System"),
                ts_raw=sanitized_payload.get("timestamp"),
                rel_raw=sanitized_payload.get("source_reliability"),
                origin="primary_form",
            )

    # 2. Register supplemental evidence records
    for raw_rec in sanitized_payload.get("evidence_records", []):
        if not isinstance(raw_rec, dict):
            continue
        _register_record(
            attr_raw=raw_rec.get("attribute"),
            val_raw=raw_rec.get("value"),
            source_name_raw=raw_rec.get("source_name"),
            source_type_raw=raw_rec.get("source_type", "Other"),
            ts_raw=raw_rec.get("timestamp"),
            rel_raw=raw_rec.get("reliability_score"),
            origin="supplemental_record",
        )

    # 3. Group valid records by attribute
    by_attr: Dict[str, List[EvidenceRecord]] = {}
    for rec in valid_records:
        by_attr.setdefault(rec.attribute, []).append(rec)

    # 4. Missing core evidence detection (strictly distinguishes missing from 0/False)
    missing_evidence: List[Dict[str, str]] = []
    for attr, spec in CORE_ATTRIBUTES.items():
        if attr not in by_attr:
            missing_evidence.append(
                {
                    "attribute": attr,
                    "label": spec["label"],
                    "reason": "No valid evidence provided for this telemetry attribute.",
                }
            )

    # 5. Conflicting evidence detection
    conflicts: List[Dict[str, Any]] = []
    conflicted_attributes = set()
    for attr, recs in by_attr.items():
        conflict = _detect_attribute_conflict(attr, recs)
        if conflict:
            conflicts.append(conflict)
            conflicted_attributes.add(attr)

    # 6. Consolidate effective metrics transparently
    effective_metrics: Dict[str, Dict[str, Any]] = {}
    for attr in CORE_ATTRIBUTES:
        recs = by_attr.get(attr, [])
        if not recs:
            effective_metrics[attr] = {
                "present": False,
                "consensus_value": None,
                "peak_value": None,
                "highest_reliability_value": None,
                "sources_count": 0,
                "has_conflict": False,
            }
            continue

        spec = CORE_ATTRIBUTES[attr]
        best_rec = max(recs, key=lambda r: r.reliability_score)
        if spec["type"] == "bool":
            true_weight = sum(r.reliability_score for r in recs if bool(r.value))
            false_weight = sum(r.reliability_score for r in recs if not bool(r.value))
            consensus = true_weight >= false_weight if (true_weight + false_weight) > 0 else any(bool(r.value) for r in recs)
            peak = any(bool(r.value) for r in recs)
        else:
            total_w = sum(r.reliability_score for r in recs)
            if total_w > 0:
                weighted_mean = sum(float(r.value) * r.reliability_score for r in recs) / total_w
            else:
                weighted_mean = sum(float(r.value) for r in recs) / len(recs)
            consensus = int(round(weighted_mean)) if spec["type"] == "int" else round(weighted_mean, 2)
            max_val = max(float(r.value) for r in recs)
            peak = int(max_val) if spec["type"] == "int" else round(max_val, 2)

        effective_metrics[attr] = {
            "present": True,
            "consensus_value": consensus,
            "peak_value": peak,
            "highest_reliability_value": best_rec.value,
            "sources_count": len(recs),
            "has_conflict": attr in conflicted_attributes,
        }

    # 7. Source reliability evaluation across distinct sources in valid records
    sources_map: Dict[str, Dict[str, Any]] = {}
    for rec in valid_records:
        key = rec.source_name.lower()
        if key not in sources_map:
            sources_map[key] = {
                "source_name": rec.source_name,
                "source_type": rec.source_type,
                "reliability_score": rec.reliability_score,
                "records_count": 1,
                "is_low_reliability": rec.reliability_score < LOW_RELIABILITY_THRESHOLD,
            }
        else:
            existing = sources_map[key]
            n = existing["records_count"]
            existing["reliability_score"] = round(
                (existing["reliability_score"] * n + rec.reliability_score) / (n + 1), 3
            )
            existing["records_count"] = n + 1
            existing["is_low_reliability"] = existing["reliability_score"] < LOW_RELIABILITY_THRESHOLD

    sources_summary = list(sources_map.values())
    if valid_records:
        avg_reliability = round(
            sum(r.reliability_score for r in valid_records) / len(valid_records), 3
        )
    else:
        avg_reliability = 0.0

    low_reliability_sources = [s for s in sources_summary if s["is_low_reliability"]]
    present_core_count = sum(1 for attr in CORE_ATTRIBUTES if effective_metrics[attr]["present"])
    critical_conflicts_count = sum(1 for c in conflicts if c["is_critical"])

    return {
        "all_records": [r.to_dict() for r in all_records],
        "valid_records": [r.to_dict() for r in valid_records],
        "invalid_records": [r.to_dict() for r in invalid_records],
        "duplicate_records": [r.to_dict() for r in duplicate_records],
        "missing_evidence": missing_evidence,
        "conflicts": conflicts,
        "critical_conflicts_count": critical_conflicts_count,
        "effective_metrics": effective_metrics,
        "sources_summary": sources_summary,
        "low_reliability_sources": low_reliability_sources,
        "avg_source_reliability": avg_reliability,
        "present_core_count": present_core_count,
        "total_core_count": len(CORE_ATTRIBUTES),
        "completeness_ratio": round(present_core_count / len(CORE_ATTRIBUTES), 3),
    }
