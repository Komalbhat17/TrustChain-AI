"""
ai_explainer.py
---------------
Connects to the Groq API via python-dotenv to generate concise, structured
human-readable explanations of already-computed deterministic decisions.

The LLM NEVER computes scores, alters policies, or overrides decisions.
If the Groq API key is missing or the service fails, TrustChain AI gracefully
falls back to a deterministic rule-based explanation.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from dotenv import load_dotenv

try:
    from groq import Groq
except ImportError:  # pragma: no cover
    Groq = None  # type: ignore


DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile"


def is_groq_configured() -> bool:
    """Return True if a non-placeholder GROQ_API_KEY is present in environment/.env."""
    load_dotenv(override=False)
    key = os.getenv("GROQ_API_KEY", "").strip()
    return bool(key) and key != "your_groq_api_key_here"


def generate_rule_based_explanation(assessment: Dict[str, Any]) -> str:
    """
    Deterministic 6-section fallback explanation generated purely from
    computed TrustChain AI outputs when Groq is unavailable.
    """
    details = assessment["incident_details"]
    ea = assessment["evidence_analysis"]
    ra = assessment["risk_assessment"]
    ca = assessment["confidence_assessment"]
    pe = assessment["policy_evaluation"]
    decision = assessment["final_decision"]
    rationale = assessment["decision_rationale"]
    actions = assessment["recommended_actions"]

    # Important evidence highlights
    metrics = ea["effective_metrics"]
    ev_lines: List[str] = []
    for attr, info in metrics.items():
        label = attr.replace("_", " ").title()
        if info["present"]:
            conflict_tag = " *(conflicting sources)*" if info["has_conflict"] else ""
            ev_lines.append(f"- **{label}**: {info['consensus_value']}{conflict_tag} ({info['sources_count']} source(s))")
        else:
            ev_lines.append(f"- **{label}**: Missing")

    # Detected risks
    risk_lines = [
        f"- **{f['factor']}**: +{f['points']}/{f['max_points']} pts — {f['reason']}"
        for f in ra["risk_factors"]
        if f["points"] > 0
    ]
    if not risk_lines:
        risk_lines = ["- No elevated telemetry risk factors exceeded baseline thresholds."]

    triggered = pe["triggered_policies"]
    if triggered:
        risk_lines.append(
            "- **Triggered Policies**: " + ", ".join(f"{p['policy_id']} ({p['policy_name']})" for p in triggered)
        )

    # Evidence limitations
    limit_lines: List[str] = []
    if ea["missing_evidence"]:
        missing_names = ", ".join(m["label"] for m in ea["missing_evidence"])
        limit_lines.append(f"- **Missing Telemetry**: {missing_names}")
    if ea["conflicts"]:
        for c in ea["conflicts"]:
            limit_lines.append(f"- **Conflict ({c['attribute_label']})**: {c['disagreement_summary']}")
    if ea["low_reliability_sources"]:
        low_names = ", ".join(
            f"{s['source_name']} ({s['reliability_score']:.2f})" for s in ea["low_reliability_sources"]
        )
        limit_lines.append(f"- **Low-Reliability Sources**: {low_names}")
    if ea["duplicate_records"]:
        limit_lines.append(f"- **Duplicates Filtered**: {len(ea['duplicate_records'])} duplicate record(s) excluded.")
    if ea["invalid_records"]:
        limit_lines.append(f"- **Invalid Records Rejected**: {len(ea['invalid_records'])} invalid record(s) excluded.")
    if not limit_lines:
        limit_lines.append("- No significant evidence gaps, conflicts, or reliability issues detected.")

    rationale_text = " ".join(rationale)
    actions_text = "\n".join(f"- {a}" for a in actions)

    return (
        f"### 1. Incident Summary\n"
        f"**{details['title']}** (Source: {details['incident_source']}, Reliability: {details['source_reliability']:.2f}). "
        f"{details['description']}\n\n"
        f"### 2. Important Evidence\n"
        + "\n".join(ev_lines)
        + f"\n\n### 3. Detected Risks\n"
        f"Deterministic Risk Score: **{ra['risk_score']}/100 ({ra['risk_category']})**\n"
        + "\n".join(risk_lines)
        + f"\n\n### 4. Evidence Limitations\n"
        f"Evidence Confidence: **{ca['evidence_confidence']}/100 ({ca['confidence_category']})**\n"
        + "\n".join(limit_lines)
        + f"\n\n### 5. Reason for the Final Decision\n"
        f"**Final Decision: `{decision}`**\n\n{rationale_text}\n\n"
        f"### 6. Recommended Next Steps\n"
        + actions_text
    )


def _build_llm_context(assessment: Dict[str, Any]) -> str:
    """Serialize only calculated deterministic facts for the Groq explainer."""
    ea = assessment["evidence_analysis"]
    compact = {
        "incident_details": assessment["incident_details"],
        "effective_metrics": ea["effective_metrics"],
        "sources_summary": ea["sources_summary"],
        "missing_evidence": [m["label"] for m in ea["missing_evidence"]],
        "detected_conflicts": [
            {
                "attribute": c["attribute_label"],
                "is_critical": c["is_critical"],
                "summary": c["disagreement_summary"],
                "reported_values": c["reported_values"],
            }
            for c in ea["conflicts"]
        ],
        "duplicate_count": len(ea["duplicate_records"]),
        "invalid_count": len(ea["invalid_records"]),
        "risk_score": assessment["risk_assessment"]["risk_score"],
        "risk_category": assessment["risk_assessment"]["risk_category"],
        "risk_factors": [
            f"{f['factor']}: {f['points']}/{f['max_points']} ({f['reason']})"
            for f in assessment["risk_assessment"]["risk_factors"]
        ],
        "evidence_confidence": assessment["confidence_assessment"]["evidence_confidence"],
        "confidence_category": assessment["confidence_assessment"]["confidence_category"],
        "triggered_policies": [
            {
                "policy_id": p["policy_id"],
                "policy_name": p["policy_name"],
                "severity": p["severity"],
                "explanation": p["explanation"],
            }
            for p in assessment["policy_evaluation"]["triggered_policies"]
        ],
        "final_decision": assessment["final_decision"],
        "decision_rationale": assessment["decision_rationale"],
        "recommended_actions": assessment["recommended_actions"],
    }
    return json.dumps(compact, indent=2, ensure_ascii=False)


def generate_ai_explanation(assessment: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generate a concise 6-section explanation via Groq API if available,
    falling back safely to deterministic rule-based explanation on any error.
    Never exposes or returns GROQ_API_KEY.
    """
    load_dotenv(override=False)
    api_key = os.getenv("GROQ_API_KEY", "").strip()
    model_name = os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip() or DEFAULT_GROQ_MODEL

    if not api_key or api_key == "your_groq_api_key_here":
        return {
            "explanation": generate_rule_based_explanation(assessment),
            "mode": "rule_based_fallback",
            "model": "deterministic-template",
            "notice": "Groq API key not configured; using deterministic rule-based explanation.",
        }

    if Groq is None:
        return {
            "explanation": generate_rule_based_explanation(assessment),
            "mode": "rule_based_fallback",
            "model": "deterministic-template",
            "notice": "Groq SDK unavailable; using deterministic rule-based explanation.",
        }

    system_prompt = (
        "You are an IT security audit explainer for TrustChain AI. "
        "Your ONLY job is to explain the already-computed deterministic decision clearly and concisely. "
        "NEVER alter, contradict, or override the risk_score, evidence_confidence, triggered_policies, or final_decision. "
        "Do not invent evidence or claim the risk score is a calibrated probability. "
        "Format your response in Markdown with these exact 6 headings:\n"
        "### 1. Incident Summary\n"
        "### 2. Important Evidence\n"
        "### 3. Detected Risks\n"
        "### 4. Evidence Limitations\n"
        "### 5. Reason for the Final Decision\n"
        "### 6. Recommended Next Steps"
    )
    user_prompt = (
        "Explain the following deterministic incident evaluation:\n\n"
        f"{_build_llm_context(assessment)}"
    )

    try:
        client = Groq(api_key=api_key, timeout=15.0)
        response = client.chat.completions.create(
            model=model_name,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.2,
            max_tokens=700,
        )
        content = (response.choices[0].message.content or "").strip()
        if not content:
            raise ValueError("Empty response returned by Groq API.")
        return {
            "explanation": content,
            "mode": "groq_llm",
            "model": model_name,
            "notice": f"AI explanation generated via Groq ({model_name}) from deterministic audit outputs.",
        }
    except Exception:
        # Deliberately omit raw exception string in case any SDK detail echoes headers/tokens
        return {
            "explanation": generate_rule_based_explanation(assessment),
            "mode": "rule_based_fallback",
            "model": "deterministic-template",
            "notice": "Groq API request failed or timed out; safely fell back to deterministic rule-based explanation.",
        }
