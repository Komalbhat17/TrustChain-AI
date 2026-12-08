"""
app.py
------
TrustChain AI - Self-Auditing AI-Powered IT Incident Decision Engine.
Main Streamlit web application, dark cybersecurity analytics dashboard,
interactive visualizations, NetworkX evidence graph, audit history, and feedback loop.
"""

from __future__ import annotations

from datetime import datetime, timezone
import html
import json
from pathlib import Path
from typing import Any, Dict, List

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from ai_explainer import generate_ai_explanation, is_groq_configured
from audit_db import (
    AuditDatabaseError,
    OUTCOME_OPTIONS,
    build_machine_readable_audit_record,
    get_feedback_performance_summary,
    get_incident_audit,
    init_db,
    list_feedback,
    list_incidents,
    save_incident_audit,
    submit_feedback,
)
from decision_engine import DECISION_HIGH, DECISION_LOW, DECISION_MEDIUM, evaluate_incident
from evidence_analyzer import CORE_ATTRIBUTES, SOURCE_TYPES
from sample_data import SAMPLE_INCIDENTS, get_sample_by_key


# ---------------------------------------------------------------------------
# Page Config & Dark Cybersecurity Theme Styling
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="TrustChain AI | Self-Auditing Incident Engine",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = """
<style>
    .stApp {
        background: radial-gradient(circle at top right, #1b1636 0%, #0B0D17 48%, #080A12 100%);
        color: #F3F4F6;
    }
    section[data-testid="stSidebar"] {
        background-color: #101324;
        border-right: 1px solid #262B47;
    }
    .tc-card {
        background: linear-gradient(145deg, #14182D 0%, #101325 100%);
        border: 1px solid #2A3052;
        border-radius: 14px;
        padding: 18px 20px;
        margin-bottom: 14px;
        box-shadow: 0 6px 20px rgba(0, 0, 0, 0.28);
    }
    .tc-kpi-title {
        font-size: 0.78rem;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: #9CA3AF;
        margin-bottom: 6px;
    }
    .tc-kpi-value {
        font-size: 1.9rem;
        font-weight: 700;
        color: #F9FAFB;
        line-height: 1.15;
    }
    .tc-kpi-sub {
        font-size: 0.8rem;
        color: #9CA3AF;
        margin-top: 6px;
    }
    .tc-banner {
        border-radius: 14px;
        padding: 18px 22px;
        margin: 12px 0 18px 0;
        border-left: 6px solid #8B5CF6;
        background: #161A30;
    }
    .tc-banner-high {
        border-left-color: #EF4444;
        background: linear-gradient(90deg, rgba(239,68,68,0.18) 0%, #161A30 65%);
        border-top: 1px solid rgba(239,68,68,0.35);
        border-right: 1px solid rgba(239,68,68,0.2);
        border-bottom: 1px solid rgba(239,68,68,0.2);
    }
    .tc-banner-medium {
        border-left-color: #F59E0B;
        background: linear-gradient(90deg, rgba(245,158,11,0.18) 0%, #161A30 65%);
        border-top: 1px solid rgba(245,158,11,0.35);
        border-right: 1px solid rgba(245,158,11,0.2);
        border-bottom: 1px solid rgba(245,158,11,0.2);
    }
    .tc-banner-low {
        border-left-color: #10B981;
        background: linear-gradient(90deg, rgba(16,185,129,0.18) 0%, #161A30 65%);
        border-top: 1px solid rgba(16,185,129,0.35);
        border-right: 1px solid rgba(16,185,129,0.2);
        border-bottom: 1px solid rgba(16,185,129,0.2);
    }
    .tc-badge {
        display: inline-block;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.75rem;
        font-weight: 600;
        letter-spacing: 0.04em;
    }
    .tc-badge-purple { background: rgba(139,92,246,0.2); color: #C4B5FD; border: 1px solid #8B5CF6; }
    .tc-badge-green { background: rgba(16,185,129,0.2); color: #6EE7B7; border: 1px solid #10B981; }
    .tc-badge-amber { background: rgba(245,158,11,0.2); color: #FCD34D; border: 1px solid #F59E0B; }
    .tc-badge-red { background: rgba(239,68,68,0.2); color: #FCA5A5; border: 1px solid #EF4444; }
    .tc-conflict-box {
        background: rgba(245, 158, 11, 0.1);
        border: 1px solid rgba(245, 158, 11, 0.45);
        border-radius: 12px;
        padding: 14px 16px;
        margin-bottom: 10px;
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------------------------
def decision_color(decision: str) -> str:
    if decision == DECISION_HIGH:
        return "#EF4444"
    if decision == DECISION_MEDIUM:
        return "#F59E0B"
    return "#10B981"


def render_kpi_card(title: str, value: str, subtitle: str = "", accent: str = "#8B5CF6") -> None:
    st.markdown(
        f"""
        <div class="tc-card" style="border-top: 3px solid {accent};">
            <div class="tc-kpi-title">{html.escape(title)}</div>
            <div class="tc-kpi-value">{html.escape(value)}</div>
            <div class="tc-kpi-sub">{html.escape(subtitle)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def make_gauge_figure(title: str, value: float, high_is_bad: bool = True) -> go.Figure:
    if high_is_bad:
        steps = [
            {"range": [0, 35], "color": "rgba(16, 185, 129, 0.25)"},
            {"range": [35, 70], "color": "rgba(245, 158, 11, 0.25)"},
            {"range": [70, 100], "color": "rgba(239, 68, 68, 0.25)"},
        ]
        bar_color = "#EF4444" if value >= 70 else ("#F59E0B" if value >= 35 else "#10B981")
    else:
        steps = [
            {"range": [0, 50], "color": "rgba(239, 68, 68, 0.25)"},
            {"range": [50, 75], "color": "rgba(245, 158, 11, 0.25)"},
            {"range": [75, 100], "color": "rgba(16, 185, 129, 0.25)"},
        ]
        bar_color = "#10B981" if value >= 75 else ("#F59E0B" if value >= 50 else "#EF4444")

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=value,
            number={"suffix": "/100", "font": {"size": 28, "color": "#F9FAFB"}},
            title={"text": title, "font": {"size": 15, "color": "#D1D5DB"}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#9CA3AF"},
                "bar": {"color": bar_color},
                "bgcolor": "#0F1324",
                "borderwidth": 1,
                "bordercolor": "#2A3052",
                "steps": steps,
            },
        )
    )
    fig.update_layout(
        height=230,
        margin=dict(l=20, r=20, t=45, b=10),
        paper_bgcolor="rgba(0,0,0,0)",
        font={"color": "#F3F4F6"},
    )
    return fig


def build_evidence_relationship_graph(audit_record: Dict[str, Any]) -> go.Figure:
    """
    Build a NetworkX directed provenance graph directly from real audit data:
    Incident -> Evidence -> Source -> Policy -> Final Decision.
    """
    G = nx.DiGraph()
    inc_id = audit_record["incident_id"]
    decision = audit_record["final_decision"]

    # Layer 0: Incident
    G.add_node(
        inc_id,
        layer=0,
        kind="Incident",
        color="#8B5CF6",
        label=inc_id,
        hover=f"Incident: {audit_record['incident_details']['title']}",
    )

    # Layer 1: Valid & Duplicate/Invalid Evidence Records (cap display cleanly if huge)
    records = audit_record.get("evidence_records", [])[:18]
    for rec in records:
        ev_node = f"{rec['evidence_id']}"
        ev_label = f"{rec['evidence_id']}: {rec['attribute']}={rec['value']}"
        if len(ev_label) > 30:
            ev_label = ev_label[:27] + "..."
        ev_color = "#38BDF8" if rec["status"] == "valid" else ("#F59E0B" if rec["status"] == "duplicate" else "#EF4444")
        G.add_node(
            ev_node,
            layer=1,
            kind=f"Evidence ({rec['status']})",
            color=ev_color,
            label=ev_label,
            hover=f"{rec['evidence_id']} | {rec['attribute']}={rec['value']} | Status: {rec['status']} | {rec['timestamp']}",
        )
        G.add_edge(inc_id, ev_node)

        src_node = f"SRC::{rec['source_name']}"
        if src_node not in G:
            src_color = "#10B981" if rec["reliability_score"] >= 0.6 else "#F59E0B"
            G.add_node(
                src_node,
                layer=2,
                kind="Source",
                color=src_color,
                label=f"{rec['source_name']} ({rec['reliability_score']:.2f})",
                hover=f"Source: {rec['source_name']} ({rec['source_type']}) | Reliability: {rec['reliability_score']:.2f}",
            )
        G.add_edge(ev_node, src_node)

    # Layer 3: Policies (show triggered policies, plus summary if none triggered)
    policies = audit_record.get("policy_evaluation_results", [])
    triggered = [p for p in policies if p["status"] == "TRIGGERED"]
    shown_policies = triggered if triggered else policies[:3]

    source_nodes = [n for n, d in G.nodes(data=True) if d.get("layer") == 2]
    for pol in shown_policies:
        pol_node = pol["policy_id"]
        pol_color = "#EF4444" if pol["status"] == "TRIGGERED" and pol["severity"] == "HIGH" else (
            "#F59E0B" if pol["status"] == "TRIGGERED" else "#10B981"
        )
        G.add_node(
            pol_node,
            layer=3,
            kind=f"Policy ({pol['status']})",
            color=pol_color,
            label=f"{pol['policy_id']} [{pol['status']}]",
            hover=f"{pol['policy_id']}: {pol['policy_name']} | {pol['status']} | {pol['evidence_used']}",
        )
        for s_node in source_nodes:
            G.add_edge(s_node, pol_node)

    # Layer 4: Final Decision
    dec_node = "FINAL_DECISION"
    G.add_node(
        dec_node,
        layer=4,
        kind="Decision",
        color=decision_color(decision),
        label=decision,
        hover=f"Final Decision: {decision} | Risk: {audit_record['risk_score']}/100 | Conf: {audit_record['evidence_confidence']}/100",
    )
    for pol in shown_policies:
        G.add_edge(pol["policy_id"], dec_node)

    # Deterministic layered layout
    layers: Dict[int, List[str]] = {0: [], 1: [], 2: [], 3: [], 4: []}
    for node, data in G.nodes(data=True):
        layers[data["layer"]].append(node)

    pos: Dict[str, tuple] = {}
    for layer_idx, nodes in layers.items():
        n = len(nodes)
        for i, node in enumerate(nodes):
            y = 0.0 if n == 1 else (i - (n - 1) / 2.0) * (1.8 / max(1, n - 1) if n > 5 else 0.7)
            pos[node] = (float(layer_idx * 2.2), y)

    edge_x, edge_y = [], []
    for u, v in G.edges():
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    edge_trace = go.Scatter(
        x=edge_x,
        y=edge_y,
        line=dict(width=1.2, color="rgba(148, 163, 184, 0.45)"),
        hoverinfo="none",
        mode="lines",
    )

    node_x, node_y, node_colors, node_texts, node_hovers = [], [], [], [], []
    for node, data in G.nodes(data=True):
        x, y = pos[node]
        node_x.append(x)
        node_y.append(y)
        node_colors.append(data["color"])
        node_texts.append(data["label"])
        node_hovers.append(data["hover"])

    node_trace = go.Scatter(
        x=node_x,
        y=node_y,
        mode="markers+text",
        text=node_texts,
        textposition="top center",
        textfont=dict(size=10, color="#E5E7EB"),
        hovertext=node_hovers,
        hoverinfo="text",
        marker=dict(size=18, color=node_colors, line=dict(width=2, color="#0B0D17")),
    )

    fig = go.Figure(data=[edge_trace, node_trace])
    fig.update_layout(
        title=dict(
            text="Evidence Provenance & Decision Graph (Incident → Evidence → Source → Policy → Decision)",
            font=dict(size=14, color="#E5E7EB"),
        ),
        showlegend=False,
        hovermode="closest",
        height=420,
        margin=dict(l=20, r=20, t=50, b=20),
        paper_bgcolor="rgba(16, 19, 37, 0.6)",
        plot_bgcolor="rgba(16, 19, 37, 0.6)",
        xaxis=dict(
            showgrid=False,
            zeroline=False,
            tickvals=[0, 2.2, 4.4, 6.6, 8.8],
            ticktext=["Incident", "Evidence", "Sources", "Policies", "Decision"],
            tickfont=dict(color="#9CA3AF", size=12),
        ),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
    )
    return fig


def init_form_session_state() -> None:
    """Initialize form defaults in session_state once."""
    if "form_initialized" in st.session_state:
        return
    st.session_state["form_initialized"] = True
    st.session_state["loaded_sample_label"] = ""
    st.session_state["f_is_sample"] = False
    st.session_state["f_title"] = ""
    st.session_state["f_description"] = ""
    st.session_state["f_source"] = "Prometheus Telemetry Agent"
    st.session_state["f_source_type"] = "Monitoring System"
    st.session_state["f_reliability"] = 0.90
    st.session_state["f_timestamp"] = ""

    st.session_state["f_has_cpu"] = True
    st.session_state["f_cpu"] = 35.0
    st.session_state["f_has_mem"] = True
    st.session_state["f_mem"] = 48.0
    st.session_state["f_has_fl"] = True
    st.session_state["f_fl"] = 1
    st.session_state["f_has_rt"] = True
    st.session_state["f_rt"] = 180.0
    st.session_state["f_has_net"] = True
    st.session_state["f_net"] = 0
    st.session_state["f_has_susp"] = True
    st.session_state["f_susp"] = False

    st.session_state["supplemental_records"] = []


def apply_sample_to_state(sample_key: str) -> None:
    s = get_sample_by_key(sample_key)
    st.session_state["loaded_sample_label"] = s["label"]
    st.session_state["f_is_sample"] = True
    st.session_state["f_title"] = s["title"]
    st.session_state["f_description"] = s["description"]
    st.session_state["f_source"] = s["incident_source"]
    st.session_state["f_source_type"] = s["source_type"]
    st.session_state["f_reliability"] = float(s["source_reliability"])
    st.session_state["f_timestamp"] = s.get("timestamp", "")

    st.session_state["f_has_cpu"] = s.get("cpu_utilization") is not None
    st.session_state["f_cpu"] = float(s["cpu_utilization"]) if s.get("cpu_utilization") is not None else 0.0

    st.session_state["f_has_mem"] = s.get("memory_utilization") is not None
    st.session_state["f_mem"] = float(s["memory_utilization"]) if s.get("memory_utilization") is not None else 0.0

    st.session_state["f_has_fl"] = s.get("failed_logins") is not None
    st.session_state["f_fl"] = int(s["failed_logins"]) if s.get("failed_logins") is not None else 0

    st.session_state["f_has_rt"] = s.get("response_time_ms") is not None
    st.session_state["f_rt"] = float(s["response_time_ms"]) if s.get("response_time_ms") is not None else 0.0

    st.session_state["f_has_net"] = s.get("unusual_network_connections") is not None
    st.session_state["f_net"] = int(s["unusual_network_connections"]) if s.get("unusual_network_connections") is not None else 0

    st.session_state["f_has_susp"] = s.get("suspicious_activity") is not None
    st.session_state["f_susp"] = bool(s["suspicious_activity"]) if s.get("suspicious_activity") is not None else False

    st.session_state["supplemental_records"] = [dict(r) for r in s.get("evidence_records", [])]


def seed_demo_incidents() -> int:
    """Evaluate and save all 6 demo incidents if not already present by title."""
    existing_titles = {row["title"] for row in list_incidents(limit=500)}
    added = 0
    for sample in SAMPLE_INCIDENTS:
        if sample["title"] in existing_titles:
            continue
        assessment = evaluate_incident(sample)
        explanation = generate_ai_explanation(assessment)
        audit_record = build_machine_readable_audit_record(assessment, explanation)
        save_incident_audit(audit_record)
        added += 1
    return added


def render_audit_analysis_view(audit_record: Dict[str, Any]) -> None:
    """Render complete decision, gauges, conflicts, evidence, policies, graph, and AI explanation."""
    decision = audit_record["final_decision"]
    banner_cls = (
        "tc-banner-high"
        if decision == DECISION_HIGH
        else ("tc-banner-medium" if decision == DECISION_MEDIUM else "tc-banner-low")
    )
    sample_tag = (
        ' <span class="tc-badge tc-badge-purple">DEMO DATA</span>'
        if audit_record.get("is_sample")
        else ""
    )
    rationale_html = "".join(f"<li>{html.escape(r)}</li>" for r in audit_record.get("decision_rationale", []))
    st.markdown(
        f"""
        <div class="tc-banner {banner_cls}">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
                <div>
                    <span class="tc-badge tc-badge-purple">INCIDENT {html.escape(audit_record['incident_id'])}</span>{sample_tag}
                    <h2 style="margin:8px 0 4px 0; color:#F9FAFB;">{html.escape(decision)}</h2>
                </div>
                <div style="text-align:right; color:#D1D5DB; font-size:0.85rem;">
                    Evaluated: {html.escape(audit_record['timestamp'])}<br/>
                    Triggered Policies: <b>{audit_record['triggered_policies_count']}</b> |
                    Conflicts: <b>{len(audit_record['detected_conflicts'])}</b>
                </div>
            </div>
            <ul style="margin:8px 0 0 18px; color:#E5E7EB; font-size:0.93rem;">{rationale_html}</ul>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Gauges: Risk Score vs Evidence Confidence (explicitly distinct!)
    g1, g2 = st.columns(2)
    with g1:
        st.plotly_chart(
            make_gauge_figure(
                f"Risk Score ({audit_record['risk_category']})",
                float(audit_record["risk_score"]),
                high_is_bad=True,
            ),
            width="stretch",
        )
        st.caption(audit_record.get("risk_methodology_note", ""))
    with g2:
        st.plotly_chart(
            make_gauge_figure(
                f"Evidence Confidence ({audit_record['confidence_category']})",
                float(audit_record["evidence_confidence"]),
                high_is_bad=False,
            ),
            width="stretch",
        )
        st.caption(
            "Risk Score measures threat severity; Evidence Confidence measures completeness, "
            "source reliability, and consistency. High-risk incidents can still have low confidence."
        )

    # Conflict Alerts & Evidence Quality Diagnostics
    conflicts = audit_record.get("detected_conflicts", [])
    missing = audit_record.get("missing_evidence", [])
    dups = audit_record.get("duplicate_evidence", [])
    invalids = audit_record.get("invalid_evidence", [])

    if conflicts:
        st.subheader("Conflicting Evidence Detected")
        for conf in conflicts:
            sev_badge = (
                '<span class="tc-badge tc-badge-red">CRITICAL CONFLICT</span>'
                if conf["is_critical"]
                else '<span class="tc-badge tc-badge-amber">MINOR CONFLICT</span>'
            )
            rows_html = "".join(
                f"<li><b>{html.escape(str(rv['source_name']))}</b> "
                f"({html.escape(str(rv['source_type']))}, rel {rv['reliability_score']:.2f}, "
                f"{html.escape(str(rv['timestamp']))}): reported <code>{html.escape(str(rv['value']))}</code></li>"
                for rv in conf["reported_values"]
            )
            st.markdown(
                f"""
                <div class="tc-conflict-box">
                    {sev_badge} &nbsp; <b>{html.escape(conf['attribute_label'])}</b><br/>
                    <div style="margin:6px 0; color:#FDE68A;">{html.escape(conf['disagreement_summary'])}</div>
                    <ul style="margin:4px 0 0 18px; color:#F3F4F6; font-size:0.9rem;">{rows_html}</ul>
                </div>
                """,
                unsafe_allow_html=True,
            )

    if missing or dups or invalids:
        q1, q2, q3 = st.columns(3)
        with q1:
            if missing:
                st.warning(
                    "**Missing Evidence (" + str(len(missing)) + ")**: "
                    + ", ".join(m["label"] for m in missing)
                )
            else:
                st.success("**Completeness**: All 6 core metrics reported.")
        with q2:
            if dups:
                st.info(f"**Duplicates Filtered ({len(dups)})**: Excluded from weighting to prevent inflation.")
            else:
                st.success("**Duplicates**: None detected.")
        with q3:
            if invalids:
                st.error(f"**Invalid Records Rejected ({len(invalids)})**: Excluded from scoring.")
            else:
                st.success("**Validation**: All records valid.")

    # Factor Breakdown Charts
    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Risk Factor Attribution")
        rf_df = pd.DataFrame(audit_record["risk_factors"])
        fig_risk = px.bar(
            rf_df,
            x="points",
            y="factor",
            orientation="h",
            text="points",
            color="points",
            color_continuous_scale=["#10B981", "#F59E0B", "#EF4444"],
            range_x=[0, 22],
        )
        fig_risk.update_layout(
            height=300,
            margin=dict(l=10, r=10, t=10, b=10),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(16,19,37,0.6)",
            coloraxis_showscale=False,
            yaxis=dict(autorange="reversed", title=""),
            xaxis=dict(title="Risk Points Contributed"),
            font=dict(color="#E5E7EB"),
        )
        st.plotly_chart(fig_risk, width="stretch")

    with c2:
        st.subheader("Evidence Confidence Breakdown")
        cb_df = pd.DataFrame(audit_record["confidence_breakdown"])
        fig_conf = px.bar(
            cb_df,
            x="points",
            y="component",
            orientation="h",
            text="points",
            color="direction",
            color_discrete_map={"positive": "#10B981", "negative": "#F59E0B", "neutral": "#8B5CF6"},
        )
        fig_conf.update_layout(
            height=300,
            margin=dict(l=10, r=10, t=10, b=10),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(16,19,37,0.6)",
            showlegend=False,
            yaxis=dict(autorange="reversed", title=""),
            xaxis=dict(title="Confidence Points"),
            font=dict(color="#E5E7EB"),
        )
        st.plotly_chart(fig_conf, width="stretch")

    # Evidence Provenance Table
    st.subheader("Evidence Provenance & Reliability Table")
    ev_df = pd.DataFrame(audit_record["evidence_records"])
    if not ev_df.empty:
        ev_df["value"] = ev_df["value"].astype(str)
        display_cols = [
            "evidence_id",
            "attribute",
            "value",
            "source_name",
            "source_type",
            "reliability_score",
            "timestamp",
            "origin",
            "status",
        ]
        st.dataframe(ev_df[display_cols], width="stretch", hide_index=True)

    # Policy Engine Evaluation
    st.subheader("Security & Governance Policy Evaluation")
    pol_df = pd.DataFrame(audit_record["policy_evaluation_results"])
    if not pol_df.empty:
        st.dataframe(
            pol_df[["policy_id", "policy_name", "severity", "condition", "status", "evidence_used", "explanation", "recommended_action"]],
            width="stretch",
            hide_index=True,
        )

    # Evidence Relationship Graph
    st.subheader("Evidence Relationship Graph")
    st.plotly_chart(build_evidence_relationship_graph(audit_record), width="stretch")

    # AI Explanation Panel
    st.subheader("Explainable AI Audit Narrative")
    expl = audit_record["decision_explanation"]
    mode_badge = (
        '<span class="tc-badge tc-badge-green">GROQ LLM EXPLANATION</span>'
        if expl["mode"] == "groq_llm"
        else '<span class="tc-badge tc-badge-amber">RULE-BASED FALLBACK</span>'
    )
    st.markdown(
        f"{mode_badge} &nbsp; <span style='color:#9CA3AF; font-size:0.85rem;'>"
        f"{html.escape(expl.get('notice', ''))}</span>",
        unsafe_allow_html=True,
    )
    with st.container(border=True):
        st.markdown(expl["text"])

    # Download JSON Audit Record
    json_bytes = json.dumps(audit_record, indent=2, ensure_ascii=False).encode("utf-8")
    st.download_button(
        label="⬇️ Download Machine-Readable JSON Audit Record",
        data=json_bytes,
        file_name=f"{audit_record['incident_id']}_audit.json",
        mime="application/json",
    )


# ---------------------------------------------------------------------------
# Navigation & Sidebar
# ---------------------------------------------------------------------------
init_db()
init_form_session_state()

with st.sidebar:
    logo_path = Path(__file__).resolve().parent / "assets" / "logo.png"
    if logo_path.exists():
        st.image(str(logo_path), width=68)
    st.title("TrustChain AI")
    st.caption("Self-Auditing IT Incident Decision Engine (SNH-AI-05)")

    if is_groq_configured():
        st.markdown('<span class="tc-badge tc-badge-green">Groq API: Configured</span>', unsafe_allow_html=True)
    else:
        st.markdown('<span class="tc-badge tc-badge-amber">Groq API: Fallback Mode</span>', unsafe_allow_html=True)

    st.divider()
    page = st.radio(
        "Navigation",
        [
            "📊 Executive Dashboard",
            "🛡️ Analyze Incident",
            "📜 Audit History",
            "🔁 Feedback & Self-Audit",
        ],
        label_visibility="collapsed",
    )
    st.divider()

    if st.button("✨ Seed 6 Demo Incidents", width="stretch"):
        try:
            count = seed_demo_incidents()
            if count > 0:
                st.success(f"Added {count} demo incident(s) to audit database.")
            else:
                st.info("All 6 demo incidents are already in the database.")
        except AuditDatabaseError as exc:
            st.error(str(exc))

    st.caption("Deterministic Python decisioning • SQLite audit log • Explainable AI")


# ---------------------------------------------------------------------------
# PAGE 1: EXECUTIVE DASHBOARD
# ---------------------------------------------------------------------------
if page == "📊 Executive Dashboard":
    st.title("TrustChain AI — Security Decision & Audit Dashboard")
    st.caption("Transparent rule-based IT incident triage with provenance tracking and self-auditing.")

    incidents = list_incidents(limit=200)
    if not incidents:
        st.info(
            "No incidents have been analyzed yet. Use **Seed 6 Demo Incidents** in the sidebar "
            "or go to **Analyze Incident** to submit your first incident."
        )
    else:
        df = pd.DataFrame(incidents)
        total = len(df)
        high_cnt = int((df["final_decision"] == DECISION_HIGH).sum())
        med_cnt = int((df["final_decision"] == DECISION_MEDIUM).sum())
        low_cnt = int((df["final_decision"] == DECISION_LOW).sum())
        avg_conf = round(float(df["evidence_confidence"].mean()), 1)

        k1, k2, k3, k4, k5 = st.columns(5)
        with k1:
            render_kpi_card("Total Analyzed", str(total), "Saved audit records", "#8B5CF6")
        with k2:
            render_kpi_card("High Risk – Escalate", str(high_cnt), "Immediate escalation", "#EF4444")
        with k3:
            render_kpi_card("Medium – Investigate", str(med_cnt), "Policy / conflict triage", "#F59E0B")
        with k4:
            render_kpi_card("Low Risk – Monitor", str(low_cnt), "Nominal operation", "#10B981")
        with k5:
            render_kpi_card("Avg Confidence", f"{avg_conf}%", "Evidence trustworthiness", "#38BDF8")

        ch1, ch2 = st.columns(2)
        with ch1:
            dec_counts = df["final_decision"].value_counts().reset_index()
            dec_counts.columns = ["Decision", "Count"]
            fig_pie = px.pie(
                dec_counts,
                names="Decision",
                values="Count",
                hole=0.55,
                title="Incident Decision Distribution",
                color="Decision",
                color_discrete_map={
                    DECISION_HIGH: "#EF4444",
                    DECISION_MEDIUM: "#F59E0B",
                    DECISION_LOW: "#10B981",
                },
            )
            fig_pie.update_layout(
                height=340,
                paper_bgcolor="rgba(16,19,37,0.6)",
                font=dict(color="#E5E7EB"),
            )
            st.plotly_chart(fig_pie, width="stretch")

        with ch2:
            fig_scatter = px.scatter(
                df,
                x="evidence_confidence",
                y="risk_score",
                color="final_decision",
                hover_data=["incident_id", "title", "conflicts_count"],
                title="Risk Score vs. Evidence Confidence (Independent Dimensions)",
                labels={
                    "evidence_confidence": "Evidence Confidence (0-100)",
                    "risk_score": "Risk Score (0-100)",
                },
                color_discrete_map={
                    DECISION_HIGH: "#EF4444",
                    DECISION_MEDIUM: "#F59E0B",
                    DECISION_LOW: "#10B981",
                },
            )
            fig_scatter.add_vline(x=60, line_dash="dash", line_color="#9CA3AF")
            fig_scatter.add_hline(y=50, line_dash="dash", line_color="#9CA3AF")
            fig_scatter.update_traces(marker=dict(size=13, line=dict(width=1, color="#0B0D17")))
            fig_scatter.update_layout(
                height=340,
                xaxis=dict(range=[0, 105]),
                yaxis=dict(range=[0, 105]),
                paper_bgcolor="rgba(16,19,37,0.6)",
                plot_bgcolor="rgba(16,19,37,0.6)",
                font=dict(color="#E5E7EB"),
            )
            st.plotly_chart(fig_scatter, width="stretch")

        st.subheader("Recent Incident Activity")
        display_df = df[
            [
                "incident_id",
                "created_at",
                "title",
                "risk_score",
                "evidence_confidence",
                "conflicts_count",
                "triggered_policies_count",
                "final_decision",
                "latest_outcome",
            ]
        ].copy()
        display_df["latest_outcome"] = display_df["latest_outcome"].fillna("Pending Review")
        st.dataframe(display_df, width="stretch", hide_index=True)


# ---------------------------------------------------------------------------
# PAGE 2: ANALYZE INCIDENT
# ---------------------------------------------------------------------------
elif page == "🛡️ Analyze Incident":
    st.title("Analyze & Audit IT Incident")
    st.caption(
        "Submit primary telemetry and multi-source evidence. Missing metrics are tracked separately "
        "from normal zero/false readings."
    )

    # One-Click Sample Loader
    with st.container(border=True):
        s_col1, s_col2 = st.columns([3, 1])
        sample_map = {s["label"]: s["sample_key"] for s in SAMPLE_INCIDENTS}
        with s_col1:
            selected_sample_label = st.selectbox(
                "Load Demonstration Sample Incident (Optional)",
                options=list(sample_map.keys()),
            )
        with s_col2:
            st.write("")
            st.write("")
            if st.button("📥 Load Sample", width="stretch"):
                apply_sample_to_state(sample_map[selected_sample_label])
                st.rerun()

        if st.session_state.get("loaded_sample_label"):
            st.info(f"Loaded demonstration data: **{st.session_state['loaded_sample_label']}**")

    # Primary Incident Details & Core Telemetry Form
    st.subheader("1. Incident Metadata & Core Telemetry")
    c_meta1, c_meta2 = st.columns([2, 1])
    with c_meta1:
        st.text_input("Incident Title *", key="f_title", placeholder="e.g. Unusual SSH Login Spike on Auth-01")
        st.text_area("Incident Description *", key="f_description", height=100, placeholder="Describe observed symptoms, affected host, and operational context...")
    with c_meta2:
        st.text_input("Primary Incident Source *", key="f_source")
        st.selectbox("Primary Source Type", options=SOURCE_TYPES, key="f_source_type")
        st.slider("Primary Source Reliability (0.00 - 1.00)", 0.0, 1.0, step=0.01, key="f_reliability")
        st.text_input("Timestamp (UTC ISO, blank = now)", key="f_timestamp", placeholder="2026-12-08T14:30:00Z")

    st.markdown("**Core Telemetry Inputs** *(Uncheck 'Reported' when a metric is unavailable/missing)*")
    t1, t2, t3 = st.columns(3)
    with t1:
        has_cpu = st.checkbox("CPU Reported", key="f_has_cpu")
        cpu_val = st.number_input("CPU Utilization (%)", min_value=-10.0, max_value=200.0, step=1.0, key="f_cpu", disabled=not has_cpu)
        has_mem = st.checkbox("Memory Reported", key="f_has_mem")
        mem_val = st.number_input("Memory Utilization (%)", min_value=-10.0, max_value=200.0, step=1.0, key="f_mem", disabled=not has_mem)
    with t2:
        has_fl = st.checkbox("Failed Logins Reported", key="f_has_fl")
        fl_val = st.number_input("Failed Login Attempts", min_value=-5, max_value=1000000, step=1, key="f_fl", disabled=not has_fl)
        has_rt = st.checkbox("Response Time Reported", key="f_has_rt")
        rt_val = st.number_input("Avg Response Time (ms)", min_value=-100.0, max_value=3600000.0, step=10.0, key="f_rt", disabled=not has_rt)
    with t3:
        has_net = st.checkbox("Network Connections Reported", key="f_has_net")
        net_val = st.number_input("Unusual Network Connections", min_value=-5, max_value=1000000, step=1, key="f_net", disabled=not has_net)
        has_susp = st.checkbox("Suspicious Indicator Reported", key="f_has_susp")
        susp_val = st.checkbox("Suspicious Activity Detected", key="f_susp", disabled=not has_susp)

    # Supplemental Multi-Source Evidence Records
    st.subheader("2. Supplemental Evidence Records (Multi-Source / Corroboration / Conflicts)")
    with st.expander("➕ Add Supplemental Evidence Record", expanded=False):
        e1, e2, e3 = st.columns(3)
        with e1:
            attr_choice = st.selectbox(
                "Evidence Attribute",
                options=list(CORE_ATTRIBUTES.keys()) + ["custom_attribute"],
            )
            custom_attr = st.text_input("Custom Attribute Name", value="dns_tunnel_indicator", disabled=(attr_choice != "custom_attribute"))
            ev_value = st.text_input("Evidence Value", placeholder="e.g. 42.0 or True or High-entropy queries")
        with e2:
            ev_source = st.text_input("Source Name", placeholder="e.g. Admin Report")
            ev_source_type = st.selectbox("Source Type", options=SOURCE_TYPES, key="supp_src_type")
        with e3:
            ev_ts = st.text_input("Evidence Timestamp (UTC ISO, blank = now)", value="")
            ev_rel = st.slider("Evidence Reliability", 0.0, 1.0, value=0.75, step=0.01, key="supp_rel")

        if st.button("Add Evidence Record"):
            final_attr = custom_attr.strip() if attr_choice == "custom_attribute" else attr_choice
            st.session_state["supplemental_records"].append(
                {
                    "attribute": final_attr,
                    "value": ev_value,
                    "source_name": ev_source,
                    "source_type": ev_source_type,
                    "timestamp": ev_ts.strip() or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "reliability_score": ev_rel,
                }
            )
            st.rerun()

    supp_list = st.session_state.get("supplemental_records", [])
    if supp_list:
        supp_df = pd.DataFrame(supp_list)
        supp_df["value"] = supp_df["value"].astype(str)
        st.dataframe(supp_df, width="stretch", hide_index=True)
        if st.button("🗑️ Clear Supplemental Evidence"):
            st.session_state["supplemental_records"] = []
            st.rerun()

    st.divider()
    if st.button("🚀 Run TrustChain Analysis & Save Audit Record", type="primary", width="stretch"):
        payload = {
            "is_sample": bool(st.session_state.get("f_is_sample", False)),
            "title": st.session_state["f_title"],
            "description": st.session_state["f_description"],
            "incident_source": st.session_state["f_source"],
            "source_type": st.session_state["f_source_type"],
            "source_reliability": st.session_state["f_reliability"],
            "timestamp": st.session_state["f_timestamp"],
            "cpu_utilization": cpu_val if has_cpu else None,
            "memory_utilization": mem_val if has_mem else None,
            "failed_logins": fl_val if has_fl else None,
            "response_time_ms": rt_val if has_rt else None,
            "unusual_network_connections": net_val if has_net else None,
            "suspicious_activity": susp_val if has_susp else None,
            "evidence_records": supp_list,
        }
        try:
            assessment = evaluate_incident(payload)
            explanation = generate_ai_explanation(assessment)
            audit_record = build_machine_readable_audit_record(assessment, explanation)
            save_incident_audit(audit_record)
            st.session_state["last_audit"] = audit_record
            st.success(f"Incident {audit_record['incident_id']} evaluated and saved to SQLite audit trail.")
        except ValueError as exc:
            st.error(f"Input Validation Failed: {exc}")
        except AuditDatabaseError as exc:
            st.error(f"Database Error: {exc}")

    if "last_audit" in st.session_state:
        st.divider()
        render_audit_analysis_view(st.session_state["last_audit"])


# ---------------------------------------------------------------------------
# PAGE 3: AUDIT HISTORY
# ---------------------------------------------------------------------------
elif page == "📜 Audit History":
    st.title("Machine-Readable Audit History")
    st.caption("Inspect stored historical evaluations, provenance records, and download exact JSON snapshots.")

    incidents = list_incidents(limit=300)
    if not incidents:
        st.info("No audit records found yet.")
    else:
        df = pd.DataFrame(incidents)
        f1, f2 = st.columns(2)
        with f1:
            dec_filter = st.multiselect(
                "Filter by Decision",
                options=[DECISION_HIGH, DECISION_MEDIUM, DECISION_LOW],
                default=[DECISION_HIGH, DECISION_MEDIUM, DECISION_LOW],
            )
        with f2:
            search_q = st.text_input("Search Incident ID or Title", placeholder="Type INC-... or keyword")

        filtered = df[df["final_decision"].isin(dec_filter)]
        if search_q.strip():
            q = search_q.strip().lower()
            filtered = filtered[
                filtered["incident_id"].str.lower().str.contains(q)
                | filtered["title"].str.lower().str.contains(q)
            ]

        st.dataframe(
            filtered[
                [
                    "incident_id",
                    "created_at",
                    "title",
                    "risk_score",
                    "evidence_confidence",
                    "conflicts_count",
                    "triggered_policies_count",
                    "final_decision",
                    "latest_outcome",
                ]
            ],
            width="stretch",
            hide_index=True,
        )

        if not filtered.empty:
            selected_id = st.selectbox(
                "Select Incident to Inspect Full Audit Record",
                options=filtered["incident_id"].tolist(),
                format_func=lambda x: f"{x} — {filtered.loc[filtered['incident_id'] == x, 'title'].values[0]}",
            )
            audit_record = get_incident_audit(selected_id)
            if audit_record:
                tab_view, tab_json = st.tabs(["🔎 Structured Audit Inspection", "🧾 Raw JSON Audit Record"])
                with tab_view:
                    render_audit_analysis_view(audit_record)
                with tab_json:
                    st.download_button(
                        label="⬇️ Download JSON Audit Record",
                        data=json.dumps(audit_record, indent=2, ensure_ascii=False).encode("utf-8"),
                        file_name=f"{selected_id}_audit.json",
                        mime="application/json",
                    )
                    st.json(audit_record)


# ---------------------------------------------------------------------------
# PAGE 4: FEEDBACK & SELF-AUDITING
# ---------------------------------------------------------------------------
elif page == "🔁 Feedback & Self-Audit":
    st.title("Outcome Feedback & Self-Auditing")
    st.caption(
        "Record real-world incident outcomes to measure decision accuracy, track false positives/negatives, "
        "and support human-reviewed rule improvements."
    )

    incidents = list_incidents(limit=300)
    if not incidents:
        st.info("Evaluate or seed at least one incident before submitting outcome feedback.")
    else:
        with st.container(border=True):
            st.subheader("Submit Actual Incident Outcome")
            inc_options = {
                f"{row['incident_id']} | {row['final_decision']} | {row['title']}": row["incident_id"]
                for row in incidents
            }
            chosen_label = st.selectbox("Select Incident", options=list(inc_options.keys()))
            chosen_id = inc_options[chosen_label]

            oc1, oc2 = st.columns(2)
            with oc1:
                actual_outcome = st.selectbox("Actual Outcome", options=OUTCOME_OPTIONS)
            with oc2:
                notes = st.text_input("Analyst Verification Notes (Optional)", placeholder="e.g. Confirmed credential stuffing via firewall logs")

            if st.button("💾 Record Outcome Feedback", type="primary"):
                try:
                    res = submit_feedback(chosen_id, actual_outcome, notes)
                    st.success(
                        f"Feedback recorded for {chosen_id}: Classified as **{res['error_classification']}**."
                    )
                except (AuditDatabaseError, ValueError) as exc:
                    st.error(str(exc))

    summary = get_feedback_performance_summary()
    st.subheader("Self-Auditing Performance Summary")
    p1, p2, p3, p4, p5 = st.columns(5)
    acc_str = f"{summary['accuracy_pct']}%" if summary["accuracy_pct"] is not None else "N/A"
    with p1:
        render_kpi_card("Evaluated Accuracy", acc_str, f"{summary['correct_count']}/{summary['evaluated_count']} labeled", "#8B5CF6")
    with p2:
        render_kpi_card("True Positives", str(summary["true_positives"]), "Correctly flagged alerts", "#10B981")
    with p3:
        render_kpi_card("True Negatives", str(summary["true_negatives"]), "Correctly cleared", "#10B981")
    with p4:
        render_kpi_card("False Positives", str(summary["false_positives"]), "Flagged but false alarm", "#F59E0B")
    with p5:
        render_kpi_card("False Negatives", str(summary["false_negatives"]), "Missed real incident", "#EF4444")

    st.info(
        f"Unresolved cases: **{summary['unresolved_count']}** | "
        f"Other / manually reviewed: **{summary['other_count']}** "
        "(Excluded from FP/FN counts so accuracy is never distorted.)"
    )

    for insight in summary["rule_improvement_insights"]:
        st.markdown(f"- {insight}")

    fb_rows = list_feedback(limit=200)
    if fb_rows:
        fb_df = pd.DataFrame(fb_rows)
        cls_counts = fb_df["error_classification"].value_counts().reset_index()
        cls_counts.columns = ["Classification", "Count"]
        fig_fb = px.bar(
            cls_counts,
            x="Classification",
            y="Count",
            color="Classification",
            title="Self-Audit Outcome Classification Breakdown",
            color_discrete_map={
                "True Positive": "#10B981",
                "True Negative": "#38BDF8",
                "False Positive": "#F59E0B",
                "False Negative": "#EF4444",
                "Not Applicable (Unresolved)": "#8B5CF6",
                "Manual Review / Other": "#9CA3AF",
            },
        )
        fig_fb.update_layout(
            height=300,
            paper_bgcolor="rgba(16,19,37,0.6)",
            plot_bgcolor="rgba(16,19,37,0.6)",
            showlegend=False,
            font=dict(color="#E5E7EB"),
        )
        st.plotly_chart(fig_fb, width="stretch")

        st.subheader("Feedback Audit Log")
        st.dataframe(
            fb_df[
                [
                    "feedback_id",
                    "incident_id",
                    "title",
                    "original_decision",
                    "actual_outcome",
                    "error_classification",
                    "notes",
                    "feedback_timestamp",
                ]
            ],
            width="stretch",
            hide_index=True,
        )
