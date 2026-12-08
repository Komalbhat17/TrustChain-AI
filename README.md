# TrustChain AI — Self-Auditing AI-Powered IT Incident Decision Engine

**Challenge Statement:** `SNH-AI-05: TrustChain AI – Self-Auditing AI Decision Engine`

TrustChain AI is an explainable, deterministic IT incident triage, policy enforcement, and self-auditing system. Instead of letting a Large Language Model (LLM) guess risk levels or make unverified security decisions, TrustChain AI separates **deterministic Python decision-making** from **AI-assisted explanation** and maintains a **machine-readable SQLite + JSON audit trail** with analyst feedback tracking.

---

## 1. Problem Statement & Objectives

Modern IT and Security Operations teams receive alerts from heterogeneous telemetry sources—Prometheus, SIEM logs, Network IDS, endpoint agents, and human administrator tickets. In real incidents, telemetry is often **incomplete**, **duplicated**, **unreliable**, or **contradictory** (for example, an automated monitor reporting 96% CPU while an admin ticket reports 42%).

Relying purely on an LLM to triage incidents creates unacceptable risks: hallucinated severity, silent threshold drift, lack of policy guarantees, and poor auditability.

**TrustChain AI solves this by answering 11 core audit questions for every incident:**
1. **What evidence was collected?** (Structured primary + multi-source supplemental evidence)
2. **Where did the evidence come from?** (Full source name, source type, and timestamp provenance)
3. **Is the evidence reliable?** (Per-source reliability tracking & low-reliability flagging)
4. **Are there contradictions?** (Automated conflict detection across sources without fabricating fake conflicts)
5. **What risks were detected?** (Weighted, transparent 0–100 risk score with per-factor attribution)
6. **Which policies were triggered?** (7 deterministic Python security & governance policies)
7. **What decision was made?** (`LOW RISK – MONITOR`, `MEDIUM RISK – INVESTIGATE`, or `HIGH RISK – ESCALATE`)
8. **How confident is the system in the available evidence?** (Separate 0–100 Evidence Confidence score)
9. **Why was this decision made?** (Rule rationale + Groq AI / rule-based 6-section narrative)
10. **What happened after the decision?** (Outcome feedback submission: Confirmed incident, False alarm, Unresolved, Other)
11. **Was the original decision correct?** (Self-auditing TP/TN/FP/FN comparison & accuracy metrics)

---

## 2. Key Features

- **Strict Input Validation & Missing vs. Normal Separation**: Rejects impossible percentages (`>100%`, `<0%`), negative counts, and malformed reliability scores (`0.0–1.0`). Explicitly distinguishes **missing telemetry** from normal readings (`0` failed logins, `False` suspicious activity).
- **Multi-Source Evidence Analyzer (`evidence_analyzer.py`)**: Detects missing core telemetry, rejects invalid records, deduplicates repeated source claims, evaluates source reliability, and flags minor vs. critical cross-source conflicts.
- **Independent Risk Score & Evidence Confidence (`decision_engine.py`)**:
  - **Risk Score (0–100)**: Transparent weighted heuristic (`RISK_WEIGHTS` configurable in one dictionary)—explicitly documented as a deterministic triage score, *not* a calibrated probability.
  - **Evidence Confidence (0–100)**: Separate measure of completeness, source reliability, and cross-source consistency. A high-risk incident can still have low confidence, and vice versa.
- **Deterministic Policy Engine (`policy_engine.py`)**: 7 predefined Python security and governance policies (`POL-01` through `POL-07`). Critical policy triggers (such as brute-force logins or critical evidence conflicts) override low average risk scores.
- **Groq AI Explainer with Safe Fallback (`ai_explainer.py`)**: Uses `GROQ_API_KEY` via `python-dotenv` to generate a concise 6-section explanation of *already-calculated* results. The LLM never overrides decisions. If Groq is unconfigured or unavailable, the app automatically falls back to a deterministic template without crashing.
- **Machine-Readable SQLite + JSON Audit Trail (`audit_db.py`)**: Persists every evaluated incident as structured JSON in SQLite, searchable in **Audit History** and downloadable per incident.
- **Outcome Feedback & Self-Auditing**: Records actual outcomes (`Confirmed security incident`, `False alarm`, `Unresolved`, `Other / manually reviewed`), tracks meaningful True/False Positives & Negatives, and summarizes rule insights without silently altering thresholds.
- **Interactive Cybersecurity Dashboard (`app.py`)**: Dark-themed Streamlit + Plotly + NetworkX UI featuring Executive KPIs, Risk vs. Confidence scatter plots, dual gauges, factor attribution bars, and a live **Incident → Evidence → Source → Policy → Decision** provenance graph.

---

## 3. System Architecture & Workflow Diagrams

### System Architecture

```mermaid
flowchart TB
    UI["Streamlit Cybersecurity Dashboard (app.py)"]
    VAL["Evidence Analyzer & Validator (evidence_analyzer.py)"]
    POL["Deterministic Policy Engine (policy_engine.py)"]
    DEC["Risk, Confidence & Decision Engine (decision_engine.py)"]
    GROQ["Groq AI Explainer + Rule Fallback (ai_explainer.py)"]
    DB["SQLite Audit & Feedback Store (audit_db.py)"]
    SAMPLES["Demo Scenarios (sample_data.py)"]

    SAMPLES --> UI
    UI --> VAL
    VAL --> DEC
    VAL --> POL
    DEC --> POL
    POL --> DEC
    DEC --> GROQ
    DEC --> DB
    GROQ --> DB
    DB --> UI
```

### Incident Evaluation Workflow

```mermaid
flowchart LR
    A["1. Incident & Multi-Source Evidence Input"] --> B["2. Validation, Deduplication & Conflict Detection"]
    B --> C["3. Separate Risk Score (0-100) & Confidence (0-100)"]
    C --> D["4. Evaluate 7 Python Security & Governance Policies"]
    D --> E["5. Deterministic Final Decision (Monitor / Investigate / Escalate)"]
    E --> F["6. Groq LLM Explanation (or Rule-Based Fallback)"]
    F --> G["7. Save JSON Audit Record to SQLite"]
    G --> H["8. Analyst Outcome Feedback & Self-Audit Metrics"]
```

---

## 4. Technology Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| Language | Python 3.12 | Core logic, validation, and orchestration |
| Web UI | Streamlit | Interactive multi-page cybersecurity dashboard |
| Data Processing | Pandas | Evidence provenance tables & audit summaries |
| Visualizations | Plotly | Gauges, distribution donuts, factor bars, scatter plots |
| Provenance Graph | NetworkX + Plotly | Directed `Incident → Evidence → Source → Policy → Decision` graph |
| AI Explanation | Groq API (`groq`) | Concise natural-language explanation of computed results |
| Secrets | `python-dotenv` | Loads `GROQ_API_KEY` securely from `.env` |
| Persistence | SQLite (`sqlite3`) | Local relational + JSON storage for audits and feedback |
| Testing | Pytest | Automated verification of core engine & edge cases |

---

## 5. Project Folder Structure

```text
TrustChain-AI/
│
├── app.py                   # Streamlit dashboard, forms, charts, NetworkX graph, audit & feedback views
├── decision_engine.py       # Configurable RISK_WEIGHTS, risk score, confidence score, final decision
├── evidence_analyzer.py     # Input validation, missing/duplicate/conflict detection, source reliability
├── policy_engine.py         # Predefined deterministic security & governance policies (POL-01..POL-07)
├── ai_explainer.py          # Groq API integration via .env + deterministic rule-based fallback
├── audit_db.py              # SQLite schema, JSON audit persistence, feedback & accuracy self-auditing
├── sample_data.py           # 6 realistic [DEMO] IT incident scenarios
├── tests/
│   └── test_core.py         # Automated pytest suite covering all 10 required test scenarios
├── assets/
│   └── logo.png             # TrustChain AI shield emblem
├── .streamlit/
│   └── config.toml          # Dark charcoal/purple Streamlit theme
├── requirements.txt         # Python dependencies
├── .env                     # Local environment config (gitignored)
├── .env.example             # Template for Groq API configuration
├── .gitignore               # Excludes .env, venv/, __pycache__/, *.pyc, *.db
└── README.md                # Documentation, architecture, demo script, and setup guide
```

---

## 6. Installation & Setup

### Step 1: Clone or Open the Project Folder
```powershell
cd path\to\TrustChain-AI
```

### Step 2: (Optional) Create & Activate a Virtual Environment
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### Step 3: Install Dependencies
```powershell
pip install -r requirements.txt
```

### Step 4: Configure Groq API Key (Optional)
Open `.env` (or copy `.env.example` to `.env`) and add your Groq API key:
```env
GROQ_API_KEY=your_actual_groq_api_key
GROQ_MODEL=llama-3.3-70b-versatile
```
> **Note:** TrustChain AI works fully **without** a Groq API key by using its built-in deterministic rule-based explanation generator. Never commit `.env` or share your API key.

---

## 7. Running the Application & Tests

### Launch the Streamlit Dashboard
```powershell
streamlit run app.py
```

### Run the Automated Test Suite
```powershell
pytest -v
```

---

## 8. Sample Incidents & Expected Outputs

TrustChain AI includes **6 clearly labeled `[DEMO]` scenarios** loadable with one click:

| # | Sample Scenario | Key Condition Demonstrated | Expected Decision |
| :---: | :--- | :--- | :--- |
| 1 | Normal Server Operation | All 6 metrics normal, high source reliability (0.95) | `LOW RISK – MONITOR` (Low Risk, High Confidence) |
| 2 | High CPU & Memory Spike | CPU 96.2%, RAM 94%, 14 failed logins, 3400ms latency, 9 unusual connections | `HIGH RISK – ESCALATE` (High Risk, High Confidence) |
| 3 | Multiple Failed Login Attempts | 38 failed SSH/VPN logins while CPU/RAM are calm | `MEDIUM RISK – INVESTIGATE` (`POL-01` overrides low average score) |
| 4 | Suspicious Network + Missing Telemetry | 12 unusual outbound connections + 4 missing host metrics | `MEDIUM RISK – INVESTIGATE` (Low/Medium Confidence triggers `POL-05`) |
| 5 | Conflicting Monitoring & Admin Reports | Monitoring reports CPU 96% & suspicious=True; Admin reports CPU 42% & suspicious=False | `MEDIUM RISK – INVESTIGATE` (`POL-06` Critical Conflict Hold) |
| 6 | Unreliable Source & Duplicate Report | Reliability 0.35 + duplicate helpdesk ticket filtered out | `MEDIUM RISK – INVESTIGATE` (`POL-05` low confidence review) |

---

## 9. How TrustChain AI Satisfies SNH-AI-05

- **Genuine Decision Engine (Not LLM Wrapper)**: All risk scoring, confidence calculation, conflict detection, and policy evaluation run in auditable Python code (`evidence_analyzer.py`, `policy_engine.py`, `decision_engine.py`).
- **Evidence Integrity**: Separates missing evidence from zero/normal readings, deduplicates repeated entries, rejects invalid numbers, and preserves full provenance (`source_name`, `source_type`, `timestamp`, `reliability_score`).
- **Separation of Risk vs. Confidence**: Displayed side-by-side in gauges and scatter plots so analysts never confuse "low evidence quality" with "low security risk."
- **Policy Enforcement**: Critical policies (brute-force logins, >90% CPU/RAM, critical evidence conflicts) prevent premature auto-resolution.
- **Self-Auditing Loop**: SQLite stores immutable decision snapshots (`audit_json`), and analyst feedback tracks True/False Positives & Negatives honestly while excluding `Unresolved` cases from accuracy distortion.

---

## 10. Short Project Demonstration Script (3 Minutes)

1. **Start on Executive Dashboard**: Click **Seed 6 Demo Incidents** in the sidebar. Highlight the KPI cards, the Risk vs. Confidence scatter plot (pointing out how risk and confidence are independent axes), and the decision breakdown donut.
2. **Analyze Incident — Conflict Demo**: Navigate to **Analyze Incident**, select **Sample 5 (Conflicting Monitoring & Admin Reports)**, click **Load Sample**, and run analysis. Point out:
   - The **Conflicting Evidence Detected** alert showing Prometheus (`96%`) vs. Admin Report (`42%`).
   - **Policy POL-06 (`TRIGGERED`)** preventing auto-resolution.
   - The **NetworkX Evidence Relationship Graph** linking the incident to both sources, triggered policies, and final decision.
   - Click **Download Machine-Readable JSON Audit Record** to show portable compliance output.
3. **Policy Override Demo**: Load **Sample 3 (Multiple Failed Login Attempts)** and show how `POL-01` forces `MEDIUM RISK – INVESTIGATE` even though CPU/memory are low.
4. **Audit History & Self-Auditing Feedback**: Open **Audit History** to inspect the stored JSON snapshot, then open **Feedback & Self-Audit** to submit `"Confirmed security incident"` on Sample 2 and `"False alarm"` on Sample 1, demonstrating real-time True Positive / True Negative tracking.

---

## 11. Limitations & Future Improvements

- **Static Thresholds**: Policy thresholds (`POLICY_THRESHOLDS`) and scoring weights (`RISK_WEIGHTS`) are intentionally static and human-reviewed; feedback records insights for analysts rather than auto-tuning thresholds silently.
- **Single-Host Snapshot Model**: Each submission evaluates an incident snapshot rather than streaming time-series logs continuously.
- **Future Improvements**:
  - Integrate live webhook/SIEM connectors (Prometheus Alertmanager, Splunk, Wazuh).
  - Add role-based analyst sign-off and cryptographically signed (SHA-256 hash-chained) audit logs.
  - Support time-window correlation across related incidents in SQLite.
