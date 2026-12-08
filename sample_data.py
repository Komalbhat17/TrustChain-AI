"""
sample_data.py
--------------
Realistic demonstration IT incidents covering normal operation, resource spikes,
brute-force attacks, suspicious network activity with missing telemetry,
conflicting reports, and unreliable source tips.

All records are synthetic demonstration scenarios (no real company data).
"""

from __future__ import annotations

from typing import Any, Dict, List


SAMPLE_INCIDENTS: List[Dict[str, Any]] = [
    {
        "sample_key": "normal_operation",
        "label": "[DEMO] 1. Normal Server Operation (Low Risk / High Confidence)",
        "is_sample": True,
        "title": "[DEMO] Routine Web Cluster Health Check - Node App-04",
        "description": (
            "Scheduled telemetry check on production web node App-04 during standard business load. "
            "All system metrics and authentication logs appear nominal."
        ),
        "incident_source": "Prometheus Telemetry Agent",
        "source_type": "Monitoring System",
        "source_reliability": 0.95,
        "timestamp": "2026-12-08T09:15:00Z",
        "cpu_utilization": 34.5,
        "memory_utilization": 48.0,
        "failed_logins": 1,
        "response_time_ms": 145.0,
        "unusual_network_connections": 0,
        "suspicious_activity": False,
        "evidence_records": [
            {
                "attribute": "cpu_utilization",
                "value": 35.0,
                "source_name": "Datadog Host Agent",
                "source_type": "Monitoring System",
                "timestamp": "2026-12-08T09:15:30Z",
                "reliability_score": 0.92,
            },
            {
                "attribute": "failed_logins",
                "value": 1,
                "source_name": "Auth SIEM Collector",
                "source_type": "Security Log",
                "timestamp": "2026-12-08T09:16:00Z",
                "reliability_score": 0.94,
            },
        ],
    },
    {
        "sample_key": "high_cpu_memory",
        "label": "[DEMO] 2. High CPU & Memory Utilization Spike (High Risk / Escalate)",
        "is_sample": True,
        "title": "[DEMO] Severe Resource Exhaustion on Payment Gateway Host",
        "description": (
            "Payment API host experiencing sustained CPU saturation (96%), near-full RAM usage (94%), "
            "degraded response latency, and anomalous outbound sockets."
        ),
        "incident_source": "Prometheus Telemetry Agent",
        "source_type": "Monitoring System",
        "source_reliability": 0.94,
        "timestamp": "2026-12-08T10:20:00Z",
        "cpu_utilization": 96.2,
        "memory_utilization": 94.0,
        "failed_logins": 14,
        "response_time_ms": 3400.0,
        "unusual_network_connections": 9,
        "suspicious_activity": True,
        "evidence_records": [
            {
                "attribute": "cpu_utilization",
                "value": 95.0,
                "source_name": "CloudWatch Node Monitor",
                "source_type": "Monitoring System",
                "timestamp": "2026-12-08T10:20:15Z",
                "reliability_score": 0.91,
            },
            {
                "attribute": "memory_utilization",
                "value": 93.5,
                "source_name": "CloudWatch Node Monitor",
                "source_type": "Monitoring System",
                "timestamp": "2026-12-08T10:20:15Z",
                "reliability_score": 0.91,
            },
        ],
    },
    {
        "sample_key": "brute_force_logins",
        "label": "[DEMO] 3. Multiple Failed Login Attempts (Policy POL-01 Triggered)",
        "is_sample": True,
        "title": "[DEMO] Repeated SSH & VPN Authentication Failures on Bastion-02",
        "description": (
            "Auth logs show 38 failed SSH/VPN login attempts targeting admin service accounts within 10 minutes. "
            "Compute resources remain normal, demonstrating a policy override even when host CPU/RAM are calm."
        ),
        "incident_source": "Okta & SSH SIEM Feed",
        "source_type": "Security Log",
        "source_reliability": 0.93,
        "timestamp": "2026-12-08T11:05:00Z",
        "cpu_utilization": 28.0,
        "memory_utilization": 41.0,
        "failed_logins": 38,
        "response_time_ms": 180.0,
        "unusual_network_connections": 2,
        "suspicious_activity": False,
        "evidence_records": [
            {
                "attribute": "failed_logins",
                "value": 36,
                "source_name": "Linux Auditd Log",
                "source_type": "Endpoint Agent",
                "timestamp": "2026-12-08T11:05:20Z",
                "reliability_score": 0.90,
            },
        ],
    },
    {
        "sample_key": "suspicious_network_missing_data",
        "label": "[DEMO] 4. Suspicious Network Activity + Missing Telemetry (Low Confidence)",
        "is_sample": True,
        "title": "[DEMO] Unrecognized Outbound Beaconing from Analytics Worker",
        "description": (
            "Network IDS flagged 12 unusual outbound connections to uncategorized external IPs. "
            "Host CPU, memory, and authentication logs are currently unavailable due to agent timeout."
        ),
        "incident_source": "Suricata Network IDS",
        "source_type": "Network IDS",
        "source_reliability": 0.85,
        "timestamp": "2026-12-08T12:40:00Z",
        "cpu_utilization": None,
        "memory_utilization": None,
        "failed_logins": None,
        "response_time_ms": None,
        "unusual_network_connections": 12,
        "suspicious_activity": True,
        "evidence_records": [
            {
                "attribute": "dns_tunnel_indicator",
                "value": "High-entropy TXT queries observed",
                "source_name": "CoreDNS Resolver Log",
                "source_type": "Security Log",
                "timestamp": "2026-12-08T12:41:00Z",
                "reliability_score": 0.82,
            },
        ],
    },
    {
        "sample_key": "conflicting_reports",
        "label": "[DEMO] 5. Conflicting Monitoring & Admin Reports (Conflict Hold POL-06)",
        "is_sample": True,
        "title": "[DEMO] Disputed CPU Saturation & Anomaly on Database Replica-03",
        "description": (
            "Automated monitoring reports critical CPU utilization (96%) and suspicious activity, "
            "whereas an on-call administrator report states CPU is normal (42%) and no suspicious behavior exists."
        ),
        "incident_source": "Prometheus Telemetry Agent",
        "source_type": "Monitoring System",
        "source_reliability": 0.92,
        "timestamp": "2026-12-08T13:30:00Z",
        "cpu_utilization": 96.0,
        "memory_utilization": 86.0,
        "failed_logins": 9,
        "response_time_ms": 1650.0,
        "unusual_network_connections": 1,
        "suspicious_activity": True,
        "evidence_records": [
            {
                "attribute": "cpu_utilization",
                "value": 42.0,
                "source_name": "Admin Report (On-Call Ticket)",
                "source_type": "Administrator Report",
                "timestamp": "2026-12-08T13:32:00Z",
                "reliability_score": 0.65,
            },
            {
                "attribute": "suspicious_activity",
                "value": False,
                "source_name": "Admin Report (On-Call Ticket)",
                "source_type": "Administrator Report",
                "timestamp": "2026-12-08T13:32:00Z",
                "reliability_score": 0.65,
            },
        ],
    },
    {
        "sample_key": "unreliable_source_tip",
        "label": "[DEMO] 6. Unreliable Source & Duplicate Report (Manual Review Required)",
        "is_sample": True,
        "title": "[DEMO] Unverified Slowness & Port Scan Claim on Staging Portal",
        "description": (
            "Low-reliability user ticket claims high latency and unusual connections on Staging Portal. "
            "Duplicate ticket entry submitted twice; reliability score falls below governance threshold."
        ),
        "incident_source": "Anonymous Helpdesk Ticket #884",
        "source_type": "User Ticket",
        "source_reliability": 0.35,
        "timestamp": "2026-12-08T14:10:00Z",
        "cpu_utilization": 40.0,
        "memory_utilization": 52.0,
        "failed_logins": 2,
        "response_time_ms": 1200.0,
        "unusual_network_connections": 1,
        "suspicious_activity": False,
        "evidence_records": [
            {
                "attribute": "response_time_ms",
                "value": 1200.0,
                "source_name": "Anonymous Helpdesk Ticket #884",
                "source_type": "User Ticket",
                "timestamp": "2026-12-08T14:11:00Z",
                "reliability_score": 0.35,
            },
        ],
    },
]


def get_sample_by_key(sample_key: str) -> Dict[str, Any]:
    """Return a deep-enough copy of a sample incident dictionary by its sample_key."""
    for item in SAMPLE_INCIDENTS:
        if item["sample_key"] == sample_key:
            copied = dict(item)
            copied["evidence_records"] = [dict(r) for r in item.get("evidence_records", [])]
            return copied
    raise KeyError(f"Unknown sample_key: {sample_key}")
