import streamlit as st
import time
import random
from datetime import datetime
from typing import List, Dict, Any, Optional
import json
import altair as alt

# Initialize session state
if 'targets' not in st.session_state:
    st.session_state.targets = []
if 'scans' not in st.session_state:
    st.session_state.scans = []
if 'findings' not in st.session_state:
    st.session_state.findings = {}
if "nav_page" not in st.session_state:
    st.session_state.nav_page = "Dashboard"
if "pending_nav_page" not in st.session_state:
    st.session_state.pending_nav_page = None
if "current_scan" not in st.session_state:
    st.session_state.current_scan = None
if "current_finding" not in st.session_state:
    st.session_state.current_finding = None
if "current_report_scan" not in st.session_state:
    st.session_state.current_report_scan = None

# Simulated data
VULN_TYPES = [
    "SQL Injection", "XSS", "Broken Authentication", "Sensitive Data Exposure",
    "Broken Access Control", "Security Misconfiguration", "XSS (Stored)",
    "Insecure Deserialization", "Using Components with Known Vulnerabilities",
    "Insufficient Logging & Monitoring"
]

SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]

SAMPLE_PAYLOADS = {
    "SQL Injection": ["' OR '1'='1", "' OR 1=1--", "admin'--"],
    "XSS": ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "javascript:alert(1)"],
    "Broken Authentication": ["admin:admin", "admin:password", "admin:admin123"],
}

OWASP_CWE = {
    "SQL Injection": {"owasp": "A03:2021 – Injection", "cwe": "CWE-89"},
    "XSS": {"owasp": "A03:2021 – Injection", "cwe": "CWE-79"},
    "XSS (Stored)": {"owasp": "A03:2021 – Injection", "cwe": "CWE-79"},
    "Broken Authentication": {"owasp": "A07:2021 – Identification and Authentication Failures", "cwe": "CWE-287"},
    "Sensitive Data Exposure": {"owasp": "A02:2021 – Cryptographic Failures", "cwe": "CWE-200"},
    "Broken Access Control": {"owasp": "A01:2021 – Broken Access Control", "cwe": "CWE-284"},
    "Security Misconfiguration": {"owasp": "A05:2021 – Security Misconfiguration", "cwe": "CWE-16"},
    "Insecure Deserialization": {"owasp": "A08:2021 – Software and Data Integrity Failures", "cwe": "CWE-502"},
    "Using Components with Known Vulnerabilities": {"owasp": "A06:2021 – Vulnerable and Outdated Components", "cwe": "CWE-1104"},
    "Insufficient Logging & Monitoring": {"owasp": "A09:2021 – Security Logging and Monitoring Failures", "cwe": "CWE-778"},
}

# Simulated LLM responses
LLM_RESPONSES = {
    "explanation": "This vulnerability occurs when untrusted data is included in a web page without proper validation or escaping.",
    "exploitation": "An attacker could inject malicious scripts that execute in the victim's browser, potentially stealing cookies or redirecting to malicious sites.",
    "impact": "This could lead to account takeover, data theft, and complete compromise of user sessions.",
    "remediation": "Always validate and sanitize user input. Use proper output encoding when displaying user-controlled content.",
    "false_positive": "This is unlikely to be a false positive as the payload was successfully executed in the context of the application."
}

class Target:
    def __init__(self, name: str, url: str, auth_required: bool = False, notes: str = ""):
        self.id = str(len(st.session_state.targets) + 1)
        self.name = name
        self.url = url
        self.auth_required = auth_required
        self.notes = notes
        self.created_at = datetime.now()

class Scan:
    def __init__(self, target_id: str):
        self.id = str(len(st.session_state.scans) + 1)
        self.target_id = target_id
        self.status = "Queued"
        self.started_at = datetime.now()
        self.completed_at = None
        self.findings = []

def _inject_ui_theme():
    st.markdown(
        """
<style>
  :root {
    --sx-bg: #0b1220;
    --sx-panel: #0f1b2d;
    --sx-border: rgba(255,255,255,0.08);
    --sx-text: rgba(255,255,255,0.92);
    --sx-muted: rgba(255,255,255,0.62);
    --sx-accent: #7c3aed;
    --sx-accent2: #22c55e;
  }

  .stApp {
    background: radial-gradient(1200px 600px at 20% 0%, rgba(124,58,237,0.18), transparent 55%),
                radial-gradient(900px 500px at 100% 10%, rgba(34,197,94,0.12), transparent 55%),
                var(--sx-bg);
  }

  .sx-header {
    padding: 14px 16px;
    border: 1px solid var(--sx-border);
    background: linear-gradient(180deg, rgba(15,27,45,0.92), rgba(15,27,45,0.65));
    border-radius: 14px;
    margin-bottom: 14px;
  }
  .sx-title {
    font-size: 24px;
    font-weight: 700;
    color: var(--sx-text);
    margin: 0;
    line-height: 1.15;
  }
  .sx-subtitle {
    margin: 6px 0 0 0;
    color: var(--sx-muted);
    font-size: 13px;
  }

  .sx-card {
    border: 1px solid var(--sx-border);
    background: rgba(15,27,45,0.85);
    border-radius: 14px;
    padding: 12px 14px;
  }
  .sx-card-label {
    color: var(--sx-muted);
    font-size: 12px;
    margin-bottom: 6px;
  }
  .sx-card-value {
    font-size: 22px;
    font-weight: 700;
    color: var(--sx-text);
  }

  .sx-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 12px;
    border: 1px solid var(--sx-border);
    background: rgba(255,255,255,0.04);
    color: var(--sx-text);
    white-space: nowrap;
  }
  .sx-dot {
    width: 8px;
    height: 8px;
    border-radius: 999px;
    display: inline-block;
  }
  .sx-muted {
    color: var(--sx-muted);
    font-size: 13px;
  }

  section[data-testid="stSidebar"] {
    background: rgba(15,27,45,0.65);
    border-right: 1px solid var(--sx-border);
  }
  .stMarkdown, .stText, .stCaption {
    color: var(--sx-text);
  }

  .sx-sidebar-brand {
    padding: 12px 12px;
    border: 1px solid var(--sx-border);
    background: linear-gradient(180deg, rgba(124,58,237,0.16), rgba(15,27,45,0.65));
    border-radius: 14px;
    margin-bottom: 12px;
  }
  .sx-sidebar-brand-title {
    font-size: 18px;
    font-weight: 800;
    letter-spacing: 0.3px;
    margin: 0;
  }
  .sx-sidebar-brand-sub {
    margin-top: 6px;
    font-size: 12px;
    color: var(--sx-muted);
  }
  .sx-pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 4px 10px;
    border-radius: 999px;
    border: 1px solid var(--sx-border);
    background: rgba(255,255,255,0.04);
    color: var(--sx-text);
    font-size: 12px;
  }

  .sx-sidebar-snapshot {
    border: 1px solid var(--sx-border);
    background: rgba(15,27,45,0.55);
    border-radius: 14px;
    padding: 10px 12px;
    margin-bottom: 12px;
  }
  .sx-sidebar-snapshot-grid {
    display: grid;
    grid-template-columns: 1fr 1fr 1fr;
    gap: 8px;
    margin-top: 8px;
  }
  .sx-mini {
    border: 1px solid var(--sx-border);
    background: rgba(255,255,255,0.03);
    border-radius: 12px;
    padding: 8px 10px;
  }
  .sx-mini-k {
    color: var(--sx-muted);
    font-size: 11px;
    margin-bottom: 4px;
  }
  .sx-mini-v {
    font-size: 16px;
    font-weight: 800;
    line-height: 1.1;
  }

  section[data-testid="stSidebar"] div[role="radiogroup"] {
    gap: 8px;
  }
  section[data-testid="stSidebar"] div[role="radiogroup"] div[role="radio"] {
    border: 1px solid var(--sx-border);
    background: rgba(255,255,255,0.03);
    border-radius: 12px;
    padding: 10px 12px;
    transition: all 120ms ease;
  }
  section[data-testid="stSidebar"] div[role="radiogroup"] div[role="radio"]:hover {
    border-color: rgba(124,58,237,0.45);
    background: rgba(124,58,237,0.10);
  }
  section[data-testid="stSidebar"] div[role="radiogroup"] div[role="radio"][aria-checked="true"] {
    border-color: rgba(124,58,237,0.65);
    background: rgba(124,58,237,0.16);
    box-shadow: 0 0 0 1px rgba(124,58,237,0.25) inset;
  }
  section[data-testid="stSidebar"] div[role="radiogroup"] div[role="radio"] * {
    color: var(--sx-text) !important;
  }
</style>
        """,
        unsafe_allow_html=True,
    )

def _sx_header(title: str, subtitle: str):
    st.markdown(
        f"""
<div class="sx-header">
  <div class="sx-title">{title}</div>
  <div class="sx-subtitle">{subtitle}</div>
</div>
        """,
        unsafe_allow_html=True,
    )

def _sx_card(label: str, value: str):
    st.markdown(
        f"""
<div class="sx-card">
  <div class="sx-card-label">{label}</div>
  <div class="sx-card-value">{value}</div>
</div>
        """,
        unsafe_allow_html=True,
    )

def _badge(label: str, color: str):
    st.markdown(
        f"""
<span class="sx-badge"><span class="sx-dot" style="background:{color}"></span>{label}</span>
        """,
        unsafe_allow_html=True,
    )

def _severity_color(sev: str) -> str:
    return {
        "Critical": "#ef4444",
        "High": "#f97316",
        "Medium": "#eab308",
        "Low": "#22c55e",
        "Info": "#60a5fa",
    }.get(sev, "#a3a3a3")

def _status_color(status: str) -> str:
    return {
        "Running": "#60a5fa",
        "Queued": "#a3a3a3",
        "Completed": "#22c55e",
        "Failed": "#ef4444",
    }.get(status, "#a3a3a3")

def _fmt_dt(dt: Optional[datetime]) -> str:
    if not dt:
        return "—"
    return dt.strftime("%Y-%m-%d %H:%M:%S")

def _get_target_by_id(target_id: str):
    return next((t for t in st.session_state.targets if t.id == target_id), None)

def _get_scan_by_id(scan_id: str):
    return next((s for s in st.session_state.scans if s.id == scan_id), None)

def _get_finding(scan_id: str, finding_id: str):
    return next((f for f in st.session_state.findings.get(scan_id, []) if f["id"] == finding_id), None)

def _request_nav(page: str):
    st.session_state.pending_nav_page = page
    st.rerun()

def _simulate_llm_intelligence(finding: Dict[str, Any]) -> Dict[str, Any]:
    severity_weight = {"Critical": 9, "High": 7, "Medium": 5, "Low": 3, "Info": 1}
    base = severity_weight.get(finding.get("severity"), 5)
    noise = random.randint(-1, 1)
    exploitability = max(0, min(10, base + noise))

    vuln_type = finding.get("type", "Vulnerability")
    endpoint = finding.get("endpoint", "/")
    payload = finding.get("payload", "")

    explanation = (
        f"{vuln_type} was detected at `{endpoint}` based on a simulated request/response pattern consistent "
        "with insecure input handling. This section represents Scan-X's intelligence layer translating a "
        "scanner finding into developer-friendly context."
    )

    exploitation = (
        f"An attacker can send crafted input (example payload: `{payload}`) to `{endpoint}` to trigger the "
        f"{vuln_type} behavior and influence application logic or client-side execution."
    )

    impact = (
        "Potential impact includes unauthorized access, data exposure, or account compromise depending on "
        "where the vulnerable endpoint is used and what privileges it operates under."
    )

    remediation = (
        "Apply strict server-side validation, enforce allowlists, and use context-aware encoding. "
        "For injection classes, use parameterized queries and avoid string concatenation."
    )

    false_positive = (
        "Likelihood of false positive is estimated based on confidence + evidence quality. In this prototype, "
        "confidence is simulated; treat this as an example of how Scan-X would reason about signal quality."
    )

    return {
        "explanation": explanation,
        "exploitation": exploitation,
        "impact": impact,
        "remediation": remediation,
        "false_positive": false_positive,
        "exploitability_score": exploitability,
    }

def generate_findings(target_id: str, scan_id: str) -> List[Dict[str, Any]]:
    """Generate simulated findings for a scan"""
    num_findings = random.randint(3, 7)
    findings = []
    
    for i in range(num_findings):
        vuln_type = random.choice(VULN_TYPES)
        severity = random.choice(SEVERITIES)
        payload = random.choice(SAMPLE_PAYLOADS.get(vuln_type, ["test=123"]))
        mapping = OWASP_CWE.get(vuln_type, {"owasp": "A10:2021 – Server-Side Request Forgery", "cwe": "CWE-918"})
        finding = {
            "id": f"{scan_id}-{i+1}",
            "scan_id": scan_id,
            "target_id": target_id,
            "title": f"{vuln_type} in {random.choice(['login', 'profile', 'api', 'admin'])} endpoint",
            "type": vuln_type,
            "severity": severity,
            "confidence": random.choice(["High", "Medium", "Low"]),
            "endpoint": f"/api/{random.choice(['user', 'admin', 'data'])}/{random.randint(1, 100)}",
            "description": f"A {severity.lower()} severity {vuln_type} vulnerability was identified.",
            "payload": payload,
            "evidence": f"Simulated evidence: payload signature matched in response body for `{payload}`.",
            "owasp": mapping["owasp"],
            "cwe": mapping["cwe"],
            "request": {
                "method": random.choice(["GET", "POST"]),
                "url": f"https://example.com/api/endpoint/{random.randint(1, 100)}",
                "headers": {"Content-Type": "application/json"},
                "body": json.dumps({"param": payload}) if vuln_type in SAMPLE_PAYLOADS else ""
            },
            "response": {
                "status_code": 200,
                "body": "Vulnerable response detected"
            },
            "llm_analysis": None
        }
        finding["llm_analysis"] = _simulate_llm_intelligence(finding)
        findings.append(finding)
    
    return findings

def run_scan(target_id: str):
    """Simulate a scan running"""
    scan = Scan(target_id)
    st.session_state.scans.append(scan)
    
    # Update scan status
    scan.status = "Running"
    
    # Simulate scan time
    time.sleep(random.uniform(3, 5))
    
    # Generate findings
    findings = generate_findings(target_id, scan.id)
    st.session_state.findings[scan.id] = findings
    scan.findings = [f["id"] for f in findings]
    
    # Update scan status
    scan.status = "Completed"
    scan.completed_at = datetime.now()
    
    return scan.id

def dashboard_page():
    _sx_header(
        "Scan-X Dashboard",
        "Self-hosted DAST + AppSec intelligence (prototype mode). All data is simulated in memory.",
    )

    total_targets = len(st.session_state.targets)
    total_scans = len(st.session_state.scans)
    total_findings = sum(len(v) for v in st.session_state.findings.values())
    last_scan = st.session_state.scans[-1] if st.session_state.scans else None
    last_status = last_scan.status if last_scan else "No scans yet"

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        _sx_card("Total Targets", str(total_targets))
    with m2:
        _sx_card("Total Scans", str(total_scans))
    with m3:
        _sx_card("Open Vulnerabilities", str(total_findings))
    with m4:
        _sx_card("Last Scan Status", last_status)

    left, right = st.columns([2, 1])
    with left:
        st.subheader("Risk Distribution")
        severity_order = ["Critical", "High", "Medium", "Low", "Info"]
        risk_counts = {sev: 0 for sev in severity_order}
        for findings in st.session_state.findings.values():
            for finding in findings:
                risk_counts[finding.get("severity", "Info")] += 1

        chart_rows = [{"Severity": s, "Count": risk_counts[s], "Color": _severity_color(s)} for s in severity_order]
        chart = (
            alt.Chart(alt.Data(values=chart_rows))
            .mark_bar(cornerRadiusTopLeft=6, cornerRadiusTopRight=6)
            .encode(
                x=alt.X("Severity:N", sort=severity_order),
                y=alt.Y("Count:Q"),
                color=alt.Color("Color:N", scale=None, legend=None),
                tooltip=["Severity:N", "Count:Q"],
            )
            .properties(height=220)
        )
        st.altair_chart(chart, use_container_width=True)

    with right:
        st.subheader("Operational Snapshot")
        with st.container(border=True):
            if last_scan:
                target = _get_target_by_id(last_scan.target_id)
                st.markdown(f"**Last Scan:** #{last_scan.id}")
                if target:
                    st.markdown(f"**Target:** {target.name}")
                    st.markdown(f"**URL:** `{target.url}`")
                st.markdown("**Status:**")
                _badge(last_scan.status, _status_color(last_scan.status))
                st.markdown(f"<div class='sx-muted'>Started: {_fmt_dt(last_scan.started_at)}<br/>Completed: {_fmt_dt(last_scan.completed_at)}</div>", unsafe_allow_html=True)
            else:
                st.markdown("<div class='sx-muted'>No scans yet. Add a target and start a scan to generate findings.</div>", unsafe_allow_html=True)

def targets_page():
    _sx_header(
        "Targets",
        "Register targets, track auth requirements, and trigger simulated DAST scans.",
    )

    with st.container(border=True):
        st.markdown("**Add Target**")
        with st.form("target_form"):
            c1, c2 = st.columns(2)
            with c1:
                name = st.text_input("Name*")
            with c2:
                url = st.text_input("URL*")
            c3, c4 = st.columns([1, 3])
            with c3:
                auth_required = st.checkbox("Auth required")
            with c4:
                notes = st.text_input("Notes")

            submit = st.form_submit_button("Add Target")
            if submit:
                if name and url:
                    target = Target(name, url, auth_required, notes)
                    st.session_state.targets.append(target)
                    st.success(f"Target '{name}' added successfully!")
                else:
                    st.error("Name and URL are required fields.")

    st.subheader("Registered Targets")
    if not st.session_state.targets:
        st.info("No targets yet. Add your first target above.")
        return

    for target in st.session_state.targets:
        with st.container(border=True):
            top = st.columns([4, 3, 1, 2])
            top[0].markdown(f"**{target.name}**")
            top[1].code(target.url, language=None)
            with top[2]:
                _badge("Auth" if target.auth_required else "No Auth", "#60a5fa" if target.auth_required else "#22c55e")
            with top[3]:
                if st.button("Start Scan", key=f"scan_{target.id}"):
                    with st.spinner(f"Scan running on {target.name}..."):
                        scan_id = run_scan(target.id)
                    st.success(f"Scan completed: {len(st.session_state.findings.get(scan_id, []))} findings.")
                    _request_nav("Scans")

            if target.notes:
                st.markdown(f"<div class='sx-muted'>{target.notes}</div>", unsafe_allow_html=True)

def scans_page():
    _sx_header(
        "Scans",
        "Review scan history, status transitions, and generate mocked reports.",
    )
    
    if not st.session_state.scans:
        st.info("No scans have been run yet.")
        return
    
    for scan in reversed(st.session_state.scans):
        target = _get_target_by_id(scan.target_id)
        target_name = target.name if target else "Unknown Target"
        target_url = target.url if target else "N/A"

        with st.container(border=True):
            row = st.columns([1, 3, 3, 2, 2, 2])
            row[0].markdown(f"**#{scan.id}**")
            row[1].markdown(f"**{target_name}**")
            row[2].code(target_url, language=None)
            with row[3]:
                _badge(scan.status, _status_color(scan.status))
            row[4].markdown(f"<div class='sx-muted'>Started<br/>{_fmt_dt(scan.started_at)}</div>", unsafe_allow_html=True)
            row[5].markdown(f"<div class='sx-muted'>Completed<br/>{_fmt_dt(scan.completed_at)}</div>", unsafe_allow_html=True)

            if scan.status == "Completed" and scan.id in st.session_state.findings:
                findings = st.session_state.findings[scan.id]
                actions = st.columns([1, 1, 3])
                actions[0].markdown(f"<div class='sx-muted'>Findings: <b>{len(findings)}</b></div>", unsafe_allow_html=True)
                if actions[1].button("Open", key=f"open_scan_{scan.id}"):
                    st.session_state.current_scan = scan.id
                    st.session_state.current_finding = None
                    _request_nav("Findings")
                if actions[2].button("Generate Report", key=f"scan_report_{scan.id}"):
                    st.session_state.current_report_scan = scan.id
                    _request_nav("Report")

def findings_page():
    _sx_header(
        "Findings",
        "Triaged vulnerability findings generated by the simulated scan engine.",
    )
    
    scan_id = st.session_state.get("current_scan")
    if not scan_id or scan_id not in st.session_state.findings:
        st.warning("No scan selected or no findings available.")
        if st.button("Back to Scans"):
            st.session_state.current_scan = None
            st.session_state.current_finding = None
            _request_nav("Scans")
        return
    
    findings = st.session_state.findings[scan_id]
    
    st.subheader(f"Findings for Scan #{scan_id}")

    top = st.columns([3, 2, 2, 1])
    with top[0]:
        selected_sev = st.multiselect("Severity", ["Critical", "High", "Medium", "Low", "Info"], default=["Critical", "High", "Medium", "Low"])
    with top[1]:
        selected_conf = st.multiselect("Confidence", ["High", "Medium", "Low"], default=["High", "Medium", "Low"])
    with top[2]:
        query = st.text_input("Search", placeholder="title / endpoint / type")

    filtered = []
    q = (query or "").strip().lower()
    for f in findings:
        if f.get("severity") not in selected_sev:
            continue
        if f.get("confidence") not in selected_conf:
            continue
        blob = f"{f.get('title','')} {f.get('endpoint','')} {f.get('type','')}".lower()
        if q and q not in blob:
            continue
        filtered.append(f)

    if not filtered:
        st.info("No findings match your filters.")
    else:
        for finding in filtered:
            with st.container(border=True):
                r = st.columns([4, 2, 2, 2, 2, 1])
                r[0].markdown(f"**{finding['title']}**")
                r[1].code(finding["endpoint"], language=None)
                r[2].markdown(f"<div class='sx-muted'>Type</div>{finding['type']}", unsafe_allow_html=True)
                with r[3]:
                    _badge(finding["severity"], _severity_color(finding["severity"]))
                r[4].markdown(f"<div class='sx-muted'>Confidence</div>{finding['confidence']}", unsafe_allow_html=True)
                if r[5].button("View", key=f"detail_{finding['id']}"):
                    st.session_state.current_finding = finding["id"]
                    _request_nav("Finding Detail")
    
    if st.button("Back to Scans"):
        st.session_state.current_scan = None
        st.session_state.current_finding = None
        _request_nav("Scans")

def generate_report(scan_id: str, finding_id: str):
    """Generate a simple report for a finding"""
    finding = _get_finding(scan_id, finding_id)
    if not finding:
        st.error("Finding not found")
        return

    llm = finding.get("llm_analysis") or _simulate_llm_intelligence(finding)
    report = (
        "# Scan-X Security Report\n"
        "## Vulnerability Report\n\n"
        f"**Finding ID:** {finding['id']}\n"
        f"**Severity:** {finding['severity']}\n"
        f"**Type:** {finding['type']}\n"
        f"**Endpoint:** {finding['endpoint']}\n"
        f"**Confidence:** {finding['confidence']}\n"
        f"**OWASP:** {finding.get('owasp', 'N/A')}\n"
        f"**CWE:** {finding.get('cwe', 'N/A')}\n"
        f"**Exploitability (0-10):** {llm.get('exploitability_score', 'N/A')}\n\n"
        "## Description\n"
        f"{finding['description']}\n\n"
        "## Evidence\n"
        f"{finding.get('evidence', '')}\n\n"
        "## Request\n"
        "```\n"
        f"{json.dumps(finding['request'], indent=2)}\n"
        "```\n\n"
        "## Response\n"
        "```\n"
        f"{json.dumps(finding['response'], indent=2)}\n"
        "```\n\n"
        "## Intelligence Layer (Simulated)\n"
        "### Explain this to a developer\n"
        f"{llm.get('explanation', '')}\n\n"
        "### How this is exploited in real life\n"
        f"{llm.get('exploitation', '')}\n\n"
        "### Business impact\n"
        f"{llm.get('impact', '')}\n\n"
        "### How to fix it\n"
        f"{llm.get('remediation', '')}\n\n"
        "### Is this likely a false positive?\n"
        f"{llm.get('false_positive', '')}\n"
    )
    
    st.download_button(
        label="Download Report",
        data=report,
        file_name=f"scanx_report_{finding_id}.md",
        mime="text/markdown"
    )

def _generate_scan_report(scan_id: str) -> str:
    scan = _get_scan_by_id(scan_id)
    if not scan:
        return "Scan not found"

    target = _get_target_by_id(scan.target_id)
    target_name = target.name if target else "Unknown Target"
    target_url = target.url if target else "N/A"
    findings = st.session_state.findings.get(scan_id, [])

    severity_order = ["Critical", "High", "Medium", "Low", "Info"]
    risk_counts = {sev: 0 for sev in severity_order}
    for f in findings:
        risk_counts[f.get("severity", "Info")] = risk_counts.get(f.get("severity", "Info"), 0) + 1

    lines = []
    lines.append("# Scan-X Report")
    lines.append("## Cover")
    lines.append(f"**Scan ID:** {scan_id}")
    lines.append(f"**Target:** {target_name}")
    lines.append(f"**URL:** {target_url}")
    lines.append(f"**Status:** {scan.status}")
    lines.append(f"**Started:** {scan.started_at.strftime('%Y-%m-%d %H:%M:%S')}")
    if scan.completed_at:
        lines.append(f"**Completed:** {scan.completed_at.strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")

    lines.append("## Risk Overview")
    for sev in severity_order:
        lines.append(f"- {sev}: {risk_counts.get(sev, 0)}")
    lines.append("")

    lines.append("## Vulnerability List")
    if not findings:
        lines.append("No findings were generated.")
        return "\n".join(lines)

    for f in findings:
        lines.append(f"- [{f['severity']}] {f['title']} ({f['endpoint']})")
    lines.append("")

    lines.append("## Findings (Detailed)")
    for f in findings:
        llm = f.get("llm_analysis") or _simulate_llm_intelligence(f)
        lines.append(f"### {f['severity']}: {f['title']}")
        lines.append(f"**Endpoint:** {f['endpoint']}")
        lines.append(f"**Type:** {f['type']}")
        lines.append(f"**Confidence:** {f['confidence']}")
        lines.append(f"**OWASP:** {f.get('owasp', 'N/A')}")
        lines.append(f"**CWE:** {f.get('cwe', 'N/A')}")
        lines.append(f"**Exploitability (0-10):** {llm.get('exploitability_score', 'N/A')}")
        lines.append("")
        lines.append("**Description**")
        lines.append(f["description"])
        lines.append("")
        lines.append("**Impact**")
        lines.append(llm.get("impact", ""))
        lines.append("")
        lines.append("**Fix**")
        lines.append(llm.get("remediation", ""))
        lines.append("")
        lines.append("**LLM Explanation**")
        lines.append(llm.get("explanation", ""))
        lines.append("")
    return "\n".join(lines)

def report_page():
    _sx_header(
        "Report Generator",
        "Mocked reporting pipeline: preview and download a scan report assembled from simulated findings.",
    )
    scan_id = st.session_state.get("current_report_scan")
    if not scan_id:
        st.info("Select a completed scan and click 'Generate Report' to preview and download it.")
        return

    report = _generate_scan_report(scan_id)
    st.subheader(f"Report Preview (Scan #{scan_id})")
    st.code(report, language="markdown")
    st.download_button(
        label="Download Report",
        data=report,
        file_name=f"scanx_scan_report_{scan_id}.md",
        mime="text/markdown",
    )

def finding_detail_page():
    _sx_header(
        "Finding Detail",
        "Deep dive into a single vulnerability with simulated evidence and intelligence.",
    )
    scan_id = st.session_state.get("current_scan")
    finding_id = st.session_state.get("current_finding")
    if not scan_id or not finding_id:
        st.info("Open a scan in Findings and click 'View' on a finding to see its detail page.")
        return

    finding = _get_finding(scan_id, finding_id)
    if not finding:
        st.error("Finding not found")
        return

    llm = finding.get("llm_analysis")
    if not llm:
        llm = _simulate_llm_intelligence(finding)
        finding["llm_analysis"] = llm

    title_row = st.columns([6, 2])
    title_row[0].markdown(f"### {finding['title']}")
    with title_row[1]:
        _badge(finding["severity"], _severity_color(finding["severity"]))

    meta = st.columns(5)
    meta[0].markdown(f"<div class='sx-muted'>Endpoint</div><code>{finding['endpoint']}</code>", unsafe_allow_html=True)
    meta[1].markdown(f"<div class='sx-muted'>Type</div>{finding['type']}", unsafe_allow_html=True)
    meta[2].markdown(f"<div class='sx-muted'>Confidence</div>{finding['confidence']}", unsafe_allow_html=True)
    meta[3].markdown(f"<div class='sx-muted'>OWASP</div>{finding.get('owasp','N/A')}", unsafe_allow_html=True)
    meta[4].markdown(f"<div class='sx-muted'>CWE</div>{finding.get('cwe','N/A')}", unsafe_allow_html=True)

    t1, t2, t3, t4, t5 = st.tabs(["Overview", "Request/Response", "Intelligence", "References", "Report"])

    with t1:
        st.markdown("**Description**")
        st.write(finding.get("description", ""))
        st.markdown("**Simulated Payload**")
        st.code(finding.get("payload", ""), language=None)
        st.markdown("**Fake Scanner Evidence**")
        st.write(finding.get("evidence", ""))

    with t2:
        req = finding.get("request", {})
        res = finding.get("response", {})
        st.markdown("**HTTP Request**")
        st.code(json.dumps(req, indent=2), language="json")
        st.markdown("**HTTP Response**")
        st.code(json.dumps(res, indent=2), language="json")

    with t3:
        c = st.columns([2, 3])
        c[0].metric("Exploitability (0-10)", llm.get("exploitability_score", "N/A"))
        if c[1].button("Regenerate LLM Insight", key=f"regen_llm_{finding_id}"):
            finding["llm_analysis"] = _simulate_llm_intelligence(finding)
            st.rerun()
        st.markdown("**Explain this to a developer**")
        st.write(llm.get("explanation", ""))
        st.markdown("**How this is exploited in real life**")
        st.write(llm.get("exploitation", ""))
        st.markdown("**Business impact**")
        st.write(llm.get("impact", ""))
        st.markdown("**How to fix it**")
        st.write(llm.get("remediation", ""))
        st.markdown("**Is this likely a false positive?**")
        st.write(llm.get("false_positive", ""))

    with t4:
        st.markdown("**OWASP Mapping**")
        st.write(finding.get("owasp", "N/A"))
        st.markdown("**CWE**")
        st.write(finding.get("cwe", "N/A"))

    with t5:
        st.markdown("**Download a per-finding report (mocked)**")
        generate_report(scan_id, finding_id)

    nav = st.columns([1, 1, 6])
    if nav[0].button("Back to Findings", key="back_to_findings"):
        _request_nav("Findings")

def main():
    st.set_page_config(
        page_title="Scan-X",
        page_icon="🔍",
        layout="wide",
        initial_sidebar_state="expanded"
    )

    _inject_ui_theme()
    
    # Sidebar navigation
    total_targets = len(st.session_state.targets)
    total_scans = len(st.session_state.scans)
    total_findings = sum(len(v) for v in st.session_state.findings.values())

    st.sidebar.markdown(
        """
<div class="sx-sidebar-brand">
  <div class="sx-sidebar-brand-title">Scan-X</div>
  <div class="sx-sidebar-brand-sub">Prototype Mode · Simulated DAST + AppSec Intelligence</div>
  <div style="margin-top:10px; display:flex; gap:8px; flex-wrap:wrap;">
    <span class="sx-pill">In-memory</span>
    <span class="sx-pill">No external scanners</span>
    <span class="sx-pill">Demo intelligence</span>
  </div>
</div>
        """,
        unsafe_allow_html=True,
    )

    st.sidebar.markdown(
        f"""
<div class="sx-sidebar-snapshot">
  <div style="font-weight:800;">Workspace Snapshot</div>
  <div class="sx-sidebar-snapshot-grid">
    <div class="sx-mini"><div class="sx-mini-k">Targets</div><div class="sx-mini-v">{total_targets}</div></div>
    <div class="sx-mini"><div class="sx-mini-k">Scans</div><div class="sx-mini-v">{total_scans}</div></div>
    <div class="sx-mini"><div class="sx-mini-k">Vulns</div><div class="sx-mini-v">{total_findings}</div></div>
  </div>
</div>
        """,
        unsafe_allow_html=True,
    )

    st.sidebar.markdown("**Navigation**")
    pages = ["Dashboard", "Targets", "Scans", "Findings", "Finding Detail", "Report"]

    if st.session_state.pending_nav_page in pages:
        st.session_state.nav_page = st.session_state.pending_nav_page
        st.session_state.pending_nav_page = None

    if st.session_state.nav_page not in pages:
        st.session_state.nav_page = "Dashboard"
    page = st.sidebar.radio(
        "Navigation",
        pages,
        index=pages.index(st.session_state.nav_page),
        key="nav_page"
    )
    page = st.session_state.nav_page
    
    # Display the selected page
    if page == "Dashboard":
        dashboard_page()
    elif page == "Targets":
        targets_page()
    elif page == "Scans":
        scans_page()
    elif page == "Findings":
        findings_page()
    elif page == "Finding Detail":
        finding_detail_page()
    elif page == "Report":
        report_page()

if __name__ == "__main__":
    main()
