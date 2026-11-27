from typing import List, Dict, Any
from app.models.engagement import Engagement
from app.models.scan import Finding

def generate_ai_executive_prompt(engagement: Engagement, findings: List[Finding]) -> Dict[str, Any]:
    """
    Generates an enterprise penetration test executive summary prompt payload
    tailored for LLM reasoning and professional report generation.
    """
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    cwe_map: Dict[str, int] = {}
    top_findings = []

    for f in findings:
        sev = f.severity.capitalize() if f.severity else "Info"
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        if f.cwe:
            cwe_map[f.cwe] = cwe_map.get(f.cwe, 0) + 1
        
        if f.severity in ["Critical", "High"]:
            top_findings.append({
                "title": f.title,
                "severity": f.severity,
                "url": f.url,
                "cwe": f.cwe,
                "cvss": f.cvss
            })

    sorted_cwes = sorted(cwe_map.items(), key=lambda x: x[1], reverse=True)[:5]

    prompt_text = (
        f"You are a Principal Security Consultant drafting an Executive Penetration Testing Summary for {engagement.company}.\n\n"
        f"Engagement Scope: {engagement.name}\n"
        f"Authorization Reference: {engagement.authorization_reference}\n"
        f"Total Findings: {len(findings)}\n"
        f"Severity Breakdown: Critical: {severity_counts['Critical']}, High: {severity_counts['High']}, "
        f"Medium: {severity_counts['Medium']}, Low: {severity_counts['Low']}, Info: {severity_counts['Info']}\n"
        f"Top CWE Categories: {', '.join(f'{cwe} ({cnt})' for cwe, cnt in sorted_cwes) if sorted_cwes else 'None'}\n\n"
        "Please provide:\n"
        "1. Executive Overview: High-level risk posture summary suitable for C-level leadership (CEO, CISO).\n"
        "2. Key Vulnerability Themes: Core systemic architectural weaknesses identified during testing.\n"
        "3. Business Risk & Impact Analysis: Financial, reputational, and compliance impacts.\n"
        "4. Strategic Remediation Roadmap: Prioritized 30/60/90-day corrective action matrix."
    )

    return {
        "engagement_id": str(engagement.id),
        "engagement_name": engagement.name,
        "company": engagement.company,
        "findings_count": len(findings),
        "severity_breakdown": severity_counts,
        "top_findings": top_findings[:10],
        "generated_prompt": prompt_text
    }
