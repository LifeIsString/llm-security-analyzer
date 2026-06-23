import json
import os


def generate_report_with_llm(findings, project_name="Unknown Project"):
    if not findings:
        return "No security issues were detected."

    severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = f.get("severity", "LOW").upper()
        if sev in severity_counts:
            severity_counts[sev] += 1

    tools_used = set(f.get("tool", "Unknown") for f in findings)

    api_key = os.environ.get("LLM_API_KEY")
    if api_key:
        try:
            return _call_llm_api(findings, project_name, severity_counts, tools_used, api_key)
        except Exception:
            return _fallback_summary(project_name, severity_counts, tools_used)

    return _fallback_summary(project_name, severity_counts, tools_used)


def _call_llm_api(findings, project_name, severity_counts, tools_used, api_key):
    import requests

    finding_summaries = []
    for f in findings[:20]:
        finding_summaries.append(
            f"- [{f['severity']}] {f['test_name']} in {os.path.basename(f['file'])}:{f['line']} - {f['description'][:100]}"
        )

    if len(findings) > 20:
        finding_summaries.append(f"- ... and {len(findings) - 20} more findings")

    prompt = f"""Project: {project_name}
Tools: {', '.join(tools_used)}
Findings: {severity_counts['HIGH']} High, {severity_counts['MEDIUM']} Medium, {severity_counts['LOW']} Low

Key issues:
{chr(10).join(finding_summaries)}

Provide a brief security assessment covering overall posture, critical issues, and recommendations."""

    api_url = os.environ.get("LLM_API_URL", "https://api.openai.com/v1/chat/completions")
    model = os.environ.get("LLM_MODEL", "gpt-4o-mini")

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json"
    }

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": "You are a security engineer reviewing a scan report."},
            {"role": "user", "content": prompt}
        ],
        "max_tokens": 600,
        "temperature": 0.3,
    }

    response = requests.post(api_url, headers=headers, json=payload, timeout=30)
    if response.status_code == 200:
        return response.json()["choices"][0]["message"]["content"]
    else:
        raise Exception(f"API returned {response.status_code}")


def _fallback_summary(project_name, severity_counts, tools_used):
    high = severity_counts["HIGH"]
    medium = severity_counts["MEDIUM"]
    low = severity_counts["LOW"]

    parts = [f"Summary for {project_name}"]
    if high > 0:
        parts.append(f"- {high} high severity issue(s) found")
    if medium > 0:
        parts.append(f"- {medium} medium severity issue(s)")
    if low > 0:
        parts.append(f"- {low} low severity item(s)")
    parts.append(f"Scanners used: {', '.join(tools_used)}")
    return "\n".join(parts)
