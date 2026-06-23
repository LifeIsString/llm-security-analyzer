import os
import re


# Common patterns for hardcoded secrets
SECRET_PATTERNS = [
    (r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']([^"\'\s]{8,})["\']', "API Key"),
    (r'(?i)(secret|secret[_-]?key)\s*[=:]\s*["\']([^"\'\s]{8,})["\']', "Secret Key"),
    (r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']([^"\'\s]{6,})["\']', "Password"),
    (r'(?i)(token|auth[_-]?token)\s*[=:]\s*["\']([^"\'\s]{8,})["\']', "Auth Token"),
    (r'(?i)(aws_access_key_id|aws_secret_access_key)\s*[=:]\s*["\']([^"\'\s]+)["\']', "AWS Credential"),
    (r'(?i)(sk-[a-zA-Z0-9]{20,}|pk-[a-zA-Z0-9]{20,})', "Stripe API Key"),
    (r'(?i)-----BEGIN (RSA |EC )?PRIVATE KEY-----', "Private Key"),
    (r'(?i)ghp_[a-zA-Z0-9]{36}', "GitHub Personal Access Token"),
    (r'(?i)(https?://[^:@\s]+:[^@\s]+@[^\s]+)', "URL-embedded Credential"),
    (r'(?i)(mongo[dblib]?\+\s*srv?\s*://[^@]+:[^@]+@)', "MongoDB Connection String with Password"),
]


def scan_for_secrets(target_path):
    """Scan files for hardcoded secrets and credentials."""
    findings = []

    for root, dirs, files in os.walk(target_path):
        dirs[:] = [d for d in dirs if d not in ("venv", ".venv", ".git", "__pycache__", "node_modules", ".eggs")]
        for file in files:
            # Only scan text-based source files
            if not any(file.endswith(ext) for ext in
                       [".py", ".js", ".ts", ".env", ".json", ".yaml", ".yml", ".ini", ".cfg", ".conf",
                        ".sh", ".bash", ".zsh", ".toml", ".txt", ".md", ".xml", ".html", ".vue"]):
                continue
            filepath = os.path.join(root, file)
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                lines = content.split("\n")

                for i, line in enumerate(lines, 1):
                    for pattern, secret_type in SECRET_PATTERNS:
                        match = re.search(pattern, line.strip())
                        if match:
                            # Mask the actual secret for display
                            masked_line = line.strip()
                            if len(masked_line) > 60:
                                masked_line = masked_line[:40] + "..." + masked_line[-17:]
                            findings.append({
                                "tool": "Secret Scanner",
                                "severity": "HIGH",
                                "confidence": "MEDIUM",
                                "file": filepath,
                                "line": i,
                                "test_name": f"Hardcoded {secret_type}",
                                "description": f"Potential hardcoded {secret_type} detected. "
                                               f"Credentials should use environment variables or a secrets manager.",
                                "code": masked_line,
                            })
            except Exception:
                continue

    return findings
