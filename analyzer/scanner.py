import subprocess
import json
import os
import tempfile


def run_bandit_scan(target_path):
    """Run Bandit security scanner on the target project.
    Returns a list of findings in a normalized format.
    """
    try:
        result = subprocess.run(
            ["bandit", "-r", target_path, "-f", "json", "-q"],
            capture_output=True, text=True, timeout=120
        )
        if result.returncode in (0, 1):  # 1 means issues found (that's expected)
            data = json.loads(result.stdout)
            findings = []
            for issue in data.get("results", []):
                findings.append({
                    "tool": "Bandit",
                    "severity": issue.get("issue_severity", "LOW").upper(),
                    "confidence": issue.get("issue_confidence", "LOW").upper(),
                    "file": issue.get("filename", ""),
                    "line": issue.get("line_number", 0),
                    "test_id": issue.get("test_id", ""),
                    "test_name": issue.get("test_name", ""),
                    "description": issue.get("issue_text", ""),
                    "code": issue.get("code", "").strip(),
                })
            return findings
        return []
    except FileNotFoundError:
        print("[WARNING] Bandit not installed. Skipping Bandit scan.")
        return []
    except subprocess.TimeoutExpired:
        print("[WARNING] Bandit scan timed out.")
        return []
    except json.JSONDecodeError:
        print("[WARNING] Failed to parse Bandit output.")
        return []


def check_unsafe_patterns(target_path):
    """Custom check for unsafe Python patterns not always caught by Bandit."""
    unsafe_patterns = {
        "eval() usage": ("eval(", "High", "Dynamic code execution via eval() can lead to code injection attacks"),
        "exec() usage": ("exec(", "High", "Dynamic code execution via exec() can lead to code injection attacks"),
        "pickle.load()": ("pickle.load(", "High", "Unpickling untrusted data can lead to arbitrary code execution"),
        "shell=True in subprocess": ("shell=True", "High", "Using shell=True in subprocess can lead to command injection"),
        "mktemp usage": ("mktemp(", "Medium", "mktemp is deprecated; use mkstemp or TemporaryFile instead"),
        "assert used in non-test": ("assert ", "Low", "assert statements are removed when Python runs with -O flag"),
        "input() in Python 2 style": ("input(", "Medium", "Using input() without ast.literal_eval can be dangerous"),
        "sqlite3 with string formatting": ("execute(\"", "High", "SQL injection risk: use parameterized queries instead of string formatting"),
    }

    findings = []
    for root, dirs, files in os.walk(target_path):
        # Skip common non-source dirs
        dirs[:] = [d for d in dirs if d not in ("venv", ".venv", ".git", "__pycache__", "node_modules", ".eggs")]
        for file in files:
            if not file.endswith(".py"):
                continue
            filepath = os.path.join(root, file)
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
                for i, line in enumerate(lines, 1):
                    for pattern_name, (pattern, severity, desc) in unsafe_patterns.items():
                        if pattern in line:
                            findings.append({
                                "tool": "Custom Pattern Check",
                                "severity": severity,
                                "confidence": "MEDIUM",
                                "file": filepath,
                                "line": i,
                                "test_name": pattern_name,
                                "description": desc,
                                "code": line.strip(),
                            })
            except Exception:
                continue
    return findings
