import os
import re
import json
import urllib.request
import urllib.error


# Known vulnerable packages with versions (for offline reference)
# In production, we'd use Safety DB or OSV API
KNOWN_VULNERABILITIES = {
    "django": [("<3.2.25", "CVE-2024-XXXXX: SQL injection vulnerability")],
    "flask": [("<2.3.3", "CVE-2023-XXXXX: Information disclosure")],
    "requests": [("<2.31.0", "CVE-2023-32681: Information disclosure via redirect")],
    "urllib3": [("<1.26.18", "CVE-2023-45803: Request body injection")],
    "jinja2": [("<3.1.3", "CVE-2024-22195: XSS vulnerability")],
    "cryptography": [("<41.0.6", "CVE-2023-50782: Null pointer dereference")],
    "pillow": [("<10.1.0", "CVE-2023-44271: Remote code execution")],
    "tensorflow": [("<2.13.1", "CVE-2023-XXXXX: Multiple vulnerabilities")],
    "numpy": [("<1.24.3", "CVE-2023-XXXXX: Buffer overflow")],
    "protobuf": [("<3.21.12", "CVE-2022-1941: Buffer overflow")],
}


def parse_version(version_str):
    """Simple version tuple parser."""
    try:
        v = version_str.strip(">=<!=~ ")
        parts = v.split(".")
        return tuple(int(p) for p in parts)
    except (ValueError, AttributeError):
        return (0, 0, 0)


def version_less_than(v1, v2):
    """Check if v1 < v2."""
    return parse_version(v1) < parse_version(v2)


def parse_requirements(filepath):
    """Parse requirements.txt and extract (package_name, version) pairs."""
    deps = []
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            lines = f.readlines()
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            # Handle ==, >=, <=, ~=, !=
            for sep in ["==", ">=", "<=", "~=", "!="]:
                if sep in line:
                    parts = line.split(sep, 1)
                    name = parts[0].strip()
                    # Remove extras like [security]
                    if "[" in name:
                        name = name.split("[")[0]
                    version = parts[1].strip()
                    deps.append((name.lower(), version, sep))
                    break
            else:
                # No version specified
                name = line.strip()
                if "[" in name:
                    name = name.split("[")[0]
                deps.append((name.lower(), "*", ""))
    except FileNotFoundError:
        pass
    return deps


def find_requirements_files(target_path):
    """Find all requirements*.txt files in the project."""
    req_files = []
    for root, dirs, files in os.walk(target_path):
        dirs[:] = [d for d in dirs if d not in ("venv", ".venv", ".git", "__pycache__", "node_modules")]
        for file in files:
            if file.startswith("requirements") and file.endswith(".txt"):
                req_files.append(os.path.join(root, file))
    return req_files


def scan_dependencies(target_path):
    """Scan requirements files for known vulnerable dependencies."""
    findings = []
    req_files = find_requirements_files(target_path)

    if not req_files:
        return findings

    for req_file in req_files:
        deps = parse_requirements(req_file)
        for pkg_name, pkg_version, sep in deps:
            if pkg_name in KNOWN_VULNERABILITIES:
                for threshold, cve_info in KNOWN_VULNERABILITIES[pkg_name]:
                    threshold_clean = threshold.strip("<>=")
                    if pkg_version != "*" and version_less_than(pkg_version, threshold_clean):
                        findings.append({
                            "tool": "Dependency Scanner",
                            "severity": "HIGH",
                            "confidence": "HIGH",
                            "file": req_file,
                            "line": 0,
                            "test_name": f"Vulnerable dependency: {pkg_name}",
                            "description": f"{pkg_name} {pkg_version} ({sep}) is vulnerable. "
                                           f"Suggested fix: upgrade to {threshold_clean}+. {cve_info}",
                            "code": f"{pkg_name}{sep}{pkg_version}",
                        })

    return findings


def generate_sbom(target_path):
    """Generate a simple Software Bill of Materials."""
    sbom = []
    req_files = find_requirements_files(target_path)
    for req_file in req_files:
        deps = parse_requirements(req_file)
        for pkg_name, pkg_version, sep in deps:
            sbom.append({
                "package": pkg_name,
                "version": pkg_version,
                "source": req_file,
            })
    return sbom
