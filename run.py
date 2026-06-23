import os
import sys
import argparse
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from analyzer.scanner import run_bandit_scan, check_unsafe_patterns
from analyzer.secret_checker import scan_for_secrets
from analyzer.dependency_checker import scan_dependencies, generate_sbom
from analyzer.llm_reporter import generate_report_with_llm
from analyzer.report_generator import generate_html_report


def scan_project(target_path):
    print(f"\nScanning project: {target_path}\n")

    all_findings = []

    print("[1/4] Running Bandit static analysis...")
    bandit_findings = run_bandit_scan(target_path)
    print(f"       -> {len(bandit_findings)} issue(s) found")
    all_findings.extend(bandit_findings)

    print("[2/4] Checking unsafe code patterns...")
    pattern_findings = check_unsafe_patterns(target_path)
    print(f"       -> {len(pattern_findings)} issue(s) found")
    all_findings.extend(pattern_findings)

    print("[3/4] Scanning for hardcoded secrets...")
    secret_findings = scan_for_secrets(target_path)
    print(f"       -> {len(secret_findings)} issue(s) found")
    all_findings.extend(secret_findings)

    print("[4/4] Checking dependency vulnerabilities...")
    dep_findings = scan_dependencies(target_path)
    print(f"       -> {len(dep_findings)} issue(s) found")
    all_findings.extend(dep_findings)

    sbom = generate_sbom(target_path)
    if sbom:
        print(f"\nSBOM: {len(sbom)} package(s) detected")

    return all_findings


def main():
    parser = argparse.ArgumentParser(description="Security analysis tool")
    parser.add_argument("--target", "-t", required=True, help="Path to target project")
    parser.add_argument("--output", "-o", default=None, help="Output HTML report path")
    parser.add_argument("--name", "-n", default=None, help="Project name")
    args = parser.parse_args()

    target_path = os.path.abspath(args.target)
    if not os.path.exists(target_path):
        print(f"Error: target path does not exist: {target_path}")
        sys.exit(1)

    project_name = args.name or os.path.basename(target_path)

    findings = scan_project(target_path)

    print(f"\nScan complete: {len(findings)} total issue(s) found")
    if findings:
        high = sum(1 for f in findings if f.get("severity", "").upper() == "HIGH")
        medium = sum(1 for f in findings if f.get("severity", "").upper() == "MEDIUM")
        low = sum(1 for f in findings if f.get("severity", "").upper() == "LOW")
        print(f"   High: {high}  |  Medium: {medium}  |  Low: {low}")

        for f in findings[:5]:
            print(f"   [{f.get('severity','?')}] {f.get('test_name','?')} - {os.path.basename(f.get('file',''))}:{f.get('line','?')}")
        if len(findings) > 5:
            print(f"   ... and {len(findings) - 5} more")

    print("\nGenerating report summary...")
    summary = generate_report_with_llm(findings, project_name)
    print(f"\n{summary}")

    output_path = args.output or os.path.join(os.getcwd(), f"report-{project_name}.html")
    html_path = generate_html_report(findings, project_name, summary, output_path)
    print(f"\nReport saved: {html_path}")

    json_path = output_path.replace(".html", ".json")
    with open(json_path, "w") as f:
        json.dump({
            "project": project_name,
            "total_findings": len(findings),
            "findings": findings,
        }, f, indent=2)
    print(f"Data saved: {json_path}")


if __name__ == "__main__":
    main()
