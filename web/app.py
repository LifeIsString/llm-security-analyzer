import os
import sys
import json
import shutil
import tempfile
import zipfile

# Add parent to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, request, render_template, jsonify, send_file
from analyzer.scanner import run_bandit_scan, check_unsafe_patterns
from analyzer.secret_checker import scan_for_secrets
from analyzer.dependency_checker import scan_dependencies
from analyzer.llm_reporter import generate_report_with_llm
from analyzer.report_generator import generate_html_report

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB max upload
app.config["UPLOAD_FOLDER"] = tempfile.mkdtemp(prefix="llm_sec_")


@app.route("/")
def index():
    """Dashboard home page."""
    return render_template("dashboard.html")


@app.route("/api/scan", methods=["POST"])
def api_scan():
    """Run security scan and return results as JSON."""
    data = request.get_json()
    if not data or "target" not in data:
        return jsonify({"error": "Missing 'target' path"}), 400

    target_path = data["target"]
    if not os.path.exists(target_path):
        return jsonify({"error": f"Target path not found: {target_path}"}), 404

    project_name = data.get("name", os.path.basename(target_path))

    # Run all scans
    findings = []
    findings.extend(run_bandit_scan(target_path))
    findings.extend(check_unsafe_patterns(target_path))
    findings.extend(scan_for_secrets(target_path))
    findings.extend(scan_dependencies(target_path))

    # Generate summary
    summary = generate_report_with_llm(findings, project_name)

    # Stats
    high = sum(1 for f in findings if f.get("severity", "").upper() == "HIGH")
    medium = sum(1 for f in findings if f.get("severity", "").upper() == "MEDIUM")
    low = sum(1 for f in findings if f.get("severity", "").upper() == "LOW")

    return jsonify({
        "project": project_name,
        "total": len(findings),
        "high": high,
        "medium": medium,
        "low": low,
        "findings": findings[:50],  # Limit to first 50
        "summary": summary,
    })


@app.route("/api/scan/upload", methods=["POST"])
def api_scan_upload():
    """Upload a zip file and scan it."""
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "Empty filename"}), 400

    # Save and extract
    upload_id = tempfile.mkdtemp(dir=app.config["UPLOAD_FOLDER"])
    zip_path = os.path.join(upload_id, file.filename)
    file.save(zip_path)

    extract_path = os.path.join(upload_id, "extracted")
    os.makedirs(extract_path, exist_ok=True)

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(extract_path)
    except zipfile.BadZipFile:
        return jsonify({"error": "Invalid zip file"}), 400

    project_name = request.form.get("name", file.filename.replace(".zip", ""))

    # Scan
    findings = []
    findings.extend(run_bandit_scan(extract_path))
    findings.extend(check_unsafe_patterns(extract_path))
    findings.extend(scan_for_secrets(extract_path))
    findings.extend(scan_dependencies(extract_path))

    # Generate report
    summary = generate_report_with_llm(findings, project_name)
    report_path = os.path.join(upload_id, "report.html")
    generate_html_report(findings, project_name, summary, report_path)

    high = sum(1 for f in findings if f.get("severity", "").upper() == "HIGH")
    medium = sum(1 for f in findings if f.get("severity", "").upper() == "MEDIUM")
    low = sum(1 for f in findings if f.get("severity", "").upper() == "LOW")

    return jsonify({
        "project": project_name,
        "total": len(findings),
        "high": high,
        "medium": medium,
        "low": low,
        "findings": findings[:50],
        "summary": summary,
        "report_url": f"/api/report/{os.path.basename(upload_id)}",
    })


@app.route("/api/report/<report_id>")
def view_report(report_id):
    """View a generated HTML report."""
    report_path = os.path.join(app.config["UPLOAD_FOLDER"], report_id, "report.html")
    if not os.path.exists(report_path):
        return "Report not found", 404
    return send_file(report_path)


@app.route("/api/health")
def health():
    """Health check endpoint."""
    return jsonify({"status": "ok", "version": "1.0.0"})


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5001)
