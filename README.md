# LLM-powered Static Security Analysis Tool

A Python-based security analysis tool that integrates static code analysis with LLM-powered vulnerability assessment for Python projects.

## Features

- **Static Code Analysis** — Integrates Bandit for automated security scanning
- **Secret Detection** — Regex-based scanning for hardcoded API keys, passwords, and credentials
- **Dependency Vulnerability Check** — Scans `requirements.txt` for known vulnerable packages
- **LLM-Powered Reporting** — Generates natural-language security assessments via configurable LLM API
- **Web Dashboard** — Flask-based UI for uploading and scanning projects
- **HTML Report Generation** — Shareable security reports

## Quick Start

```bash
# Setup
cd llm-security-analyzer
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# CLI mode
python run.py --target /path/to/your/project

# Web dashboard mode
python web/app.py
# Visit http://localhost:5001
```

## Example

```bash
# Scan the built-in test project
python run.py --target test_project --name my-test-project
```

This generates:
- `report-<name>.html` — HTML report
- `report-<name>.json` — Raw findings data

## Project Structure

```
llm-security-analyzer/
├── analyzer/
│   ├── scanner.py              # Bandit integration + custom pattern checks
│   ├── secret_checker.py       # Hardcoded credential detection
│   ├── dependency_checker.py   # Dependency vulnerability scanning
│   ├── llm_reporter.py         # LLM API integration
│   └── report_generator.py     # HTML report generation
├── web/
│   ├── app.py                  # Flask web dashboard
│   └── templates/
│       └── dashboard.html      # Dashboard UI
├── test_project/               # Test project with sample vulnerabilities
├── run.py                      # CLI entry point
├── requirements.txt
└── README.md
```

## Tech Stack

- **Python** — Core language
- **Bandit** — Static security analysis
- **Flask** — Web dashboard
- **LLM API** — Report generation (configurable via environment variables)
- **HTML/CSS/JavaScript** — Dashboard UI

## LLM Integration

The tool supports configurable LLM APIs for generating security assessments:

```bash
export LLM_API_KEY="your_key_here"
export LLM_API_URL="https://api.openai.com/v1/chat/completions"  # optional
export LLM_MODEL="gpt-4o-mini"  # optional
```

Without an API key, the tool falls back to a plain-text summary.
