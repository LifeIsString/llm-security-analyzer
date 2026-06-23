import os
import datetime


def generate_html_report(findings, project_name, summary_text, output_path):
    """Generate a professional HTML security report."""
    total = len(findings)
    high = sum(1 for f in findings if f.get("severity", "").upper() == "HIGH")
    medium = sum(1 for f in findings if f.get("severity", "").upper() == "MEDIUM")
    low = sum(1 for f in findings if f.get("severity", "").upper() == "LOW")

    # Generate finding rows as HTML
    finding_rows = ""
    for i, f in enumerate(findings, 1):
        sev = f.get("severity", "LOW").upper()
        badge_class = {"HIGH": "badge-high", "MEDIUM": "badge-medium", "LOW": "badge-low"}.get(sev, "badge-low")
        file_short = os.path.basename(f.get("file", "unknown"))
        file_dir = os.path.dirname(f.get("file", ""))
        # Truncate file dir for display
        if len(file_dir) > 50:
            file_dir = "..." + file_dir[-47:]

        finding_rows += f"""
        <tr>
            <td><span class="badge {badge_class}">{sev}</span></td>
            <td>{f.get('test_name', 'N/A')}</td>
            <td title="{f.get('file', '')}">{file_short}:{f.get('line', '?')}</td>
            <td>{f.get('description', '')[:120]}{'...' if len(f.get('description', '')) > 120 else ''}</td>
        </tr>"""

    # Escape summary text for HTML
    summary_html = summary_text.replace("\n", "<br>") if summary_text else "No summary available."

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Analysis Report - {project_name}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #f0f2f5;
            color: #1a1a2e;
            line-height: 1.6;
        }}
        .header {{
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: white;
            padding: 40px 0;
            text-align: center;
        }}
        .header h1 {{ font-size: 28px; margin-bottom: 8px; }}
        .header p {{ color: #aab; font-size: 14px; }}
        .container {{ max-width: 1100px; margin: 0 auto; padding: 20px; }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 16px;
            margin: -30px auto 30px;
            max-width: 1100px;
            padding: 0 20px;
        }}
        .stat-card {{
            background: white;
            border-radius: 12px;
            padding: 20px;
            text-align: center;
            box-shadow: 0 2px 8px rgba(0,0,0,0.08);
        }}
        .stat-card .number {{ font-size: 32px; font-weight: 700; }}
        .stat-card .label {{ font-size: 12px; color: #888; text-transform: uppercase; letter-spacing: 1px; }}
        .stat-card.high .number {{ color: #e74c3c; }}
        .stat-card.medium .number {{ color: #f39c12; }}
        .stat-card.low .number {{ color: #3498db; }}
        .stat-card.total .number {{ color: #1a1a2e; }}
        .section {{
            background: white;
            border-radius: 12px;
            padding: 24px;
            margin-bottom: 24px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.08);
        }}
        .section h2 {{ font-size: 18px; margin-bottom: 16px; color: #1a1a2e; }}
        .summary-text {{ font-size: 14px; color: #555; }}
        .summary-text br {{ margin-bottom: 8px; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
        }}
        th {{
            text-align: left;
            padding: 12px 8px;
            border-bottom: 2px solid #eee;
            color: #888;
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        td {{
            padding: 12px 8px;
            border-bottom: 1px solid #f0f0f0;
            vertical-align: top;
        }}
        tr:hover {{ background: #f8f9fa; }}
        .badge {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 12px;
            font-size: 11px;
            font-weight: 600;
        }}
        .badge-high {{ background: #fde8e8; color: #c0392b; }}
        .badge-medium {{ background: #fef3e2; color: #d68910; }}
        .badge-low {{ background: #e8f4fd; color: #2980b9; }}
        .footer {{
            text-align: center;
            padding: 30px;
            color: #888;
            font-size: 12px;
        }}
        @media (max-width: 768px) {{
            .stats {{ grid-template-columns: repeat(2, 1fr); }}
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Security Analysis Report</h1>
        <p>{project_name} - Generated on {datetime.datetime.now().strftime("%B %d, %Y at %H:%M")}</p>
    </div>

    <div class="stats">
        <div class="stat-card total">
            <div class="number">{total}</div>
            <div class="label">Total Issues</div>
        </div>
        <div class="stat-card high">
            <div class="number">{high}</div>
            <div class="label">High Severity</div>
        </div>
        <div class="stat-card medium">
            <div class="number">{medium}</div>
            <div class="label">Medium Severity</div>
        </div>
        <div class="stat-card low">
            <div class="number">{low}</div>
            <div class="label">Low Severity</div>
        </div>
    </div>

    <div class="container">
        <div class="section">
            <h2>Assessment Summary</h2>
            <div class="summary-text">{summary_html}</div>
        </div>

        <div class="section">
            <h2>Detailed Findings ({total} issues)</h2>
            <table>
                <thead>
                    <tr>
                        <th>Severity</th>
                        <th>Issue Type</th>
                        <th>Location</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
                    {finding_rows}
                </tbody>
            </table>
        </div>
    </div>

    <div class="footer">
        Security Analysis Report
    </div>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    return output_path
