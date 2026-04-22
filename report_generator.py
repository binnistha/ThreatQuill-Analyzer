import os
import json
from datetime import datetime
from collections import Counter, defaultdict

def normalize_severity(value):
    if not value:
        return "Info"

    value = str(value).strip().title()
    allowed = {"Critical", "High", "Medium", "Low", "Info"}

    if value in allowed:
        return value

    return "Info"


def get_severity_counts(results):
    counter = Counter()

    for item in results:
        risk = normalize_severity(
            item.get("risk_level", item.get("severity", "Info"))
        )
        counter[risk] += 1

    return counter


def group_findings_by_host(results):
    host_summary = defaultdict(lambda: {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Info": 0,
        "total": 0
    })

    for item in results:
        host = item.get("host", item.get("target", "Unknown"))
        severity = normalize_severity(
            item.get("risk_level", item.get("severity", "Info"))
        )

        host_summary[host][severity] += 1
        host_summary[host]["total"] += 1

    return dict(host_summary)


def generate_report_data(target, results):
    severity_counts = get_severity_counts(results)
    host_summary = group_findings_by_host(results)

    report_data = {
        "project_name": "ThreatQuill Analyzer",
        "report_title": "Network Vulnerability Assessment Report",
        "target": target,
        "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "tools_used": sorted(list(set(r.get("scanner", "Unknown") for r in results))),
        "total_findings": len(results),
        "total_hosts": len(host_summary),
        "severity_summary": {
            "Critical": severity_counts.get("Critical", 0),
            "High": severity_counts.get("High", 0),
            "Medium": severity_counts.get("Medium", 0),
            "Low": severity_counts.get("Low", 0),
            "Info": severity_counts.get("Info", 0),
        },
        "host_summary": host_summary,
        "findings": results
    }

    return report_data


def save_json_report(report_data, filename="reports/report.json"):
    os.makedirs("reports", exist_ok=True)

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=4)

    return filename


def save_html_report(report_data, filename="reports/report.html"):
    os.makedirs("reports", exist_ok=True)

    severity = report_data["severity_summary"]
    host_summary = report_data.get("host_summary", {})
    findings = report_data.get("findings", [])

    total_hosts = report_data.get("total_hosts", 0)
    total_findings = report_data.get("total_findings", 0)
    total_threats = severity["Critical"] + severity["High"]

    tools_html = "".join(f"<li>{tool}</li>" for tool in report_data["tools_used"])

    host_rows = ""
    sorted_hosts = sorted(
        host_summary.items(),
        key=lambda x: x[1]["total"],
        reverse=True
    )

    for host, data in sorted_hosts:
        critical = data["Critical"]
        high = data["High"]
        medium = data["Medium"]
        low = data["Low"]
        info = data["Info"]
        total = max(data["total"], 1)

        critical_w = (critical / total) * 100
        high_w = (high / total) * 100
        medium_w = (medium / total) * 100
        low_w = (low / total) * 100
        info_w = (info / total) * 100

        host_rows += f"""
        <tr>
            <td class="host-cell">{host}</td>
            <td>
                <div class="bar-wrap">
                    <div class="seg critical" style="width:{critical_w:.2f}%;">{critical if critical else ""}</div>
                    <div class="seg high" style="width:{high_w:.2f}%;">{high if high else ""}</div>
                    <div class="seg medium" style="width:{medium_w:.2f}%;">{medium if medium else ""}</div>
                    <div class="seg low" style="width:{low_w:.2f}%;">{low if low else ""}</div>
                    <div class="seg info" style="width:{info_w:.2f}%;">{info if info else ""}</div>
                </div>
            </td>
        </tr>
        """

    if not host_rows:
        host_rows = """
        <tr>
            <td class="host-cell">No hosts available</td>
            <td>
                <div class="bar-wrap empty-bar">No scan data available</div>
            </td>
        </tr>
        """

    detailed_rows = ""
    for idx, item in enumerate(findings, start=1):
        scanner = item.get("scanner", "")
        host = item.get("host", item.get("target", ""))
        port = item.get("port", "")
        protocol = item.get("protocol", "")
        state = item.get("state", "")
        service = item.get("service", "")
        risk = normalize_severity(item.get("risk_level", item.get("severity", "Info")))
        description = item.get("description", "No description available.")
        recommendation = item.get("recommendation", "Review and secure this service.")

        detailed_rows += f"""
        <tr>
            <td>{idx}</td>
            <td>{scanner}</td>
            <td>{host}</td>
            <td>{port}/{protocol}</td>
            <td>{service}</td>
            <td>{state}</td>
            <td>{risk}</td>
            <td>{description}</td>
            <td>{recommendation}</td>
        </tr>
        """

    if not detailed_rows:
        detailed_rows = """
        <tr>
            <td colspan="9">No detailed findings available.</td>
        </tr>
        """

    total_chart = max(
        severity["Critical"] + severity["High"] + severity["Medium"] + severity["Low"] + severity["Info"],
        1
    )

    critical_pct = (severity["Critical"] / total_chart) * 100
    high_pct = (severity["High"] / total_chart) * 100
    medium_pct = (severity["Medium"] / total_chart) * 100
    low_pct = (severity["Low"] / total_chart) * 100
    info_pct = (severity["Info"] / total_chart) * 100

    s1 = critical_pct
    s2 = s1 + high_pct
    s3 = s2 + medium_pct
    s4 = s3 + low_pct

    donut_style = (
        "background: conic-gradient("
        f"#8d1b3d 0% {s1:.2f}%, "
        f"#e94b4b {s1:.2f}% {s2:.2f}%, "
        f"#f2993a {s2:.2f}% {s3:.2f}%, "
        f"#f2c94c {s3:.2f}% {s4:.2f}%, "
        f"#5aa9e6 {s4:.2f}% 100%"
        ");"
    )

    html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>ThreatQuill Analyzer</title>
    <style>
        * {{
            box-sizing: border-box;
        }}

        body {{
            margin: 0;
            font-family: Arial, sans-serif;
            background: #f4f5f7;
            color: #202124;
        }}

        .topbar {{
            background: #22384c;
            color: white;
            padding: 14px 24px;
            font-size: 16px;
            font-weight: bold;
        }}

        .page {{
            max-width: 1400px;
            margin: 0 auto;
            padding: 22px 24px 30px 24px;
        }}

        .title {{
            font-size: 24px;
            font-weight: bold;
            margin-bottom: 6px;
            color: #222;
        }}

        .subtitle {{
            font-size: 14px;
            color: #4b6b88;
            margin-bottom: 18px;
        }}

        .summary-strip {{
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 12px;
            margin-bottom: 18px;
        }}

        .summary-box {{
            background: white;
            border: 1px solid #d9dde3;
            border-radius: 4px;
            padding: 14px;
        }}

        .summary-label {{
            font-size: 13px;
            color: #555;
            margin-bottom: 6px;
        }}

        .summary-value {{
            font-size: 24px;
            font-weight: bold;
            color: #22384c;
        }}

        .main-grid {{
            display: grid;
            grid-template-columns: minmax(0, 1fr) 320px;
            gap: 18px;
            align-items: start;
        }}

        .card {{
            background: white;
            border: 1px solid #d9dde3;
            border-radius: 4px;
            overflow: hidden;
        }}

        .filter-row {{
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 12px 14px;
            border-bottom: 1px solid #e6e8ec;
        }}

        .filter-box {{
            border: 1px solid #d9dde3;
            background: white;
            padding: 8px 10px;
            border-radius: 4px;
            font-size: 13px;
            color: #444;
        }}

        .host-count {{
            font-size: 14px;
            color: #555;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
        }}

        .summary-table th,
        .summary-table td {{
            border-top: 1px solid #e6e8ec;
            padding: 14px;
            text-align: left;
            vertical-align: middle;
            font-size: 14px;
        }}

        .summary-table th {{
            background: #f8f9fb;
            font-weight: bold;
            color: #444;
        }}

        .host-cell {{
            width: 220px;
            white-space: nowrap;
        }}

        .bar-wrap {{
            width: 100%;
            height: 24px;
            display: flex;
            overflow: hidden;
            background: #efefef;
            border: 1px solid #dfdfdf;
            border-radius: 3px;
        }}

        .empty-bar {{
            display: flex;
            align-items: center;
            justify-content: center;
            color: #666;
            font-size: 13px;
        }}

        .seg {{
            height: 100%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 12px;
            white-space: nowrap;
            overflow: hidden;
        }}

        .critical {{
            background: #8d1b3d;
            color: white;
        }}

        .high {{
            background: #e94b4b;
            color: white;
        }}

        .medium {{
            background: #f2993a;
            color: #222;
        }}

        .low {{
            background: #f2c94c;
            color: #222;
        }}

        .info {{
            background: #5aa9e6;
            color: #222;
        }}

        .side-card {{
            background: white;
            border: 1px solid #d9dde3;
            border-radius: 4px;
            overflow: hidden;
        }}

        .notice {{
            margin: 14px;
            padding: 12px 14px;
            background: #f7efd1;
            border: 1px solid #e8dca9;
            border-radius: 4px;
            font-size: 13px;
            line-height: 1.5;
        }}

        .side-section {{
            padding: 14px;
            border-top: 1px solid #eceff3;
        }}

        .side-title {{
            font-size: 15px;
            font-weight: bold;
            margin-bottom: 12px;
        }}

        .detail-row {{
            display: grid;
            grid-template-columns: 105px 1fr;
            gap: 8px;
            margin-bottom: 10px;
            font-size: 14px;
        }}

        .detail-label {{
            color: #555;
        }}

        .donut-wrap {{
            display: flex;
            gap: 16px;
            align-items: center;
            margin-top: 10px;
        }}

        .donut {{
            width: 126px;
            height: 126px;
            border-radius: 50%;
            position: relative;
            {donut_style}
            flex-shrink: 0;
        }}

        .donut::after {{
            content: "";
            width: 62px;
            height: 62px;
            border-radius: 50%;
            background: white;
            position: absolute;
            left: 32px;
            top: 32px;
        }}

        .legend-item {{
            display: flex;
            align-items: center;
            gap: 8px;
            margin-bottom: 8px;
            font-size: 14px;
        }}

        .dot {{
            width: 10px;
            height: 10px;
            border-radius: 50%;
            display: inline-block;
        }}

        .section-title {{
            margin: 24px 0 12px 0;
            font-size: 18px;
            font-weight: bold;
        }}

        .detail-table {{
            background: white;
            border: 1px solid #d9dde3;
            border-radius: 4px;
            overflow: hidden;
        }}

        .detail-table th,
        .detail-table td {{
            border-top: 1px solid #e6e8ec;
            padding: 10px 12px;
            text-align: left;
            vertical-align: top;
            font-size: 13px;
        }}

        .detail-table th {{
            background: #f8f9fb;
            font-weight: bold;
        }}

        .footer-note {{
            margin-top: 18px;
            background: white;
            border: 1px solid #d9dde3;
            border-radius: 4px;
            padding: 14px;
            font-size: 14px;
        }}

        ul {{
            margin: 6px 0 0 18px;
        }}
    </style>
</head>
<body>
    <div class="topbar">{report_data["project_name"]}</div>

    <div class="page">
        <div class="title">{report_data["report_title"]}</div>
        <div class="subtitle">Target: {report_data["target"]}</div>

        <div class="summary-strip">
            <div class="summary-box">
                <div class="summary-label">Total Hosts</div>
                <div class="summary-value">{total_hosts}</div>
            </div>

            <div class="summary-box">
                <div class="summary-label">Total Findings</div>
                <div class="summary-value">{total_findings}</div>
            </div>

            <div class="summary-box">
                <div class="summary-label">Top Threats</div>
                <div class="summary-value">{total_threats}</div>
            </div>

            <div class="summary-box">
                <div class="summary-label">Status</div>
                <div class="summary-value" style="font-size:20px;">Completed</div>
            </div>
        </div>

        <div class="main-grid">
            <div class="card">
                <div class="filter-row">
                    <div class="filter-box">Host Summary</div>
                    <div class="filter-box">Severity Distribution</div>
                    <div class="host-count">{total_hosts} Hosts</div>
                </div>

                <table class="summary-table">
                    <tr>
                        <th class="host-cell">Host</th>
                        <th>Vulnerabilities</th>
                    </tr>
                    {host_rows}
                </table>
            </div>

            <div class="side-card">
                <div class="notice">
                    <strong>Notice:</strong> This report presents the latest consolidated findings generated by ThreatQuill Analyzer.
                </div>

                <div class="side-section">
                    <div class="side-title">Assessment Details</div>

                    <div class="detail-row">
                        <div class="detail-label">Target:</div>
                        <div>{report_data["target"]}</div>
                    </div>

                    <div class="detail-row">
                        <div class="detail-label">Status:</div>
                        <div>Completed</div>
                    </div>

                    <div class="detail-row">
                        <div class="detail-label">Modified:</div>
                        <div>{report_data["scan_date"]}</div>
                    </div>

                    <div class="detail-row">
                        <div class="detail-label">Method:</div>
                        <div>Multi-scanner vulnerability assessment</div>
                    </div>

                    <div class="detail-row">
                        <div class="detail-label">Tools:</div>
                        <div><ul>{tools_html}</ul></div>
                    </div>
                </div>

                <div class="side-section">
                    <div class="side-title">Vulnerabilities</div>

                    <div class="donut-wrap">
                        <div class="donut"></div>

                        <div>
                            <div class="legend-item"><span class="dot" style="background:#8d1b3d;"></span> Critical ({severity["Critical"]})</div>
                            <div class="legend-item"><span class="dot" style="background:#e94b4b;"></span> High ({severity["High"]})</div>
                            <div class="legend-item"><span class="dot" style="background:#f2993a;"></span> Medium ({severity["Medium"]})</div>
                            <div class="legend-item"><span class="dot" style="background:#f2c94c;"></span> Low ({severity["Low"]})</div>
                            <div class="legend-item"><span class="dot" style="background:#5aa9e6;"></span> Info ({severity["Info"]})</div>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <div class="section-title">Detailed Findings</div>

        <table class="detail-table">
            <tr>
                <th>#</th>
                <th>Scanner</th>
                <th>Host</th>
                <th>Port</th>
                <th>Service</th>
                <th>State</th>
                <th>Risk</th>
                <th>Description</th>
                <th>Recommendation</th>
            </tr>
            {detailed_rows}
        </table>

        <div class="footer-note">
            <strong>Conclusion:</strong> Prioritize Critical and High findings first, then continue with Medium and Low issues. This report provides a host-based overview together with detailed vulnerability information.
        </div>
    </div>
</body>
</html>
"""

    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)

    return filename
