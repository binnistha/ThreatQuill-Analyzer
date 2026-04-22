import os
from datetime import datetime
from fpdf import FPDF
from database import fetch_all_results, count_all, count_by_severity


def generate_report():
    rows = fetch_all_results()

    os.makedirs("reports", exist_ok=True)

    pdf = FPDF()
    pdf.add_page()

    pdf.set_font("Arial", "B", 16)
    pdf.cell(200, 10, txt="ThreatQuill Analyzer Report", ln=True, align="C")

    pdf.ln(5)
    pdf.set_font("Arial", size=10)
    pdf.cell(200, 10, txt=f"Generated on: {datetime.now()}", ln=True)

    pdf.ln(5)
    pdf.set_font("Arial", "B", 12)
    pdf.cell(200, 10, txt="Scan Summary", ln=True)

    pdf.set_font("Arial", size=11)
    pdf.cell(200, 8, txt=f"Total Findings: {count_all()}", ln=True)
    pdf.cell(200, 8, txt=f"High Severity: {count_by_severity('High')}", ln=True)
    pdf.cell(200, 8, txt=f"Medium Severity: {count_by_severity('Medium')}", ln=True)
    pdf.cell(200, 8, txt=f"Low Severity: {count_by_severity('Low')}", ln=True)

    pdf.ln(10)

    pdf.set_font("Arial", "B", 10)
    pdf.cell(30, 8, "Scanner", 1)
    pdf.cell(35, 8, "Host", 1)
    pdf.cell(20, 8, "Port", 1)
    pdf.cell(25, 8, "Service", 1)
    pdf.cell(80, 8, "Vulnerability", 1)
    pdf.ln()

    pdf.set_font("Arial", size=8)

    for row in rows:
        scanner, host, port, service, vuln, severity, timestamp = row
        pdf.cell(30, 8, str(scanner)[:15], 1)
        pdf.cell(35, 8, str(host)[:18], 1)
        pdf.cell(20, 8, str(port)[:10], 1)
        pdf.cell(25, 8, str(service)[:12], 1)
        pdf.cell(80, 8, str(vuln)[:38], 1)
        pdf.ln()

    filename = os.path.join("reports", f"threatquill_report_{datetime.now().strftime('%H%M%S')}.pdf")
    pdf.output(filename)
    print("Report saved:", filename)