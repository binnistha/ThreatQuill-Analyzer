import tkinter as tk
from tkinter import ttk, messagebox


sample_scan_data = {
    "scan_name": "Basic Network Scan",
    "total_hosts": 5,
    "severity_counts": {
        "Critical": 2,
        "High": 7,
        "Medium": 11,
        "Low": 6,
        "Info": 9
    },
    "hosts": [
        {
            "host": "192.168.1.10",
            "critical": 1,
            "high": 3,
            "medium": 4,
            "low": 2,
            "info": 3
        },
        {
            "host": "192.168.1.15",
            "critical": 0,
            "high": 2,
            "medium": 3,
            "low": 1,
            "info": 4
        },
        {
            "host": "192.168.1.20",
            "critical": 1,
            "high": 1,
            "medium": 2,
            "low": 2,
            "info": 1
        },
        {
            "host": "192.168.1.25",
            "critical": 0,
            "high": 1,
            "medium": 1,
            "low": 0,
            "info": 1
        },
        {
            "host": "192.168.1.30",
            "critical": 0,
            "high": 0,
            "medium": 1,
            "low": 1,
            "info": 0
        }
    ],
    "findings": [
        {
            "id": "TQ-001",
            "host": "192.168.1.10",
            "title": "SMB service exposed on port 445",
            "severity": "High",
            "source": "Nmap",
            "description": "Port 445/tcp was found open, indicating SMB exposure.",
            "recommendation": "Restrict SMB access and disable if not required."
        },
        {
            "id": "TQ-002",
            "host": "192.168.1.10",
            "title": "Outdated Apache version detected",
            "severity": "High",
            "source": "Nikto",
            "description": "Nikto identified an outdated Apache web server version.",
            "recommendation": "Update Apache to the latest secure version."
        },
        {
            "id": "TQ-003",
            "host": "192.168.1.15",
            "title": "SSL certificate issue detected",
            "severity": "Medium",
            "source": "Nikto",
            "description": "The SSL certificate configuration appears weak or misconfigured.",
            "recommendation": "Replace or reconfigure the certificate securely."
        },
        {
            "id": "TQ-004",
            "host": "192.168.1.20",
            "title": "Critical plugin finding from Nessus",
            "severity": "Critical",
            "source": "Nessus",
            "description": "Nessus reported a critical known vulnerability on this host.",
            "recommendation": "Patch immediately and verify remediation."
        },
        {
            "id": "TQ-005",
            "host": "192.168.1.25",
            "title": "HTTP methods potentially risky",
            "severity": "Low",
            "source": "Nikto",
            "description": "Potentially unsafe HTTP methods may be enabled.",
            "recommendation": "Disable unused HTTP methods."
        }
    ]
}


class ThreatQuillDemo:
    def __init__(self, root):
        self.root = root
        self.root.title("ThreatQuill Analyzer - Report Preview")
        self.root.geometry("1300x750")
        self.root.configure(bg="#f4f6f8")

        self.build_header()
        self.build_summary_cards()
        self.build_main_layout()

    def build_header(self):
        header = tk.Frame(self.root, bg="#17324d", height=60)
        header.pack(fill="x")

        tk.Label(
            header,
            text="ThreatQuill Analyzer",
            font=("Arial", 18, "bold"),
            fg="white",
            bg="#17324d"
        ).pack(side="left", padx=20, pady=15)

        tk.Label(
            header,
            text="Sample VAPT Report Dashboard Preview",
            font=("Arial", 11),
            fg="white",
            bg="#17324d"
        ).pack(side="right", padx=20)

    def build_summary_cards(self):
        top = tk.Frame(self.root, bg="#f4f6f8")
        top.pack(fill="x", padx=15, pady=10)

        cards = [
            ("Hosts", sample_scan_data["total_hosts"]),
            ("Critical", sample_scan_data["severity_counts"]["Critical"]),
            ("High", sample_scan_data["severity_counts"]["High"]),
            ("Medium", sample_scan_data["severity_counts"]["Medium"]),
            ("Low", sample_scan_data["severity_counts"]["Low"]),
            ("Info", sample_scan_data["severity_counts"]["Info"]),
        ]

        for title, value in cards:
            card = tk.Frame(top, bg="white", bd=1, relief="solid")
            card.pack(side="left", padx=8, ipadx=20, ipady=10)

            tk.Label(card, text=title, font=("Arial", 10, "bold"), bg="white").pack(padx=20, pady=(8, 2))
            tk.Label(card, text=str(value), font=("Arial", 18, "bold"), bg="white", fg="#17324d").pack(pady=(0, 8))

    def build_main_layout(self):
        body = tk.Frame(self.root, bg="#f4f6f8")
        body.pack(fill="both", expand=True, padx=15, pady=10)

        left = tk.Frame(body, bg="white", bd=1, relief="solid")
        left.pack(side="left", fill="both", expand=True, padx=(0, 10))

        right = tk.Frame(body, bg="white", bd=1, relief="solid", width=330)
        right.pack(side="right", fill="y")
        right.pack_propagate(False)

        self.build_hosts_section(left)
        self.build_findings_section(left)
        self.build_report_summary(right)

    def build_hosts_section(self, parent):
        top_frame = tk.Frame(parent, bg="white")
        top_frame.pack(fill="x", padx=10, pady=10)

        tk.Label(
            top_frame,
            text="Host Vulnerability Overview",
            font=("Arial", 13, "bold"),
            bg="white"
        ).pack(anchor="w")

        columns = ("Host", "Critical", "High", "Medium", "Low", "Info")
        tree = ttk.Treeview(parent, columns=columns, show="headings", height=8)

        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=100 if col != "Host" else 180, anchor="center")

        for host in sample_scan_data["hosts"]:
            tree.insert(
                "",
                "end",
                values=(
                    host["host"],
                    host["critical"],
                    host["high"],
                    host["medium"],
                    host["low"],
                    host["info"]
                )
            )

        tree.pack(fill="x", padx=10, pady=(0, 10))

    def build_findings_section(self, parent):
        frame = tk.Frame(parent, bg="white")
        frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        tk.Label(
            frame,
            text="Detailed Findings",
            font=("Arial", 13, "bold"),
            bg="white"
        ).pack(anchor="w", pady=(0, 8))

        columns = ("ID", "Host", "Title", "Severity", "Source")
        self.findings_tree = ttk.Treeview(frame, columns=columns, show="headings")

        self.findings_tree.heading("ID", text="ID")
        self.findings_tree.heading("Host", text="Host")
        self.findings_tree.heading("Title", text="Title")
        self.findings_tree.heading("Severity", text="Severity")
        self.findings_tree.heading("Source", text="Source")

        self.findings_tree.column("ID", width=80, anchor="center")
        self.findings_tree.column("Host", width=120, anchor="center")
        self.findings_tree.column("Title", width=420, anchor="w")
        self.findings_tree.column("Severity", width=100, anchor="center")
        self.findings_tree.column("Source", width=100, anchor="center")

        for item in sample_scan_data["findings"]:
            self.findings_tree.insert(
                "",
                "end",
                values=(
                    item["id"],
                    item["host"],
                    item["title"],
                    item["severity"],
                    item["source"]
                )
            )

        self.findings_tree.pack(fill="both", expand=True)

        self.findings_tree.bind("<<TreeviewSelect>>", self.show_finding_detail)

    def build_report_summary(self, parent):
        tk.Label(
            parent,
            text="Assessment Summary",
            font=("Arial", 13, "bold"),
            bg="white"
        ).pack(anchor="w", padx=12, pady=(12, 8))

        summary_text = (
            "Scan Name: Basic Network Scan\n\n"
            "Assessment Type:\n"
            "Internal VAPT Demonstration\n\n"
            "Scanners Used:\n"
            "- Nmap\n"
            "- Nikto\n"
            "- Nessus\n\n"
            "Scope:\n"
            "Sample internal hosts used for demonstration.\n\n"
            "Overall Risk:\n"
            "High\n\n"
            "Note:\n"
            "This screen is a sample ThreatQuill report preview prepared for demonstration to supervisor/teacher."
        )

        tk.Label(
            parent,
            text=summary_text,
            justify="left",
            anchor="nw",
            bg="white",
            font=("Arial", 10),
            wraplength=290
        ).pack(fill="x", padx=12, pady=(0, 15))

        btn1 = tk.Button(
            parent,
            text="Open Sample Finding Detail",
            font=("Arial", 10, "bold"),
            bg="#17324d",
            fg="white",
            command=self.open_sample_detail
        )
        btn1.pack(fill="x", padx=12, pady=5)

        btn2 = tk.Button(
            parent,
            text="Generate Demo Report Message",
            font=("Arial", 10, "bold"),
            bg="#2c6e49",
            fg="white",
            command=self.generate_demo_report
        )
        btn2.pack(fill="x", padx=12, pady=5)

    def show_finding_detail(self, event):
        selected = self.findings_tree.selection()
        if not selected:
            return

        item = self.findings_tree.item(selected[0])["values"]
        finding_id = item[0]

        finding = None
        for f in sample_scan_data["findings"]:
            if f["id"] == finding_id:
                finding = f
                break

        if finding:
            messagebox.showinfo(
                f"{finding['id']} - {finding['title']}",
                f"Host: {finding['host']}\n"
                f"Severity: {finding['severity']}\n"
                f"Source: {finding['source']}\n\n"
                f"Description:\n{finding['description']}\n\n"
                f"Recommendation:\n{finding['recommendation']}"
            )

    def open_sample_detail(self):
        first = sample_scan_data["findings"][0]
        messagebox.showinfo(
            "Sample Finding Detail",
            f"Finding ID: {first['id']}\n"
            f"Title: {first['title']}\n"
            f"Host: {first['host']}\n"
            f"Severity: {first['severity']}\n"
            f"Source: {first['source']}\n\n"
            f"Description:\n{first['description']}\n\n"
            f"Recommendation:\n{first['recommendation']}"
        )

    def generate_demo_report(self):
        messagebox.showinfo(
            "ThreatQuill Report",
            "This is a sample report preview for presentation.\n\n"
            "Later, this button will connect to the real VAPT PDF generator using live Nmap, Nikto, and Nessus results."
        )


if __name__ == "__main__":
    root = tk.Tk()
    app = ThreatQuillDemo(root)
    root.mainloop()