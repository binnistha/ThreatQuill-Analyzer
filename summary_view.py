import tkinter as tk
from tkinter import messagebox
import json
import os


class ScanSummaryWindow:
    def __init__(self, parent):
        self.parent = parent

    def open(self):
        report_file = os.path.join("reports", "report.json")

        if not os.path.exists(report_file):
            messagebox.showwarning("No Data", "Run a scan first.")
            return

        try:
            with open(report_file, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e:
            messagebox.showerror("Error", f"Unable to load scan summary.\n\n{e}")
            return

        summary = data.get("severity_summary", {})
        target = data.get("target", "N/A")
        scan_date = data.get("scan_date", "N/A")
        tools_used = ", ".join(data.get("tools_used", [])) or "N/A"
        total_hosts = data.get("total_hosts", 0)
        total_findings = data.get("total_findings", 0)

        critical = summary.get("Critical", 0)
        high = summary.get("High", 0)
        medium = summary.get("Medium", 0)
        low = summary.get("Low", 0)
        info = summary.get("Info", 0)

        total = critical + high + medium + low + info
        if total == 0:
            total = 1

        win = tk.Toplevel(self.parent)
        win.title("ThreatQuill Analyzer - Scan Summary")
        win.geometry("980x680")
        win.configure(bg="#F3F4F6")

        # Header
        header = tk.Frame(win, bg="#071633", height=90)
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header,
            text="ThreatQuill Analyzer",
            bg="#071633",
            fg="white",
            font=("Segoe UI", 24, "bold")
        ).pack(side="left", padx=24, pady=22)

        # Main container
        main = tk.Frame(win, bg="#F3F4F6")
        main.pack(fill="both", expand=True, padx=18, pady=18)

        # Title block
        tk.Label(
            main,
            text="Scan Summary",
            bg="#F3F4F6",
            fg="#111827",
            font=("Segoe UI", 20, "bold")
        ).pack(anchor="w", pady=(0, 12))

        # Details card
        details_card = tk.Frame(
            main,
            bg="white",
            highlightthickness=1,
            highlightbackground="#D1D5DB"
        )
        details_card.pack(fill="x", pady=(0, 14))

        info_left = tk.Frame(details_card, bg="white")
        info_left.pack(side="left", fill="both", expand=True, padx=18, pady=14)

        info_right = tk.Frame(details_card, bg="white")
        info_right.pack(side="right", fill="both", expand=True, padx=18, pady=14)

        def add_info(parent, label, value):
            row = tk.Frame(parent, bg="white")
            row.pack(anchor="w", pady=4, fill="x")

            tk.Label(
                row,
                text=label,
                bg="white",
                fg="#6B7280",
                font=("Segoe UI", 10, "bold"),
                width=14,
                anchor="w"
            ).pack(side="left")

            tk.Label(
                row,
                text=value,
                bg="white",
                fg="#111827",
                font=("Segoe UI", 10),
                anchor="w"
            ).pack(side="left")

        add_info(info_left, "Target:", target)
        add_info(info_left, "Scan Date:", scan_date)
        add_info(info_left, "Tools Used:", tools_used)

        add_info(info_right, "Total Hosts:", str(total_hosts))
        add_info(info_right, "Total Findings:", str(total_findings))
        add_info(info_right, "Status:", "Completed")

        # Severity summary cards
        sev_row = tk.Frame(main, bg="#F3F4F6")
        sev_row.pack(fill="x", pady=(0, 14))

        def severity_card(parent, title, value, color):
            card = tk.Frame(
                parent,
                bg="white",
                highlightthickness=1,
                highlightbackground="#D1D5DB"
            )
            card.pack(side="left", fill="both", expand=True, padx=5)

            tk.Label(
                card,
                text=title,
                bg="white",
                fg="#6B7280",
                font=("Segoe UI", 10, "bold")
            ).pack(pady=(12, 4))

            tk.Label(
                card,
                text=str(value),
                bg="white",
                fg=color,
                font=("Segoe UI", 20, "bold")
            ).pack(pady=(0, 12))

        severity_card(sev_row, "Critical", critical, "#8d1b3d")
        severity_card(sev_row, "High", high, "#e94b4b")
        severity_card(sev_row, "Medium", medium, "#f2993a")
        severity_card(sev_row, "Low", low, "#c59b00")
        severity_card(sev_row, "Info", info, "#2563EB")

        # Bottom layout
        bottom = tk.Frame(main, bg="#F3F4F6")
        bottom.pack(fill="both", expand=True)

        chart_card = tk.Frame(
            bottom,
            bg="white",
            highlightthickness=1,
            highlightbackground="#D1D5DB"
        )
        chart_card.pack(side="left", fill="both", expand=True, padx=(0, 8))

        details_panel = tk.Frame(
            bottom,
            bg="white",
            highlightthickness=1,
            highlightbackground="#D1D5DB"
        )
        details_panel.pack(side="right", fill="both", expand=True, padx=(8, 0))

        tk.Label(
            chart_card,
            text="Severity Distribution",
            bg="white",
            fg="#111827",
            font=("Segoe UI", 14, "bold")
        ).pack(anchor="w", padx=18, pady=(16, 8))

        canvas = tk.Canvas(chart_card, width=320, height=260, bg="white", highlightthickness=0)
        canvas.pack(pady=10)

        # Pie chart
        cx, cy, r = 140, 130, 90
        start = 0
        slices = [
            ("Critical", critical, "#8d1b3d"),
            ("High", high, "#e94b4b"),
            ("Medium", medium, "#f2993a"),
            ("Low", low, "#f2c94c"),
            ("Info", info, "#5aa9e6"),
        ]

        for _, value, color in slices:
            if value <= 0:
                continue
            extent = (value / total) * 360
            canvas.create_arc(
                cx - r, cy - r, cx + r, cy + r,
                start=start,
                extent=extent,
                fill=color,
                outline="white",
                width=2
            )
            start += extent

        # inner circle
        canvas.create_oval(cx - 42, cy - 42, cx + 42, cy + 42, fill="white", outline="white")
        canvas.create_text(cx, cy - 8, text="Total", font=("Segoe UI", 11, "bold"), fill="#4B5563")
        canvas.create_text(cx, cy + 14, text=str(total_findings), font=("Segoe UI", 16, "bold"), fill="#111827")

        # legend
        legend_frame = tk.Frame(chart_card, bg="white")
        legend_frame.pack(anchor="w", padx=18, pady=(4, 16))

        def legend_item(parent, label, value, color):
            row = tk.Frame(parent, bg="white")
            row.pack(anchor="w", pady=4)

            dot = tk.Canvas(row, width=14, height=14, bg="white", highlightthickness=0)
            dot.pack(side="left")
            dot.create_oval(2, 2, 12, 12, fill=color, outline=color)

            tk.Label(
                row,
                text=f"{label}: {value}",
                bg="white",
                fg="#111827",
                font=("Segoe UI", 10)
            ).pack(side="left", padx=8)

        legend_item(legend_frame, "Critical", critical, "#8d1b3d")
        legend_item(legend_frame, "High", high, "#e94b4b")
        legend_item(legend_frame, "Medium", medium, "#f2993a")
        legend_item(legend_frame, "Low", low, "#f2c94c")
        legend_item(legend_frame, "Info", info, "#5aa9e6")

        # right side details
        tk.Label(
            details_panel,
            text="Assessment Details",
            bg="white",
            fg="#111827",
            font=("Segoe UI", 14, "bold")
        ).pack(anchor="w", padx=18, pady=(16, 12))

        add_box = tk.Frame(details_panel, bg="white")
        add_box.pack(fill="x", padx=18)

        def detail_line(parent, label, value):
            row = tk.Frame(parent, bg="white")
            row.pack(fill="x", pady=6)

            tk.Label(
                row,
                text=label,
                bg="white",
                fg="#6B7280",
                font=("Segoe UI", 10, "bold"),
                width=14,
                anchor="w"
            ).pack(side="left")

            tk.Label(
                row,
                text=value,
                bg="white",
                fg="#111827",
                font=("Segoe UI", 10),
                anchor="w",
                justify="left",
                wraplength=280
            ).pack(side="left")

        detail_line(add_box, "Target:", target)
        detail_line(add_box, "Status:", "Completed")
        detail_line(add_box, "Modified:", scan_date)
        detail_line(add_box, "Method:", "Multi-scanner vulnerability assessment")
        detail_line(add_box, "Threat Level:", str(critical + high))

        notice = tk.Frame(
            details_panel,
            bg="#F9F2D8",
            highlightthickness=1,
            highlightbackground="#E5D9A8"
        )
        notice.pack(fill="x", padx=18, pady=(18, 0))

        tk.Label(
            notice,
            text="Notice: This window shows a quick scan summary. Use the Reports section for the full detailed report.",
            bg="#F9F2D8",
            fg="#374151",
            font=("Segoe UI", 10),
            wraplength=300,
            justify="left"
        ).pack(anchor="w", padx=12, pady=12)
        