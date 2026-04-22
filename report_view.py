import tkinter as tk
from tkinter import ttk
from collections import Counter

from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from database import fetch_all_results


def open_report_window():
    rows = fetch_all_results()

    win = tk.Toplevel()
    win.title("ThreatQuill Report")
    win.state("zoomed")
    win.configure(bg="#F3F4F6")

    # -------- Top bar --------
    top = tk.Frame(win, bg="#071633", height=70)
    top.pack(fill="x")
    top.pack_propagate(False)

    tk.Label(
        top,
        text="ThreatQuill Analyzer - Report View",
        bg="#071633",
        fg="white",
        font=("Segoe UI", 22, "bold"),
    ).pack(side="left", padx=20, pady=15)

    # -------- Main body --------
    body = tk.Frame(win, bg="#F3F4F6")
    body.pack(fill="both", expand=True, padx=12, pady=12)

    body.columnconfigure(0, weight=3)
    body.columnconfigure(1, weight=1)
    body.rowconfigure(0, weight=1)

    # -------- Left side: findings table --------
    left = tk.LabelFrame(
        body,
        text="Detailed Findings",
        bg="#F3F4F6",
        fg="#111827",
        font=("Segoe UI", 12, "bold"),
        padx=8,
        pady=8,
    )
    left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

    left.rowconfigure(0, weight=1)
    left.columnconfigure(0, weight=1)

    columns = ("scanner", "host", "port", "proto", "state", "service", "severity")
    tree = ttk.Treeview(left, columns=columns, show="headings")

    headings = {
        "scanner": "Scanner",
        "host": "Host/IP",
        "port": "Port",
        "proto": "Proto",
        "state": "State",
        "service": "Service",
        "severity": "Severity",
    }

    widths = {
        "scanner": 110,
        "host": 170,
        "port": 70,
        "proto": 70,
        "state": 90,
        "service": 200,
        "severity": 100,
    }

    for col in columns:
        tree.heading(col, text=headings[col])
        tree.column(col, width=widths[col], anchor="center")

    tree.grid(row=0, column=0, sticky="nsew")

    scroll = ttk.Scrollbar(left, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    scroll.grid(row=0, column=1, sticky="ns")

    # -------- Right side: scan details + chart --------
    right = tk.Frame(body, bg="#F3F4F6")
    right.grid(row=0, column=1, sticky="nsew")
    right.columnconfigure(0, weight=1)

    # Prepare summary data
    total_findings = len(rows)
    unique_hosts = len(set(r[1] for r in rows)) if rows else 0

    sev_counter = Counter()
    scanner_counter = Counter()

    for row in rows:
        scanner, host, port, proto, state, service, severity = row
        sev_counter[str(severity).strip().title()] += 1
        scanner_counter[str(scanner).strip().upper()] += 1

    high_count = sev_counter.get("High", 0)
    medium_count = sev_counter.get("Medium", 0)
    low_count = sev_counter.get("Low", 0)

    status = "Completed" if total_findings > 0 else "No Data"

    # Scan details panel
    details = tk.LabelFrame(
        right,
        text="Scan Details",
        bg="white",
        fg="#111827",
        font=("Segoe UI", 12, "bold"),
        padx=12,
        pady=12,
    )
    details.grid(row=0, column=0, sticky="ew", pady=(0, 10))

    detail_items = [
        ("Status", status),
        ("Total Hosts", unique_hosts),
        ("Total Findings", total_findings),
        ("High", high_count),
        ("Medium", medium_count),
        ("Low", low_count),
    ]

    for label, value in detail_items:
        rowf = tk.Frame(details, bg="white")
        rowf.pack(fill="x", pady=4)

        tk.Label(
            rowf,
            text=f"{label}:",
            bg="white",
            fg="#374151",
            font=("Segoe UI", 10, "bold"),
            width=14,
            anchor="w",
        ).pack(side="left")

        tk.Label(
            rowf,
            text=str(value),
            bg="white",
            fg="#111827",
            font=("Segoe UI", 10),
            anchor="w",
        ).pack(side="left")

    # Severity chart panel
    chart_box = tk.LabelFrame(
        right,
        text="Severity Summary",
        bg="white",
        fg="#111827",
        font=("Segoe UI", 12, "bold"),
        padx=10,
        pady=10,
    )
    chart_box.grid(row=1, column=0, sticky="nsew", pady=(0, 10))

    fig = Figure(figsize=(4, 3), dpi=100)
    ax = fig.add_subplot(111)

    labels = []
    sizes = []

    if high_count > 0:
        labels.append("High")
        sizes.append(high_count)
    if medium_count > 0:
        labels.append("Medium")
        sizes.append(medium_count)
    if low_count > 0:
        labels.append("Low")
        sizes.append(low_count)

    if sizes:
        wedges, texts = ax.pie(sizes, startangle=90, wedgeprops=dict(width=0.45))
        ax.set_title("Findings by Severity", fontsize=10)
    else:
        ax.text(0.5, 0.5, "No Data", ha="center", va="center")
        ax.set_title("Findings by Severity", fontsize=10)

    ax.axis("equal")

    canvas = FigureCanvasTkAgg(fig, master=chart_box)
    canvas.draw()
    canvas.get_tk_widget().pack(fill="both", expand=True)

    legend_box = tk.Frame(chart_box, bg="white")
    legend_box.pack(fill="x", pady=(8, 0))

    for name, count in [("High", high_count), ("Medium", medium_count), ("Low", low_count)]:
        tk.Label(
            legend_box,
            text=f"{name}: {count}",
            bg="white",
            fg="#111827",
            font=("Segoe UI", 10),
            anchor="w",
        ).pack(anchor="w")

    # Scanner summary panel
    scanner_box = tk.LabelFrame(
        right,
        text="Scanner Summary",
        bg="white",
        fg="#111827",
        font=("Segoe UI", 12, "bold"),
        padx=12,
        pady=12,
    )
    scanner_box.grid(row=2, column=0, sticky="ew")

    if scanner_counter:
        for scanner_name, count in scanner_counter.items():
            tk.Label(
                scanner_box,
                text=f"{scanner_name}: {count} findings",
                bg="white",
                fg="#111827",
                font=("Segoe UI", 10),
                anchor="w",
            ).pack(anchor="w", pady=3)
    else:
        tk.Label(
            scanner_box,
            text="No scanner data available.",
            bg="white",
            fg="#6B7280",
            font=("Segoe UI", 10),
        ).pack(anchor="w")

    # Insert rows into table
    for row in rows:
        tree.insert("", "end", values=row)
        