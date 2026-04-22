import re 
import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime
import os
import webbrowser
from scanner_controller import start_full_scan
from summary_view import ScanSummaryWindow
from email_sender import send_report_email

def is_valid_target(target: str) -> bool:
    target = target.strip()

    if not target:
        return False

    # IPv4 check
    ipv4_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    if re.match(ipv4_pattern, target):
        parts = target.split(".")
        return all(0 <= int(part) <= 255 for part in parts)

    # domain check
    domain_pattern = r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z]{2,})+$"
    if re.match(domain_pattern, target):
        return True

    # localhost
    if target.lower() == "localhost":
        return True

    return False


class ThreatQuillDashboard:
    def __init__(self, root, username="binni"):
        self.root = root
        self.username = username

        self.latest_report_data = None
        self.latest_html_path = None

        self.root.title("ThreatQuill Analyzer - Dashboard")
        self.root.state("zoomed")
        self.root.configure(bg="#F3F4F6")

        self._build_styles()
        self._build_layout()
        self._build_topbar()
        self._build_sidebar()
        self._build_main_content()
        self._bind_sidebar_actions()

    def _ui(self, func, *args):
        self.root.after(0, lambda: func(*args))

    def _build_styles(self):
        style = ttk.Style()
        style.theme_use("default")

        style.configure(
            "Treeview",
            font=("Segoe UI", 10),
            rowheight=26,
            background="white",
            fieldbackground="white",
            foreground="#111827",
        )
        style.configure(
            "Treeview.Heading",
            font=("Segoe UI", 10, "bold"),
            background="#E5E7EB",
            foreground="#111827",
            relief="flat",
        )
        style.map("Treeview", background=[("selected", "#DBEAFE")])

    def _build_layout(self):
        self.root.rowconfigure(0, weight=0)
        self.root.rowconfigure(1, weight=1)
        self.root.columnconfigure(0, weight=0)
        self.root.columnconfigure(1, weight=1)

        self.top_bar = tk.Frame(self.root, bg="#071633", height=145)
        self.top_bar.grid(row=0, column=0, columnspan=2, sticky="nsew")
        self.top_bar.grid_propagate(False)

        self.sidebar = tk.Frame(self.root, bg="#1E2D45", width=170)
        self.sidebar.grid(row=1, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        self.main_area = tk.Frame(self.root, bg="#F3F4F6")
        self.main_area.grid(row=1, column=1, sticky="nsew", padx=12, pady=12)
        self.main_area.rowconfigure(0, weight=0)
        self.main_area.rowconfigure(1, weight=0)
        self.main_area.rowconfigure(2, weight=1)
        self.main_area.columnconfigure(0, weight=3)
        self.main_area.columnconfigure(1, weight=2)

    def _build_topbar(self):
        left_wrap = tk.Frame(self.top_bar, bg="#071633")
        left_wrap.pack(side="left", fill="y", padx=18, pady=14)

        logo_frame = tk.Frame(left_wrap, bg="#071633", width=130, height=130)
        logo_frame.pack(side="left")
        logo_frame.pack_propagate(False)

        try:
            logo_path = "logo.png"
            if not os.path.exists(logo_path):
                logo_path = os.path.join("assets", "logo.png")

            self.logo_img = tk.PhotoImage(file=logo_path)
            self.logo_img = self.logo_img.subsample(3, 3)

            self.logo_label = tk.Label(
                logo_frame,
                image=self.logo_img,
                bg="#071633",
                bd=0
            )
        except Exception:
            self.logo_label = tk.Label(
                logo_frame,
                text="ThreatQuill",
                bg="#071633",
                fg="white",
                font=("Segoe UI", 14, "bold"),
            )

        self.logo_label.pack(expand=True)

        title_frame = tk.Frame(left_wrap, bg="#071633")
        title_frame.pack(side="left", padx=18)

        self.title_label = tk.Label(
            title_frame,
            text="ThreatQuill Analyzer",
            bg="#071633",
            fg="white",
            font=("Segoe UI", 30, "bold"),
        )
        self.title_label.pack(anchor="w", pady=(30, 0))

        right_info = tk.Frame(self.top_bar, bg="#071633")
        right_info.pack(side="right", padx=24, pady=20)

        self.user_label = tk.Label(
            right_info,
            text=f"Logged in as: {self.username}",
            bg="#071633",
            fg="#D1D5DB",
            font=("Segoe UI", 11),
        )
        self.user_label.pack(anchor="e", pady=(40, 0))

    def _build_sidebar(self):
        menu_title = tk.Label(
            self.sidebar,
            text="MENU",
            bg="#1E2D45",
            fg="white",
            font=("Segoe UI", 14, "bold"),
        )
        menu_title.pack(pady=(22, 18))

        self.sidebar_buttons = {}

        for key, text in [
            ("summary", "Scan Summary"),
            ("scan", "New Scan"),
            ("email", "Send Email"),
            ("reports", "Reports"),
            ("settings", "Settings"),
            ("help", "Help"),
        ]:
            btn = tk.Button(
                self.sidebar,
                text=text,
                bg="#071633",
                fg="white",
                activebackground="#2D4263",
                activeforeground="white",
                relief="flat",
                anchor="w",
                padx=16,
                pady=12,
                font=("Segoe UI", 11),
                cursor="hand2",
            )
            btn.pack(fill="x", pady=2, padx=10)
            self.sidebar_buttons[key] = btn

    def _build_main_content(self):
        self._build_scan_controls()
        self._build_summary_card()
        self._build_results_and_logs()

    def _build_scan_controls(self):
        controls = tk.Frame(self.main_area, bg="#F3F4F6")
        controls.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        controls.columnconfigure(1, weight=1)

        tk.Label(
            controls,
            text="Target:",
            bg="#F3F4F6",
            fg="#111827",
            font=("Segoe UI", 11, "bold"),
        ).grid(row=0, column=0, padx=(2, 8), pady=4, sticky="w")

        self.target_entry = tk.Entry(
            controls,
            font=("Segoe UI", 11),
            bg="white",
            fg="#111827",
            relief="solid",
            bd=1,
        )
        self.target_entry.grid(row=0, column=1, sticky="ew", padx=(0, 10))
        self.target_entry.insert(0, "scanme.nmap.org")

        self.start_scan_btn = tk.Button(
            controls,
            text="Start Scan",
            bg="#2563EB",
            fg="white",
            activebackground="#1D4ED8",
            activeforeground="white",
            relief="flat",
            padx=16,
            pady=8,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
            command=self.start_scan_clicked,
        )
        self.start_scan_btn.grid(row=0, column=2, padx=(0, 8))

        self.clear_btn = tk.Button(
            controls,
            text="Clear Results",
            bg="#E5E7EB",
            fg="#111827",
            activebackground="#CBD5E1",
            relief="flat",
            padx=14,
            pady=8,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
            command=self.clear_results,
        )
        self.clear_btn.grid(row=0, column=3)

    def _build_summary_card(self):
        self.summary_card = tk.Frame(
            self.main_area,
            bg="white",
            highlightthickness=1,
            highlightbackground="#D1D5DB",
        )
        self.summary_card.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 10))
        for i in range(4):
            self.summary_card.columnconfigure(i, weight=1)

        tk.Label(
            self.summary_card,
            text="Live Scan Overview",
            bg="white",
            fg="#111827",
            font=("Segoe UI", 16, "bold"),
        ).grid(row=0, column=0, columnspan=4, sticky="w", padx=18, pady=(12, 6))

        self.hosts_value = self._create_stat(0, "Total Hosts Scanned", "0", "#111827")
        self.threats_value = self._create_stat(1, "Threats Detected", "0", "#DC2626")
        self.findings_value = self._create_stat(2, "Total Findings", "0", "#2563EB")
        self.status_value = self._create_stat(3, "Status", "Idle", "#059669")

    def _create_stat(self, col, label_text, value_text, value_color):
        tk.Label(
            self.summary_card,
            text=label_text,
            bg="white",
            fg="#6B7280",
            font=("Segoe UI", 10),
        ).grid(row=1, column=col, sticky="w", padx=14, pady=(0, 1))

        value = tk.Label(
            self.summary_card,
            text=value_text,
            bg="white",
            fg=value_color,
            font=("Segoe UI", 16, "bold"),
        )
        value.grid(row=2, column=col, sticky="w", padx=14, pady=(0, 8))
        return value

    def _build_results_and_logs(self):
        results_frame = tk.LabelFrame(
            self.main_area,
            text="Latest Scan Results / Report Findings",
            bg="#F3F4F6",
            fg="#111827",
            font=("Segoe UI", 12, "bold"),
            padx=8,
            pady=8,
        )
        results_frame.grid(row=2, column=0, sticky="nsew", padx=(0, 6))
        results_frame.rowconfigure(0, weight=1)
        results_frame.columnconfigure(0, weight=1)

        columns = ("scanner", "host", "port", "proto", "state", "service", "severity")
        self.tree = ttk.Treeview(results_frame, columns=columns, show="headings", height=16)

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
            "scanner": 100,
            "host": 160,
            "port": 70,
            "proto": 70,
            "state": 90,
            "service": 180,
            "severity": 100,
        }

        for col in columns:
            self.tree.heading(col, text=headings[col])
            self.tree.column(col, width=widths[col], anchor="center")

        self.tree.grid(row=0, column=0, sticky="nsew")

        results_scroll = ttk.Scrollbar(results_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=results_scroll.set)
        results_scroll.grid(row=0, column=1, sticky="ns")

        log_frame = tk.LabelFrame(
            self.main_area,
            text="Activity Log",
            bg="#F3F4F6",
            fg="#111827",
            font=("Segoe UI", 12, "bold"),
            padx=8,
            pady=8,
        )
        log_frame.grid(row=2, column=1, sticky="nsew", padx=(6, 0))
        log_frame.rowconfigure(0, weight=1)
        log_frame.columnconfigure(0, weight=1)

        self.log_text = tk.Text(
            log_frame,
            bg="white",
            fg="#111827",
            font=("Consolas", 10),
            state="disabled",
            wrap="word",
            height=18,
        )
        self.log_text.grid(row=0, column=0, sticky="nsew")

        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        log_scroll.grid(row=0, column=1, sticky="ns")

    def _bind_sidebar_actions(self):
        self.sidebar_buttons["scan"].config(command=self.start_scan_clicked)
        self.sidebar_buttons["reports"].config(command=self.open_reports_view)
        self.sidebar_buttons["help"].config(command=self.show_help)
        self.sidebar_buttons["settings"].config(command=self.show_settings)
        self.sidebar_buttons["email"].config(command=self.show_email_message)
        self.sidebar_buttons["summary"].config(command=self.show_scan_summary)

    def append_log(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")

        if "[NIKTO]" in message:
            tag = "NIKTO"
        elif "[NMAP]" in message:
            tag = "NMAP"
        elif "[OPENVAS" in message:
            tag = "OPENVAS"
        elif "[NESSUS]" in message:
            tag = "NESSUS"
        elif "ERROR" in message:
            tag = "ERROR"
        elif "[SYSTEM]" in message:
            tag = "SYSTEM"
        else:
            tag = "INFO"

        clean_msg = (
            message.replace("[NMAP]", "")
            .replace("[NIKTO]", "")
            .replace("[OPENVAS]", "")
            .replace("[NESSUS]", "")
            .replace("[DEBUG]", "")
            .replace("[SYSTEM]", "")
            .strip()
        )

        formatted = f"[{timestamp}] {tag:<8} → {clean_msg}"

        self.log_text.configure(state="normal")
        self.log_text.insert("end", formatted + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def add_result(self, scanner, host, port, proto, state, service, severity):
        self.tree.insert(
            "",
            "end",
            values=(scanner, host, port, proto, state, service, severity),
        )

    def clear_results(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

        self.latest_report_data = None
        self.latest_html_path = None

        self.update_summary(0, 0, 0, "Idle")

    def update_summary(self, hosts=None, threats=None, findings=None, status=None):
        if hosts is not None:
            self.hosts_value.config(text=str(hosts))
        if threats is not None:
            self.threats_value.config(text=str(threats))
        if findings is not None:
            self.findings_value.config(text=str(findings))
        if status is not None:
            self.status_value.config(text=status)

    def show_report(self, report_data, html_path):
        self.latest_report_data = report_data
        self.latest_html_path = html_path

        for item in self.tree.get_children():
            self.tree.delete(item)

        findings = report_data.get("findings", [])

        if not findings:
            self.append_log("[ERROR] Report generated but no findings were available.")
            self.update_summary(
                hosts=report_data.get("total_hosts", 0),
                threats=0,
                findings=0,
                status="No Report Data"
            )
            return

        for finding in findings:
            host_value = finding.get("target", finding.get("host", ""))
            port_value = str(finding.get("port", ""))
            proto_value = finding.get("protocol", "")
            state_value = finding.get("state", "")
            service_value = finding.get("service", "")
            severity_value = finding.get("severity", finding.get("risk_level", "Info"))

            self.tree.insert(
                "",
                "end",
                values=(
                    finding.get("scanner", ""),
                    host_value,
                    port_value,
                    proto_value,
                    state_value,
                    service_value,
                    severity_value,
                ),
            )

        counts = report_data.get("severity_summary", {})
        critical = counts.get("Critical", 0)
        high = counts.get("High", 0)
        total_threats = critical + high

        self.update_summary(
            hosts=report_data.get("total_hosts", 1),
            threats=total_threats,
            findings=report_data.get("total_findings", len(findings)),
            status="Report Ready"
        )

        self.append_log(f"[SYSTEM] Report generated: {html_path}")

    def start_scan_clicked(self):
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showwarning("Missing Target", "Please enter a target IP or domain.")
            return

        if not is_valid_target(target):
            messagebox.showwarning("Invalid Target", "Please enter a valid IP address or domain")
            return

        self.clear_results()
        self.append_log(f"[SYSTEM] Live scan requested for target: {target}")
        self.update_summary(0, 0, 0, "Running")

        self.start_scan_btn.config(state="disabled", text="Scanning...")
        start_full_scan(target, self)

    def scan_finished(self):
        self.start_scan_btn.config(state="normal", text="Start Scan")
        self.append_log("[SYSTEM] Scan process finished.")

    def open_reports_view(self):
        if self.latest_report_data:
            self.show_report(self.latest_report_data, self.latest_html_path or "")
            self.append_log("[SYSTEM] Report loaded in dashboard.")

            if self.latest_html_path and os.path.exists(self.latest_html_path):
                try:
                    webbrowser.open("file://" + os.path.abspath(self.latest_html_path))
                except Exception as e:
                    self.append_log(f"[ERROR] Could not open report automatically: {e}")
            return

        report_file = os.path.join("reports", "report.html")
        full_path = os.path.abspath(report_file)

        if not os.path.exists(full_path):
            messagebox.showwarning("No Report", f"Report file not found:\n{full_path}")
            return

        try:
            os.startfile(full_path)
            self.append_log(f"[SYSTEM] Opened report: {full_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Unable to open report.\n\n{e}")

    def focus_summary(self):
        self.append_log("[SYSTEM] Summary panel is visible on dashboard.")

    def show_help(self):
        messagebox.showinfo(
            "Help",
            "Enter a target and click Start Scan to run live scanners and generate the report."
        )

    def show_settings(self):
        messagebox.showinfo("Settings", "Settings panel can be added next.")

    def show_email_message(self):
        win = tk.Toplevel(self.root)
        win.title("Send Final Report")
        win.geometry("450x280")
        win.configure(bg="white")

        tk.Label(
            win,
            text="Send Final Report",
            bg="white",
            fg="#111827",
            font=("Segoe UI", 16, "bold")
        ).pack(pady=12)

        form = tk.Frame(win, bg="white")
        form.pack(fill="both", expand=True, padx=20, pady=10)

        tk.Label(form, text="Your Gmail:", bg="white").grid(row=0, column=0, sticky="w", pady=8)
        sender_entry = tk.Entry(form, width=35)
        sender_entry.grid(row=0, column=1, pady=8)
        sender_entry.insert(0, "binnishrestha99@gmail.com")
        sender_entry.config(state="readonly")

        tk.Label(form, text="App Password:", bg="white").grid(row=1, column=0, sticky="w", pady=8)
        password_entry = tk.Entry(form, width=35, show="*")
        password_entry.grid(row=1, column=1, pady=8)

        tk.Label(form, text="Recipient Email:", bg="white").grid(row=2, column=0, sticky="w", pady=8)
        recipient_entry = tk.Entry(form, width=35)
        recipient_entry.grid(row=2, column=1, pady=8)

        def send_now():
            sender = "binnishrestha99@gmail.com"
            password = password_entry.get().strip()
            recipient = recipient_entry.get().strip()

            if not sender or not password or not recipient:
                messagebox.showwarning("Missing Data", "Please fill all fields.")
                return

            messagebox.showinfo(
                "Email Integration",
                "Email sending code is ready to connect.\nUncomment send_report_email part after email_sender.py is added."
            )

        tk.Button(
            win,
            text="Send Report",
            bg="#2563EB",
            fg="white",
            relief="flat",
            padx=18,
            pady=8,
            font=("Segoe UI", 10, "bold"),
            command=send_now
        ).pack(pady=12)

    def show_scan_summary(self):
        summary = ScanSummaryWindow(self.root)
        summary.open()


def open_dashboard(username="binni"):
    root = tk.Tk()
    app = ThreatQuillDashboard(root, username=username)
    root.mainloop()


if __name__ == "__main__":
    open_dashboard()