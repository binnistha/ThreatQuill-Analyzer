import threading
from scanners.nmap_scanner import run_nmap_live
from scanners.nikto_scanner import run_nikto_live
from scanners.nessus_scanner import run_nessus_live
from scanners.openvas_scanner import run_openvas_live
from report_generator import generate_report_data, save_json_report, save_html_report

all_results = []


def finalize_report(target, dashboard=None):
    global all_results

    report_data = generate_report_data(target, all_results)
    json_path = save_json_report(report_data)
    html_path = save_html_report(report_data)

    if dashboard:
        dashboard._ui(dashboard.show_report, report_data, html_path)
        dashboard._ui(
            dashboard.append_log,
            f"[SYSTEM] Report generated successfully with {len(all_results)} findings."
        )

    return report_data, json_path, html_path


def start_full_scan(target, dashboard):
    global all_results
    all_results.clear()

    scan_stats = {
        "hosts": 0,
        "threats": 0,
        "findings": 0,
        "status": "Running"
    }

    def log_cb(message):
        dashboard._ui(dashboard.append_log, message)

    def result_cb(result):
        try:
            if not isinstance(result, dict):
                log_cb("[RESULT ERROR] Invalid result format received.")
                return

            all_results.append(result)

            scanner = result.get("scanner", "")
            host = result.get("host", result.get("target", target))
            port = result.get("port", "")
            protocol = result.get("protocol", "")
            state = result.get("state", "")
            service = result.get("service", "")

            severity = result.get("severity", "")
            if not severity:
                severity = result.get("risk_level", "Info")

            dashboard._ui(
                dashboard.add_result,
                scanner,
                host,
                str(port),
                protocol,
                state,
                service,
                severity
            )

            scan_stats["findings"] = len(all_results)

            dashboard._ui(
                dashboard.update_summary,
                scan_stats["hosts"],
                scan_stats["threats"],
                scan_stats["findings"],
                scan_stats["status"]
            )

        except Exception as e:
            log_cb(f"[RESULT ERROR] {e}")

    def summary_cb(hosts, threats, findings, status):
        try:
            if hosts is not None:
                scan_stats["hosts"] = max(scan_stats["hosts"], hosts)

            if threats is not None:
                scan_stats["threats"] = max(scan_stats["threats"], threats)

            if findings is not None:
                scan_stats["findings"] = max(scan_stats["findings"], findings)

            if status:
                scan_stats["status"] = status

            dashboard._ui(
                dashboard.update_summary,
                scan_stats["hosts"],
                scan_stats["threats"],
                max(scan_stats["findings"], len(all_results)),
                scan_stats["status"]
            )

        except Exception as e:
            log_cb(f"[SUMMARY ERROR] {e}")

    def run_nmap():
        try:
            log_cb("[SYSTEM] Nmap scan started.")
            run_nmap_live(target, log_cb, result_cb, summary_cb, deep_scan=False)
            log_cb("[SYSTEM] Nmap scan completed.")
        except Exception as e:
            log_cb(f"[NMAP ERROR] {e}")

    def run_nikto():
        try:
            log_cb("[SYSTEM] Nikto scan started.")
            run_nikto_live(target, log_cb, result_cb, summary_cb)
            log_cb("[SYSTEM] Nikto scan completed.")
        except Exception as e:
            log_cb(f"[NIKTO ERROR] {e}")

    def run_nessus():
        try:
            log_cb("[SYSTEM] Nessus scan started.")
            run_nessus_live(target, log_cb, result_cb, summary_cb)
            log_cb("[SYSTEM] Nessus scan completed.")
        except Exception as e:
            log_cb(f"[NESSUS ERROR] {e}")

    def run_openvas():
        try:
            log_cb("[SYSTEM] OpenVAS scan started.")
            run_openvas_live(target, log_cb, result_cb, summary_cb)
            log_cb("[SYSTEM] OpenVAS scan completed.")
        except Exception as e:
            log_cb(f"[OPENVAS ERROR] {e}")

    def run_all():
        try:
            log_cb("[SYSTEM] Full scan process started.")
            dashboard._ui(dashboard.update_summary, 0, 0, 0, "Running")

            threads = [
                threading.Thread(target=run_nmap, daemon=True),
                threading.Thread(target=run_nikto, daemon=True),
                threading.Thread(target=run_nessus, daemon=True),
                threading.Thread(target=run_openvas, daemon=True)
            ]

            for thread in threads:
                thread.start()

            for thread in threads:
                thread.join()

            log_cb("[SYSTEM] All scans completed.")
            log_cb(f"[SYSTEM] Total collected results: {len(all_results)}")

            scan_stats["findings"] = len(all_results)
            scan_stats["hosts"] = max(scan_stats["hosts"], 1 if target else 0)

            if len(all_results) > 0:
                scan_stats["status"] = "Complete"
            else:
                scan_stats["status"] = "No Results"

            dashboard._ui(
                dashboard.update_summary,
                scan_stats["hosts"],
                scan_stats["threats"],
                scan_stats["findings"],
                scan_stats["status"]
            )

            try:
                finalize_report(target, dashboard)
            except Exception as e:
                log_cb(f"[REPORT ERROR] {e}")

        except Exception as e:
            log_cb(f"[SYSTEM ERROR] {e}")
            dashboard._ui(
                dashboard.update_summary,
                scan_stats["hosts"],
                scan_stats["threats"],
                len(all_results),
                "Failed"
            )

        finally:
            dashboard._ui(dashboard.scan_finished)

    try:
        dashboard._ui(dashboard.append_log, "[SYSTEM] start_full_scan called.")
        threading.Thread(target=run_all, daemon=True).start()
    except Exception as e:
        dashboard._ui(dashboard.append_log, f"[START ERROR] {e}")
        dashboard._ui(dashboard.scan_finished)
        