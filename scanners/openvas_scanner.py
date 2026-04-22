
import subprocess
import json
import time


def severity_from_cvss(cvss):
    try:
        score = float(cvss)
    except Exception:
        return "Info"

    if score >= 9.0:
        return "Critical"
    elif score >= 7.0:
        return "High"
    elif score >= 4.0:
        return "Medium"
    elif score > 0:
        return "Low"
    return "Info"


def run_openvas_live(target, log_cb, result_cb, summary_cb):
    """
    Runs a real OpenVAS helper script on Kali and reads JSON results line by line.
    This expects your Kali machine to have a script that launches an OpenVAS task
    and prints JSON findings to stdout.
    """

    log_cb("[OPENVAS] Starting real OpenVAS scan...")

    command = [
        "ssh",
        "kali@192.168.153.143",
        f"python3 /home/kali/threatquill/openvas_helper.py {target}"
    ]

    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )

        findings_count = 0
        high_threats = 0

        for raw_line in process.stdout:
            line = raw_line.strip()
            if not line:
                continue

            if line.startswith("[LOG]"):
                log_cb(line)
                continue

            try:
                finding = json.loads(line)

                result = {
                    "scanner": "OPENVAS",
                    "target": finding.get("target", target),
                    "host": finding.get("target", target),
                    "title": finding.get("title", "OpenVAS Finding"),
                    "description": finding.get("description", ""),
                    "port": str(finding.get("port", "")),
                    "protocol": finding.get("protocol", "tcp"),
                    "state": "open",
                    "service": finding.get("service", ""),
                    "severity": finding.get("severity", severity_from_cvss(finding.get("cvss", 0))),
                    "cvss": finding.get("cvss", 0),
                    "cve": finding.get("cve", ""),
                    "solution": finding.get("solution", "")
                }

                findings_count += 1
                if result["severity"] in ["High", "Critical"]:
                    high_threats += 1

                result_cb(result)
                summary_cb(1, high_threats, findings_count, "Running")

            except json.JSONDecodeError:
                log_cb(f"[OPENVAS RAW] {line}")

        process.wait()

        if process.returncode == 0:
            log_cb("[OPENVAS] Real OpenVAS scan completed.")
            summary_cb(1, high_threats, findings_count, "Complete")
        else:
            log_cb(f"[OPENVAS ERROR] Process exited with code {process.returncode}")
            summary_cb(1, high_threats, findings_count, "Failed")

    except Exception as e:
        log_cb(f"[OPENVAS ERROR] {e}")