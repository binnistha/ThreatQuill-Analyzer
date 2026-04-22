import requests
import urllib3

urllib3.disable_warnings()

NESSUS_URL = "https://192.168.153.143:8834"
USERNAME = "binni"
PASSWORD = "binni@2005"


def get_token():
    response = requests.post(
        f"{NESSUS_URL}/session",
        json={"username": USERNAME, "password": PASSWORD},
        verify=False,
        timeout=30
    )
    response.raise_for_status()
    return response.json()["token"]


def get_scan_id(headers, scan_name="ThreatQuill Scan"):
    response = requests.get(
        f"{NESSUS_URL}/scans",
        headers=headers,
        verify=False,
        timeout=30
    )
    response.raise_for_status()

    scans = response.json().get("scans", [])
    for scan in scans:
        if scan.get("name") == scan_name:
            return scan.get("id")

    raise Exception(f"Scan '{scan_name}' not found.")


def get_scan_details(headers, scan_id):
    response = requests.get(
        f"{NESSUS_URL}/scans/{scan_id}",
        headers=headers,
        verify=False,
        timeout=30
    )
    response.raise_for_status()
    return response.json()


def map_severity(severity_num):
    mapping = {
        4: "Critical",
        3: "High",
        2: "Medium",
        1: "Low",
        0: "Info"
    }
    return mapping.get(severity_num, "Info")


def run_nessus_live(target, log_cb, result_cb, summary_cb):
    try:
        log_cb("[NESSUS] Logging in...")
        token = get_token()

        headers = {
            "X-Cookie": f"token={token}",
            "Content-Type": "application/json"
        }

        log_cb("[NESSUS] Login successful")

        scan_id = get_scan_id(headers, "ThreatQuill Scan")
        log_cb(f"[NESSUS] Using scan ID: {scan_id}")

        data = get_scan_details(headers, scan_id)
        status = data.get("info", {}).get("status", "unknown")
        log_cb(f"[NESSUS] Current status: {status}")

        if status != "completed":
            log_cb("[NESSUS] Scan is not completed yet. Please wait for completion in Nessus.")
            summary_cb(1, 0, 0, "Running")
            return

        vulns = data.get("vulnerabilities", [])

        findings = 0
        threats = 0

        for vuln in vulns:
            findings += 1
            risk_level = map_severity(vuln.get("severity", 0))

            if risk_level in ["Critical", "High", "Medium"]:
                threats += 1

            result = {
                "scanner": "NESSUS",
                "host": target,
                "port": "",
                "protocol": "tcp",
                "state": "open",
                "service": vuln.get("plugin_name", "Nessus Finding"),
                "risk_level": risk_level,
                "finding": vuln.get("plugin_name", "")
            }

            result_cb(result)

        log_cb(f"[NESSUS] Retrieved {findings} results successfully")
        summary_cb(1, threats, findings, "Complete")

    except Exception as e:
        log_cb(f"[NESSUS ERROR] {e}")
        summary_cb(1, 0, 0, "Failed")
        