import re
import subprocess
from utils.ssh_helper import run_ssh_command


def get_risk_level(port, state, service=""):
    """
    Basic risk indicator for open ports/services.
    This is not real CVSS severity.
    """
    if state != "open":
        return "Low"

    port = str(port)
    service = service.lower()

    high_risk_ports = {"21", "23", "25", "110", "135", "137", "138", "139", "445", "1433", "1521", "3306", "3389", "5432", "5900"}
    medium_risk_ports = {"53", "80", "111", "135", "161", "389", "443", "8080", "8443"}

    if port in high_risk_ports:
        return "High"
    if port in medium_risk_ports:
        return "Medium"

    if "ftp" in service or "telnet" in service or "smb" in service or "rdp" in service:
        return "High"
    if "http" in service or "ssl" in service or "https" in service:
        return "Medium"

    return "Low"


def parse_nmap_line(line, current_host):
    """
    Parse live Nmap output line by line.
    Returns:
      ("host_update", host)
      ("port_result", result_dict)
      ("os_result", result_dict)
      ("script_result", result_dict)
      ("info_result", result_dict)
      None
    """

    host_match = re.search(r"Nmap scan report for (.+?) \(([\d\.]+)\)", line)
    if host_match:
        return ("host_update", host_match.group(2))

    # Example:
    # Nmap scan report for 192.168.1.10
    host_match2 = re.search(r"Nmap scan report for ([\w\.\-]+)", line)
    if host_match2 and "(" not in line:
        return ("host_update", host_match2.group(1))

    # Example:
    # 80/tcp open  http
    # 443/tcp open ssl/http Apache httpd 2.4.54
    port_match = re.match(r"^\s*(\d+)\/(\w+)\s+(\w+)\s+(.+?)\s*$", line)
    if port_match:
        port = port_match.group(1)
        proto = port_match.group(2)
        state = port_match.group(3)
        service = port_match.group(4).strip()
        risk_level = get_risk_level(port, state, service)

        result = {
            "scanner": "NMAP",
            "host": current_host,
            "port": port,
            "protocol": proto,
            "state": state,
            "service": service,
            "risk_level": risk_level,
            "finding": f"Port {port}/{proto} is {state} ({service})"
        }
        return ("port_result", result)

    # OS detection line
    if line.startswith("OS details:"):
        os_info = line.replace("OS details:", "").strip()
        result = {
            "scanner": "NMAP",
            "host": current_host,
            "port": "-",
            "protocol": "-",
            "state": "detected",
            "service": "OS Detection",
            "risk_level": "Info",
            "finding": f"Detected OS: {os_info}"
        }
        return ("os_result", result)

    # Service Info line
    if line.startswith("Service Info:"):
        info = line.replace("Service Info:", "").strip()
        result = {
            "scanner": "NMAP",
            "host": current_host,
            "port": "-",
            "protocol": "-",
            "state": "info",
            "service": "Service Info",
            "risk_level": "Info",
            "finding": f"Service Info: {info}"
        }
        return ("info_result", result)

    # NSE script output line
    # Example:
    # |_http-title: Go ahead and ScanMe!
    if line.startswith("|") or line.startswith("|_"):
        script_output = line.strip()
        risk_level = "Medium"
        lower_line = script_output.lower()

        if any(word in lower_line for word in ["vulnerable", "unsafe", "expired", "default", "cve-", "anonymous"]):
            risk_level = "High"

        result = {
            "scanner": "NMAP",
            "host": current_host,
            "port": "-",
            "protocol": "-",
            "state": "script",
            "service": "NSE Script",
            "risk_level": risk_level,
            "finding": script_output
        }
        return ("script_result", result)

    return None


def run_nmap_live(target, log_cb, result_cb, summary_cb, deep_scan=True):
    current_host = target
    hosts = set()
    findings = 0
    threats = 0

    if deep_scan:
        cmd = (
            f"nmap -sS -sV -O --script vuln -T4 --top-ports 1000 "
            f"--stats-every 5s {target}"
        )
    else:
        cmd = f"nmap -sV -T4 --top-ports 1000 --stats-every 5s {target}"

    log_cb(f"[NMAP] Command: {cmd}")
    log_cb(f"[NMAP] Starting live scan on {target}")

    try:
        process = run_ssh_command(cmd)
    except Exception as e:
        log_cb(f"[NMAP ERROR] Could not start Nmap scan: {e}")
        summary_cb(0, 0, 0, "Failed")
        return

    summary_cb(0, 0, 0, "Running")

    try:
        for raw in process.stdout:
            line = raw.strip()
            if not line:
                continue

            log_cb(f"[NMAP] {line}")
            parsed = parse_nmap_line(line, current_host)

            if parsed:
                event_type = parsed[0]

                if event_type == "host_update":
                    current_host = parsed[1]
                    hosts.add(current_host)

                elif event_type in {"port_result", "os_result", "script_result", "info_result"}:
                    result = parsed[1]
                    hosts.add(result["host"])

                    if result["risk_level"] in {"Medium", "High"}:
                        threats += 1

                    findings += 1
                    result_cb(result)

            summary_cb(len(hosts), threats, findings, "Running")

        return_code = process.wait()

        if return_code == 0:
            log_cb("[NMAP] Scan completed successfully.")
            summary_cb(len(hosts), threats, findings, "Complete")
        else:
            log_cb(f"[NMAP] Scan failed with code {return_code}")
            summary_cb(len(hosts), threats, findings, "Failed")

    except Exception as e:
        log_cb(f"[NMAP ERROR] Runtime error: {e}")
        summary_cb(len(hosts), threats, findings, "Failed")


def run_nmap(target, output_file="outputs/nmap.xml", use_ssh=False, deep_scan=True):
    """
    Run Nmap and save XML output.
    If use_ssh=True, it runs on Kali through SSH.
    Otherwise it runs locally.
    """

    if deep_scan:
        cmd_string = f"nmap -sS -sV -O --script vuln -oX {output_file} {target}"
        cmd_list = ["nmap", "-sS", "-sV", "-O", "--script", "vuln", "-oX", output_file, target]
    else:
        cmd_string = f"nmap -sV -oX {output_file} {target}"
        cmd_list = ["nmap", "-sV", "-oX", output_file, target]

    if use_ssh:
        process = run_ssh_command(cmd_string)
        process.wait()
    else:
        subprocess.run(cmd_list, check=True)

    return output_file
    