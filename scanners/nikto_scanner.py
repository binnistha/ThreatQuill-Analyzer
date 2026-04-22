from utils.ssh_helper import run_ssh_command


def normalize_target_for_nikto(target):
    if target.startswith("http://") or target.startswith("https://"):
        return target
    return f"http://{target}"


def get_nikto_risk(line):
    text = line.lower()

    high_keywords = [
        "outdated",
        "vulnerable",
        "sql injection",
        "xss",
        "remote code execution",
        "directory indexing",
        "admin",
        "cgi-bin",
        "exposed",
        "authentication bypass"
    ]

    medium_keywords = [
        "allowed http methods",
        "header is not present",
        "cookie",
        "internal ip",
        "retrieved",
        "discloses",
        "interesting",
        "entry point"
    ]

    low_keywords = [
        "server leaks",
        "uncommon header"
    ]

    for word in high_keywords:
        if word in text:
            return "High"

    for word in medium_keywords:
        if word in text:
            return "Medium"

    for word in low_keywords:
        if word in text:
            return "Low"

    return "Medium"


def is_real_nikto_finding(line):
    """
    Ignore Nikto informational lines and keep real findings only.
    """
    lower_line = line.lower()

    ignore_prefixes = [
        "+ target ip:",
        "+ target hostname:",
        "+ target port:",
        "+ start time:",
        "+ end time:",
        "+ host appears to be up",
        "+ server:",
        "+ retrieved",
        "+ the anti-clickjacking",
        "+ /robots.txt"
    ]

    for prefix in ignore_prefixes:
        if lower_line.startswith(prefix):
            return False

    if "0 host(s) tested" in lower_line:
        return False

    return line.startswith("+")


def run_nikto_live(target, log_cb, result_cb, summary_cb):
    target_url = normalize_target_for_nikto(target)

    findings = 0
    threats = 0
    hosts = 1
    server_name = "http"

    cmd = f"nikto -h {target_url}"
    process = run_ssh_command(cmd)

    log_cb(f"[NIKTO] Starting Nikto scan on {target_url}")
    summary_cb(hosts, threats, findings, "Running")

    for raw in process.stdout:
        line = raw.strip()
        if not line:
            continue

        log_cb(f"[NIKTO] {line}")

        lower_line = line.lower()

        # Capture server banner separately
        if lower_line.startswith("+ server:"):
            server_name = line.split(":", 1)[1].strip() if ":" in line else "http"
            continue

        # Only keep real findings
        if is_real_nikto_finding(line):
            findings += 1
            risk_level = get_nikto_risk(line)

            if risk_level in {"Medium", "High", "Critical"}:
                threats += 1

            result = {
                "scanner": "NIKTO",
                "host": target,
                "port": "80",
                "protocol": "tcp",
                "state": "open",
                "service": server_name,
                "risk_level": risk_level,
                "finding": line
            }

            result_cb(result)
            summary_cb(hosts, threats, findings, "Running")

    return_code = process.wait()

    if return_code == 0:
        log_cb("[NIKTO] Scan completed.")
        summary_cb(hosts, threats, findings, "Complete")
    else:
        log_cb(f"[NIKTO] Scan failed with code {return_code}")
        summary_cb(hosts, threats, findings, "Failed")
        