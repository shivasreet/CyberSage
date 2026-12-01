
from collections import defaultdict


def detect_suspicious_logins(logs):
    ip_failures = defaultdict(int)
    alerts = []

    # ------------------------------------------
    # Step 1: Count failed login attempts per IP
    # ------------------------------------------
    for log in logs:
        ip = log["ip_address"]
        status = log["status"].lower()

        if status == "failed":
            ip_failures[ip] += 1

    # ------------------------------------------
    # Step 2: Detect successful login after
    # repeated failed attempts
    # ------------------------------------------
    failed_attempts_before_success = defaultdict(int)
    success_alerted_ips = set()

    for log in logs:
        ip = log["ip_address"]
        status = log["status"].lower()

        if status == "failed":
            failed_attempts_before_success[ip] += 1

        elif status == "success":

            failures_before_success = (
                failed_attempts_before_success[ip]
            )

            if (
                failures_before_success >= 3
                and ip not in success_alerted_ips
            ):
                alerts.append({
                    "ip_address": ip,
                    "failed_attempts": failures_before_success,
                    "severity": "Critical",
                    "threat": "Suspicious Login After Repeated Failures",
                    "description": (
                        f"{failures_before_success} failed login attempts "
                        f"followed by a successful login from IP address {ip}"
                    )
                })

                success_alerted_ips.add(ip)

    # ------------------------------------------
    # Step 3: Detect brute-force attacks
    # ------------------------------------------
    for ip, failures in ip_failures.items():

        if failures >= 5:
            alerts.append({
                "ip_address": ip,
                "failed_attempts": failures,
                "severity": "High",
                "threat": "Possible Brute Force Attack",
                "description": (
                    f"{failures} failed login attempts detected "
                    f"from IP address {ip}"
                )
            })

    # ------------------------------------------
    # Step 4: Detect excessive failed attempts
    # ------------------------------------------
    for ip, failures in ip_failures.items():

        if failures >= 10:
            alerts.append({
                "ip_address": ip,
                "failed_attempts": failures,
                "severity": "Critical",
                "threat": "Excessive Failed Login Activity",
                "description": (
                    f"{failures} failed login attempts detected "
                    f"from IP address {ip}. This activity requires "
                    f"immediate investigation."
                )
            })

    return alerts
