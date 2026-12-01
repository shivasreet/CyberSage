
def calculate_ip_risk(logs, alerts, ip_address):
    """
    Calculate a risk score for an IP address on a scale of 0 to 100.
    """

    # Collect login events for the specified IP
    ip_logs = [
        log for log in logs
        if log["ip_address"] == ip_address
    ]

    failed_attempts = sum(
        1 for log in ip_logs
        if log["status"].lower() == "failed"
    )

    successful_attempts = sum(
        1 for log in ip_logs
        if log["status"].lower() == "success"
    )

    # Check whether the IP generated a critical alert
    critical_alert = any(
        alert["ip_address"] == ip_address
        and alert["severity"] == "Critical"
        for alert in alerts
    )

    score = 0

    # Risk points for failed login attempts
    score += min(failed_attempts * 10, 50)

    # Additional points for repeated failures
    if failed_attempts >= 5:
        score += 20

    # Additional risk for successful login after repeated failures
    if critical_alert:
        score += 30

    # Additional points for multiple successful logins
    if successful_attempts > 3:
        score += 10

    # Keep the score within 0–100
    score = min(score, 100)

    # Determine risk category
    if score >= 80:
        risk_level = "Critical"
    elif score >= 60:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "ip_address": ip_address,
        "failed_attempts": failed_attempts,
        "successful_attempts": successful_attempts,
        "risk_score": score,
        "risk_level": risk_level
    }


def calculate_all_ip_risks(logs, alerts):
    """
    Calculate risk scores for all IP addresses in the logs.
    """

    unique_ips = set(
        log["ip_address"] for log in logs
    )

    risk_reports = []

    for ip_address in unique_ips:
        report = calculate_ip_risk(
            logs,
            alerts,
            ip_address
        )

        risk_reports.append(report)

    # Sort from highest risk to lowest risk
    risk_reports.sort(
        key=lambda item: item["risk_score"],
        reverse=True
    )

    return risk_reports
