
from collections import defaultdict


def analyze_ip_alerts(alerts):
    ip_summary = defaultdict(list)

    # Group alerts by IP address
    for alert in alerts:
        ip = alert["ip_address"]
        ip_summary[ip].append(alert)

    investigation_report = []

    # Analyze each IP address
    for ip, ip_alerts in ip_summary.items():
        threats = list(set(alert["threat"] for alert in ip_alerts))

        severities = [alert["severity"] for alert in ip_alerts]

        # Determine overall risk level
        if "Critical" in severities:
            risk_level = "Critical"
        elif "High" in severities:
            risk_level = "High"
        elif "Medium" in severities:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        # Generate investigation summary
        investigation_report.append({
            "ip_address": ip,
            "total_alerts": len(ip_alerts),
            "threats_detected": threats,
            "risk_level": risk_level,
            "recommendation": (
                "Immediately investigate this IP and review associated login activity."
                if risk_level == "Critical"
                else "Review this IP address for suspicious activity."
            )
        })

    return investigation_report
