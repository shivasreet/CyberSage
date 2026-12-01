
from flask import Flask, render_template, request, send_file
import io
import csv
import ipaddress

from src.detection.login_detector import detect_suspicious_logins
from src.analysis.ip_analyzer import analyze_ip_alerts
from src.analysis.risk_scoring import calculate_all_ip_risks
from src.analysis.recommendation_engine import generate_recommendations


app = Flask(__name__)

# Maximum upload size: 5 MB
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024


# ==========================================
# STORE LATEST ANALYSIS RESULTS
# ==========================================

latest_logs = []
latest_alerts = []
latest_investigation_report = []
latest_risk_reports = []

latest_severity_counts = {}

latest_successful_logins = 0
latest_failed_logins = 0
latest_success_percentage = 0
latest_failed_percentage = 0


# ==========================================
# SHARED DASHBOARD DATA
# ==========================================

def get_dashboard_data():

    total_events = len(latest_logs)
    total_alerts = len(latest_alerts)

    critical_alerts = sum(
        1 for alert in latest_alerts
        if alert.get("severity") == "Critical"
    )

    high_alerts = sum(
        1 for alert in latest_alerts
        if alert.get("severity") == "High"
    )

    medium_alerts = sum(
        1 for alert in latest_alerts
        if alert.get("severity") == "Medium"
    )

    low_alerts = sum(
        1 for alert in latest_alerts
        if alert.get("severity") == "Low"
    )

    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "critical_alerts": critical_alerts,
        "suspicious_ips": len(latest_investigation_report),

        "severity_counts": {
            "Critical": critical_alerts,
            "High": high_alerts,
            "Medium": medium_alerts,
            "Low": low_alerts
        },

        "high_alerts": high_alerts,
        "medium_alerts": medium_alerts,
        "low_alerts": low_alerts,

        "alerts": latest_alerts,
        "investigation_report": latest_investigation_report,
        "security_logs": latest_logs,
        "risk_reports": latest_risk_reports,

        "successful_logins": latest_successful_logins,
        "failed_logins": latest_failed_logins,
        "success_percentage": latest_success_percentage,
        "failed_percentage": latest_failed_percentage
    }


# ==========================================
# PAGE 1: HOME
# ==========================================

@app.route("/")
def home():

    return render_template("index.html")


# ==========================================
# PAGE 2: CSV UPLOAD
# ==========================================

@app.route("/upload")
def upload():

    return render_template("upload.html")


# ==========================================
# PAGE 3: SECURITY OVERVIEW
# ==========================================

@app.route("/dashboard")
def dashboard():

    return render_template(
        "dashboard.html",
        **get_dashboard_data()
    )


# ==========================================
# PAGE 4: THREAT ALERTS
# ==========================================

@app.route("/threat-alerts")
def threat_alerts():

    return render_template(
        "threat_alerts.html",
        **get_dashboard_data()
    )


# ==========================================
# PAGE 5: THREAT SEVERITY
# ==========================================

@app.route("/threat-severity")
def threat_severity():

    return render_template(
        "threat_severity.html",
        **get_dashboard_data()
    )


# ==========================================
# PAGE 6: IP INVESTIGATIONS
# ==========================================

@app.route("/ip-investigations")
def ip_investigations():

    return render_template(
        "ip_investigations.html",
        **get_dashboard_data()
    )


# ==========================================
# PAGE 7: IP RISK ASSESSMENT
# ==========================================

@app.route("/ip-risk")
def ip_risk():

    return render_template(
        "ip_risk.html",
        **get_dashboard_data()
    )


# ==========================================
# PAGE 8: SECURITY RECOMMENDATIONS
# ==========================================

@app.route("/recommendations")
def recommendations():

    recommendations_list = []

    # Generate recommendations for every analyzed IP
    for risk_report in latest_risk_reports:

        ip_address = risk_report.get("ip_address")
        risk_score = risk_report.get("risk_score", 0)
        risk_level = risk_report.get("risk_level", "Low")

        # Get logs for this IP address
        ip_logs = [
            log for log in latest_logs
            if log.get("ip_address") == ip_address
        ]

        # Count failed login attempts
        failed_attempts = sum(
            1 for log in ip_logs
            if log.get("status") == "failed"
        )

        # Count successful login attempts
        successful_attempts = sum(
            1 for log in ip_logs
            if log.get("status") == "success"
        )

        # Generate recommendations for this IP
        ip_recommendations = generate_recommendations(
            risk_score=risk_score,
            risk_level=risk_level,
            failed_attempts=failed_attempts,
            successful_attempts=successful_attempts
        )

        # Store each recommendation with IP information
        for recommendation in ip_recommendations:

            recommendations_list.append({
                "ip_address": ip_address,
                "risk_level": risk_level,
                "risk_score": risk_score,
                "recommendation": recommendation
            })

    # Render the recommendations page
    return render_template(
        "recommendations.html",
        **get_dashboard_data(),
        recommendations=recommendations_list
    )


# ==========================================
# PAGE 9: SECURITY LOGS
# ==========================================

@app.route("/security-logs")
def security_logs():

    return render_template(
        "security_logs.html",
        **get_dashboard_data()
    )


# ==========================================
# PAGE 10: ACTIVITY TIMELINE
# ==========================================

@app.route("/activity-timeline")
def activity_timeline():

    return render_template(
        "activity_timeline.html",
        **get_dashboard_data()
    )


# ==========================================
# PAGE 11: LOGIN ANALYTICS
# ==========================================

@app.route("/login-analytics")
def login_analytics():

    return render_template(
        "login_analytics.html",
        **get_dashboard_data()
    )


# ==========================================
# IP INVESTIGATION PAGE
# ==========================================

@app.route("/investigation")
def investigation():

    ip_address = request.args.get("ip")

    if not ip_address:

        return render_template(
            "investigation.html",
            error="No IP address was selected."
        )

    # Find IP risk report
    ip_report = next(
        (
            report for report in latest_risk_reports
            if report.get("ip_address") == ip_address
        ),
        None
    )

    if not ip_report:

        return render_template(
            "investigation.html",
            error="IP address not found. Please upload and analyze the CSV again."
        )

    # Get logs belonging to the selected IP
    ip_logs = [
        log for log in latest_logs
        if log.get("ip_address") == ip_address
    ]

    # Get alerts belonging to the selected IP
    ip_alerts = [
        alert for alert in latest_alerts
        if alert.get("ip_address") == ip_address
    ]

    # Count failed attempts
    failed_attempts = sum(
        1 for log in ip_logs
        if log.get("status") == "failed"
    )

    # Count successful attempts
    successful_attempts = sum(
        1 for log in ip_logs
        if log.get("status") == "success"
    )

    risk_level = ip_report.get("risk_level", "Low")
    risk_score = ip_report.get("risk_score", 0)

    # Generate recommendations for the selected IP
    recommendations_list = generate_recommendations(
        risk_score=risk_score,
        risk_level=risk_level,
        failed_attempts=failed_attempts,
        successful_attempts=successful_attempts
    )

    return render_template(
        "investigation.html",
        ip_address=ip_address,
        ip_report=ip_report,
        ip_logs=ip_logs,
        ip_alerts=ip_alerts,
        failed_attempts=failed_attempts,
        successful_attempts=successful_attempts,
        recommendations=recommendations_list
    )


# ==========================================
# DOWNLOAD SECURITY REPORT
# ==========================================

@app.route("/download-report")
def download_report():

    if not latest_logs:

        return render_template(
            "upload.html",
            error="Please upload and analyze a CSV file before downloading the report."
        )

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(["CYBERSAGE SECURITY ANALYSIS REPORT"])
    writer.writerow([])

    # --------------------------------------
    # ANALYSIS SUMMARY
    # --------------------------------------

    total_events = len(latest_logs)

    successful_logins = sum(
        1 for log in latest_logs
        if log.get("status") == "success"
    )

    failed_logins = sum(
        1 for log in latest_logs
        if log.get("status") == "failed"
    )

    writer.writerow(["ANALYSIS SUMMARY"])
    writer.writerow(["Metric", "Value"])
    writer.writerow(["Total Security Events", total_events])
    writer.writerow(["Successful Logins", successful_logins])
    writer.writerow(["Failed Logins", failed_logins])
    writer.writerow(["Total Threat Alerts", len(latest_alerts)])

    for severity in ["Critical", "High", "Medium", "Low"]:

        count = sum(
            1 for alert in latest_alerts
            if alert.get("severity") == severity
        )

        writer.writerow([f"{severity} Alerts", count])

    writer.writerow([
        "IPs Under Investigation",
        len(latest_investigation_report)
    ])

    writer.writerow([])

    # --------------------------------------
    # SECURITY ALERT DETAILS
    # --------------------------------------

    writer.writerow(["SECURITY ALERT DETAILS"])
    writer.writerow(["IP Address", "Threat", "Severity", "Details"])

    for alert in latest_alerts:

        writer.writerow([
            alert.get("ip_address", "N/A"),
            alert.get("threat", alert.get("alert", "N/A")),
            alert.get("severity", "N/A"),
            alert.get("details", alert.get("description", "N/A"))
        ])

    writer.writerow([])

    # --------------------------------------
    # IP INVESTIGATION REPORT
    # --------------------------------------

    writer.writerow(["IP INVESTIGATION REPORT"])
    writer.writerow(["IP Address", "Risk Level", "Recommendation"])

    for investigation_item in latest_investigation_report:

        writer.writerow([
            investigation_item.get("ip_address", "N/A"),
            investigation_item.get("risk_level", "N/A"),
            investigation_item.get("recommendation", "N/A")
        ])

    writer.writerow([])

    # --------------------------------------
    # IP RISK ASSESSMENT
    # --------------------------------------

    writer.writerow(["IP RISK ASSESSMENT"])
    writer.writerow(["IP Address", "Risk Score", "Risk Level"])

    for risk in latest_risk_reports:

        writer.writerow([
            risk.get("ip_address", "N/A"),
            risk.get("risk_score", "N/A"),
            risk.get("risk_level", "N/A")
        ])

    writer.writerow([])

    # --------------------------------------
    # SECURITY EVENT RECORDS
    # --------------------------------------

    writer.writerow(["SECURITY EVENT RECORDS"])
    writer.writerow(["IP Address", "Login Status"])

    for log in latest_logs:

        writer.writerow([
            log.get("ip_address", "N/A"),
            log.get("status", "N/A")
        ])

    # Prepare CSV download
    output.seek(0)

    report_file = io.BytesIO(
        output.getvalue().encode("utf-8-sig")
    )

    output.close()

    return send_file(
        report_file,
        mimetype="text/csv",
        as_attachment=True,
        download_name="CyberSage_Security_Report.csv"
    )


# ==========================================
# ANALYZE UPLOADED SECURITY LOGS
# ==========================================

@app.route("/analyze", methods=["POST"])
def analyze():

    global latest_logs
    global latest_alerts
    global latest_investigation_report
    global latest_risk_reports

    global latest_successful_logins
    global latest_failed_logins
    global latest_success_percentage
    global latest_failed_percentage

    file = request.files.get("file")

    # --------------------------------------
    # VALIDATE UPLOAD
    # --------------------------------------

    if not file or file.filename == "":

        return render_template(
            "upload.html",
            error="Please upload a CSV file."
        )

    if not file.filename.lower().endswith(".csv"):

        return render_template(
            "upload.html",
            error="Only CSV files are allowed."
        )

    try:

        # ----------------------------------
        # READ CSV
        # ----------------------------------

        content = file.read().decode("utf-8-sig")

        csv_file = io.StringIO(content)
        reader = csv.DictReader(csv_file)

        required_columns = {"ip_address", "status"}

        if not reader.fieldnames:

            return render_template(
                "upload.html",
                error="CSV file is empty or invalid."
            )

        # Normalize column names
        reader.fieldnames = [
            column.strip() if column else ""
            for column in reader.fieldnames
        ]

        if not required_columns.issubset(set(reader.fieldnames)):

            return render_template(
                "upload.html",
                error="CSV must contain ip_address and status columns."
            )

        # ----------------------------------
        # VALIDATE AND PROCESS LOG RECORDS
        # ----------------------------------

        logs = []
        invalid_ip_count = 0
        invalid_status_count = 0

        for row in reader:

            if not row:
                continue

            ip = (row.get("ip_address") or "").strip()
            status = (row.get("status") or "").strip().lower()

            # Validate IP address
            try:
                ipaddress.ip_address(ip)
                valid_ip = True

            except ValueError:
                valid_ip = False
                invalid_ip_count += 1

            # Validate login status
            valid_status = status in ["success", "failed"]

            if not valid_status:
                invalid_status_count += 1

            # Keep only valid records
            if valid_ip and valid_status:

                logs.append({
                    "ip_address": ip,
                    "status": status
                })

        if not logs:

            return render_template(
                "upload.html",
                error="No valid security log records were found. Check your IP addresses and login statuses."
            )

        # ----------------------------------
        # DETECT SUSPICIOUS LOGIN ACTIVITY
        # ----------------------------------

        alerts = detect_suspicious_logins(logs)

        # ----------------------------------
        # ANALYZE IP ALERTS
        # ----------------------------------

        investigation_report = analyze_ip_alerts(alerts)

        # ----------------------------------
        # CALCULATE IP RISK SCORES
        # ----------------------------------

        risk_reports = calculate_all_ip_risks(
            logs,
            alerts
        )

        # ----------------------------------
        # SYNCHRONIZE INVESTIGATION REPORT
        # WITH RISK ASSESSMENT
        # ----------------------------------

        for investigation_item in investigation_report:

            matching_risk = next(
                (
                    report for report in risk_reports
                    if report.get("ip_address")
                    == investigation_item.get("ip_address")
                ),
                None
            )

            if matching_risk:

                investigation_item["risk_level"] = (
                    matching_risk.get("risk_level", "Low")
                )

                level = investigation_item["risk_level"]

                if level == "Critical":

                    investigation_item["recommendation"] = (
                        "Immediately investigate this IP and review associated login activity."
                    )

                elif level == "High":

                    investigation_item["recommendation"] = (
                        "Investigate repeated failed login attempts and verify suspicious activity."
                    )

                elif level == "Medium":

                    investigation_item["recommendation"] = (
                        "Monitor this IP and review unusual login activity."
                    )

                else:

                    investigation_item["recommendation"] = (
                        "Continue monitoring this IP for unusual login activity."
                    )

        # ----------------------------------
        # STORE LATEST ANALYSIS
        # ----------------------------------

        latest_logs = logs
        latest_alerts = alerts
        latest_investigation_report = investigation_report
        latest_risk_reports = risk_reports

        # ----------------------------------
        # CALCULATE DASHBOARD METRICS
        # ----------------------------------

        total_events = len(logs)
        total_alerts = len(alerts)

        critical_alerts = sum(
            1 for alert in alerts
            if alert.get("severity") == "Critical"
        )

        high_alerts = sum(
            1 for alert in alerts
            if alert.get("severity") == "High"
        )

        medium_alerts = sum(
            1 for alert in alerts
            if alert.get("severity") == "Medium"
        )

        low_alerts = sum(
            1 for alert in alerts
            if alert.get("severity") == "Low"
        )

        severity_counts = {
            "Critical": critical_alerts,
            "High": high_alerts,
            "Medium": medium_alerts,
            "Low": low_alerts
        }

        # ----------------------------------
        # LOGIN ANALYTICS
        # ----------------------------------

        successful_logins = sum(
            1 for log in logs
            if log.get("status") == "success"
        )

        failed_logins = sum(
            1 for log in logs
            if log.get("status") == "failed"
        )

        success_percentage = round(
            (successful_logins / total_events) * 100,
            2
        ) if total_events > 0 else 0

        failed_percentage = round(
            (failed_logins / total_events) * 100,
            2
        ) if total_events > 0 else 0

        # Store login analytics
        latest_successful_logins = successful_logins
        latest_failed_logins = failed_logins
        latest_success_percentage = success_percentage
        latest_failed_percentage = failed_percentage

        # ----------------------------------
        # RENDER DASHBOARD
        # ----------------------------------

        return render_template(
            "dashboard.html",

            total_events=total_events,
            total_alerts=total_alerts,
            critical_alerts=critical_alerts,
            suspicious_ips=len(investigation_report),

            severity_counts=severity_counts,
            high_alerts=high_alerts,
            medium_alerts=medium_alerts,
            low_alerts=low_alerts,

            alerts=alerts,
            investigation_report=investigation_report,
            security_logs=logs,
            risk_reports=risk_reports,

            successful_logins=successful_logins,
            failed_logins=failed_logins,
            success_percentage=success_percentage,
            failed_percentage=failed_percentage,

            success="Security log analysis completed successfully."
        )

    except UnicodeDecodeError:

        return render_template(
            "upload.html",
            error="Unable to read the file. Please upload a valid UTF-8 CSV file."
        )

    except Exception as e:

        return render_template(
            "upload.html",
            error=f"Error processing file: {str(e)}"
        )


# ==========================================
# RUN FLASK APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(debug=True)
