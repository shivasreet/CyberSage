
def generate_recommendations(risk_score, risk_level, failed_attempts, successful_attempts):
    """
    Generate security recommendations based on IP risk and login activity.
    """

    recommendations = []

    # ---------------------------------------
    # CRITICAL RISK
    # ---------------------------------------
    if risk_level == "Critical":

        recommendations.append(
            "Immediately investigate this IP address due to its critical risk score."
        )

        recommendations.append(
            "Review the account associated with this IP for unauthorized access."
        )

        recommendations.append(
            "Consider temporarily blocking this IP address if malicious activity is confirmed."
        )

    # ---------------------------------------
    # HIGH RISK
    # ---------------------------------------
    elif risk_level == "High":

        recommendations.append(
            "Investigate the repeated failed login attempts associated with this IP."
        )

        recommendations.append(
            "Verify whether successful logins from this IP were legitimate."
        )

        recommendations.append(
            "Consider applying additional authentication controls."
        )

    # ---------------------------------------
    # MEDIUM RISK
    # ---------------------------------------
    elif risk_level == "Medium":

        recommendations.append(
            "Review this IP's login activity for unusual patterns."
        )

        recommendations.append(
            "Monitor failed login attempts for any increase in frequency."
        )

        recommendations.append(
            "Consider strengthening authentication controls if suspicious behavior continues."
        )

    # ---------------------------------------
    # LOW RISK
    # ---------------------------------------
    else:

        recommendations.append(
            "No significant suspicious activity was identified for this IP in the analyzed logs."
        )

        recommendations.append(
            "Continue monitoring login activity for unusual behavior."
        )

    # ---------------------------------------
    # ADDITIONAL LOGIN BEHAVIOR
    # ---------------------------------------

    if failed_attempts >= 5:

        recommendations.append(
            f"This IP recorded {failed_attempts} failed login attempts. "
            "Review the activity for possible brute-force behavior."
        )

    if failed_attempts >= 3 and successful_attempts > 0:

        recommendations.append(
            "A successful login occurred alongside multiple failed attempts. "
            "Verify that the successful login was authorized."
        )

    if successful_attempts >= 5:

        recommendations.append(
            "This IP has multiple successful login records. "
            "Review whether the login frequency is expected."
        )

    return recommendations
