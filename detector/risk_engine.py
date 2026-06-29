def calculate_risk(features):

    score = 0
    reasons = []

    # HTTPS
    if not features["https"]:
        score += 20
        reasons.append("URL does not use HTTPS")

    # IP address
    if features["ip_address"]:
        score += 30
        reasons.append("IP address used instead of a domain")

    # @ symbol
    if features["has_at"]:
        score += 20
        reasons.append("@ symbol found")

    # Long URL
    if features["long_url"]:
        score += 10
        reasons.append("Very long URL")

    # Hyphens
    if features["hyphens"] >= 2:
        score += 10
        reasons.append("Multiple hyphens detected")

    # Suspicious keywords
    if len(features["keywords"]) > 0:
        keyword_score = min(len(features["keywords"]) * 10, 30)
        score += keyword_score
        reasons.append(
            "Suspicious keywords: " + ", ".join(features["keywords"])
        )

    # Maximum score is 100
    score = min(score, 100)

    return score, reasons