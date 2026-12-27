def calculate_risk(current, previous):
    """Explainable baseline risk scoring using this account's own login history."""
    score = 0
    reasons = []
    if not previous:
        return {"score": 10, "level": "LOW", "action": "MONITOR", "reasons": ["First recorded login; baseline is being established."]}

    def known(field):
        return {str(row[field]).strip().lower() for row in previous if row[field]}

    checks = [
        ("ip_address", 30, "New IP address"),
        ("device", 25, "New device"),
        ("browser", 10, "New browser"),
        ("operating_system", 10, "New operating system"),
        ("city", 15, "New city"),
        ("country", 20, "New country"),
    ]
    for field, weight, label in checks:
        value = str(current.get(field, "")).strip().lower()
        if value and value not in known(field):
            score += weight
            reasons.append(f"{label} detected (+{weight})")

    if int(current.get("success", 1)) == 0:
        score += 20
        reasons.append("Failed login attempt (+20)")

    score = min(score, 100)
    if score <= 30:
        level, action = "LOW", "ALLOW & LOG"
    elif score <= 60:
        level, action = "MEDIUM", "RECOMMEND ADDITIONAL VERIFICATION"
    else:
        level, action = "HIGH", "FLAG FOR SECURITY REVIEW"

    if not reasons:
        reasons.append("Login matches the known profile.")
    return {"score": score, "level": level, "action": action, "reasons": reasons}
