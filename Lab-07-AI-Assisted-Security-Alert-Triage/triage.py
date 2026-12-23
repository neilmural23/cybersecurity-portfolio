"""Classify synthetic security alerts using explicit rules.

This script does not use AI or perform incident-response actions.
All recommendations require human review.
"""

import csv
from pathlib import Path

BASE = Path(__file__).resolve().parent
INPUT = BASE / "data" / "alerts.csv"
OUTPUT = BASE / "outputs" / "triage_results.csv"

REQUIRED = {
    "alert_id", "alert_type", "user_interaction",
    "failed_attempts", "successful_sign_in",
    "user_recognises_activity", "details",
}


def classify(alert):
    """Return priority, reason and proposed action."""
    if alert["alert_type"] == "phishing":
        interaction = alert["user_interaction"]

        if interaction == "credentials_submitted":
            return (
                "High",
                "Credentials submitted; potential account compromise.",
                "Escalate immediately. Verify identity before sensitive "
                "account changes; assess session revocation, password "
                "reset and sign-in investigation."
            )

        if interaction == "none":
            return (
                "Medium",
                "Suspicious email reported without reported interaction.",
                "Review the email through the approved reporting process "
                "and confirm whether any interaction occurred."
            )

        return (
            "Medium",
            "Interaction unknown; priority is provisional.",
            "Clarify whether links or attachments were opened or "
            "credentials submitted. Escalate if exposure is identified."
        )

    failures = int(alert["failed_attempts"])
    success = alert["successful_sign_in"]
    recognised = alert["user_recognises_activity"]

    if success == "yes" and recognised == "no":
        return (
            "High",
            "Successful sign-in denied by user; suspected compromise.",
            "Escalate immediately. Investigate the sign-in and assess "
            "containment through approved procedures."
        )

    if success == "yes" and recognised == "yes":
        return (
            "Low",
            "User recognises the activity; no other concern supplied.",
            "Validate the confirmation and supporting logs before "
            "considering closure. Do not close automatically."
        )

    if success == "yes":
        return (
            "Medium",
            "Successful sign-in requires clarification.",
            "Confirm activity with the user and investigate device, "
            "location and VPN context. Escalate if unauthorised."
        )

    if failures >= 10:
        return (
            "Medium",
            "Repeated failures; supplied evidence shows no success.",
            "Investigate source, timing and affected accounts. Check "
            "for successful access elsewhere and reassess priority."
        )

    return (
        "Medium",
        "Insufficient evidence; priority is provisional.",
        "Obtain additional sign-in evidence and user confirmation."
    )


def main():
    with INPUT.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)

        if not REQUIRED.issubset(set(reader.fieldnames or [])):
            raise ValueError("Input CSV is missing required columns.")

        alerts = list(reader)

    seen = set()
    results = []

    for alert in alerts:
        alert_id = alert["alert_id"]

        if not alert_id or alert_id in seen:
            raise ValueError("Alert IDs must be present and unique.")
        seen.add(alert_id)

        if alert["alert_type"] not in {"phishing", "sign_in"}:
            raise ValueError(f"{alert_id}: unsupported alert type.")

        if alert["user_interaction"] not in {
            "none", "credentials_submitted", "unknown", "not_applicable"
        }:
            raise ValueError(f"{alert_id}: invalid interaction value.")

        for field in ("successful_sign_in", "user_recognises_activity"):
            if alert[field] not in {"yes", "no", "unknown"}:
                raise ValueError(f"{alert_id}: invalid {field}.")

        if int(alert["failed_attempts"]) < 0:
            raise ValueError(f"{alert_id}: negative failure count.")

        priority, reason, action = classify(alert)

        results.append({
            "alert_id": alert_id,
            "category": alert["alert_type"],
            "rule_priority": priority,
            "reason": reason,
            "recommended_action": action,
            "review_status": "Human review required",
        })

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    columns = [
        "alert_id", "category", "rule_priority", "reason",
        "recommended_action", "review_status",
    ]

    with OUTPUT.open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=columns)
        writer.writeheader()
        writer.writerows(results)

    print(f"Processed {len(results)} alerts.")
    print(f"Results saved to: {OUTPUT}")


if __name__ == "__main__":
    main()