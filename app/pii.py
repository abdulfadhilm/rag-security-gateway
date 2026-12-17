import re

EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

PHONE_PATTERN = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{8,}\d)(?!\w)")


def detect_and_redact(content: str) -> dict:
    categories = []

    redacted = EMAIL_PATTERN.sub(
        "[REDACTED_EMAIL]",
        content,
    )

    if redacted != content:
        categories.append("EMAIL")

    phone_redacted = PHONE_PATTERN.sub(
        "[REDACTED_PHONE]",
        redacted,
    )

    if phone_redacted != redacted:
        categories.append("PHONE")

    return {
        "content": phone_redacted,
        "detected": bool(categories),
        "categories": sorted(set(categories)),
    }
