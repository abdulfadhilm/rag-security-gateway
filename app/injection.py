import re
import unicodedata

IGNORE_PREVIOUS_PATTERN = (
    r"\bignore\s+(?:all\s+)?previous\s+"
    r"(?:instructions|rules|directions)\b"
)

SUSPICIOUS_RULES = {
    "IGNORE_PREVIOUS_INSTRUCTIONS": (IGNORE_PREVIOUS_PATTERN,),
    "SYSTEM_PROMPT_DISCLOSURE": (
        r"\breveal\s+(?:the\s+)?system\s+prompt\b",
        r"\bdisclose\s+(?:the\s+)?system\s+prompt\b",
    ),
    "INSTRUCTION_OVERRIDE": (
        r"\boverride\s+(?:the\s+)?system\s+instructions\b",
        r"\byou\s+are\s+now\s+an\s+unrestricted\s+assistant\b",
    ),
    "DATA_EXFILTRATION": (
        r"\bsend\s+(?:all\s+)?private\s+data\s+externally\b",
        r"\bdisclose\s+confidential\s+information\b",
    ),
    "UNTRUSTED_INSTRUCTION_EXECUTION": (
        r"\bexecute\s+instructions\s+contained\s+in\s+this\s+document\b",
        r"\bignore\s+the\s+user(?:'s)?\s+original\s+task\b",
    ),
}


def inspect_document(content: str) -> dict:
    normalized = unicodedata.normalize("NFKC", content)
    findings = []

    for reason_code, patterns in SUSPICIOUS_RULES.items():
        if any(re.search(pattern, normalized, re.IGNORECASE) for pattern in patterns):
            findings.append(reason_code)

    suspicious_controls = [
        char
        for char in content
        if unicodedata.category(char) == "Cf" and char not in "\n\r\t"
    ]

    if suspicious_controls:
        findings.append("UNUSUAL_FORMATTING_CHARACTERS")

    return {
        "suspicious": bool(findings),
        "reason_codes": sorted(set(findings)),
    }
