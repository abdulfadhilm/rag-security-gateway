import hashlib
import hmac


def calculate_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def verify_hash(content: str, expected_hash: str) -> bool:
    actual_hash = calculate_hash(content)
    return hmac.compare_digest(actual_hash, expected_hash)
