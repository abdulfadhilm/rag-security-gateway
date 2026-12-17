import unicodedata
import uuid
from datetime import UTC, datetime

from app.chunking import split_into_chunks
from app.config import MAX_DOCUMENT_SIZE, MAX_TITLE_LENGTH
from app.database import connect
from app.injection import inspect_document
from app.integrity import calculate_hash
from app.pii import detect_and_redact


def normalize_content(content: str) -> str:
    content = unicodedata.normalize("NFKC", content)
    content = content.replace("\r\n", "\n").replace("\r", "\n")
    return content.strip()


def validate_document(title: str, content: str) -> tuple[str, str]:
    normalized_title = unicodedata.normalize("NFKC", title).strip()
    normalized_content = normalize_content(content)

    if not normalized_title:
        raise ValueError("Document title is required.")

    if len(normalized_title) > MAX_TITLE_LENGTH:
        raise ValueError("Document title exceeds the allowed length.")

    if not normalized_content:
        raise ValueError("Document content is required.")

    if len(normalized_content) > MAX_DOCUMENT_SIZE:
        raise ValueError("Document exceeds the maximum allowed size.")

    if any(
        unicodedata.category(char) == "Cc" and char not in "\n\t"
        for char in normalized_content
    ):
        raise ValueError("Document contains unsupported control characters.")

    return normalized_title, normalized_content


def ingest_document(
    principal: dict,
    title: str,
    content: str,
    source: str | None = None,
    db_path: str | None = None,
) -> dict:
    if not isinstance(principal, dict):
        raise ValueError("A valid resolved principal is required.")

    principal_id = principal.get("principal_id")
    tenant_id = principal.get("tenant_id")

    if not isinstance(principal_id, str) or not principal_id:
        raise ValueError("A valid resolved principal is required.")

    if not isinstance(tenant_id, str) or not tenant_id:
        raise ValueError("A valid resolved principal is required.")

    title, original_content = validate_document(title, content)

    if source is not None:
        if not isinstance(source, str):
            raise ValueError("Source metadata must be text.")

        source = source.strip() or None

        if source and len(source) > 250:
            raise ValueError("Source metadata exceeds the allowed length.")

    pii_result = detect_and_redact(original_content)
    stored_content = pii_result["content"]

    inspection = inspect_document(original_content)

    status = "quarantined" if inspection["suspicious"] else "active"
    chunks = [] if status == "quarantined" else split_into_chunks(stored_content)

    document_id = str(uuid.uuid4())
    timestamp = datetime.now(UTC).isoformat()
    content_hash = calculate_hash(stored_content)
    request_id = str(uuid.uuid4())

    with connect(db_path) as connection:
        registered = connection.execute(
            """
            SELECT principal_id, tenant_id
            FROM principals
            WHERE principal_id = ?
              AND tenant_id = ?
            """,
            (principal_id, tenant_id),
        ).fetchone()

        if registered is None:
            raise ValueError("Principal could not be resolved.")

        connection.execute(
            """
            INSERT INTO documents (
                document_id,
                tenant_id,
                owner_id,
                title,
                content,
                source,
                content_hash,
                status,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                document_id,
                tenant_id,
                principal_id,
                title,
                stored_content,
                source,
                content_hash,
                status,
                timestamp,
            ),
        )

        for index, chunk_content in enumerate(chunks):
            chunk_id = str(uuid.uuid4())

            connection.execute(
                """
                INSERT INTO chunks (
                    chunk_id,
                    document_id,
                    tenant_id,
                    owner_id,
                    chunk_index,
                    content
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    chunk_id,
                    document_id,
                    tenant_id,
                    principal_id,
                    index,
                    chunk_content,
                ),
            )

            connection.execute(
                """
                INSERT INTO chunks_fts (
                    chunk_id,
                    document_id,
                    tenant_id,
                    content
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    chunk_id,
                    document_id,
                    tenant_id,
                    chunk_content,
                ),
            )

        if pii_result["detected"]:
            connection.execute(
                """
                INSERT INTO audit_events (
                    request_id,
                    timestamp,
                    principal_id,
                    tenant_id,
                    document_id,
                    event,
                    decision,
                    reason_code
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    timestamp,
                    principal_id,
                    tenant_id,
                    document_id,
                    "PII_DETECTED",
                    "REDACTED",
                    "PII_" + "_".join(pii_result["categories"]),
                ),
            )

        if status == "quarantined":
            connection.execute(
                """
                INSERT INTO audit_events (
                    request_id,
                    timestamp,
                    principal_id,
                    tenant_id,
                    document_id,
                    event,
                    decision,
                    reason_code
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    timestamp,
                    principal_id,
                    tenant_id,
                    document_id,
                    "DOCUMENT_QUARANTINED",
                    "DENY",
                    ",".join(inspection["reason_codes"]),
                ),
            )

        else:
            connection.execute(
                """
                INSERT INTO audit_events (
                    request_id,
                    timestamp,
                    principal_id,
                    tenant_id,
                    document_id,
                    event,
                    decision,
                    reason_code
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    timestamp,
                    principal_id,
                    tenant_id,
                    document_id,
                    "DOCUMENT_INGESTED",
                    "ALLOW",
                    "DOCUMENT_ACCEPTED",
                ),
            )

    return {
        "document_id": document_id,
        "title": title,
        "tenant_id": tenant_id,
        "owner_id": principal_id,
        "status": status,
        "chunk_count": len(chunks),
        "content_hash": content_hash,
        "reason_codes": inspection["reason_codes"],
        "pii_detected": pii_result["detected"],
        "pii_categories": pii_result["categories"],
        "created_at": timestamp,
    }
