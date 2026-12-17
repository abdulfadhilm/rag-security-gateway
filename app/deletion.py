import uuid

from app.database import connect
from app.retrieval import _record_audit


def delete_document(
    principal: dict,
    document_id: str,
    db_path: str | None = None,
) -> dict:
    if not isinstance(principal, dict):
        raise ValueError("A valid resolved principal is required.")

    principal_id = principal.get("principal_id")

    if not isinstance(principal_id, str) or not principal_id:
        raise ValueError("A valid resolved principal is required.")

    if not isinstance(document_id, str) or not document_id.strip():
        raise ValueError("A valid document ID is required.")

    request_id = str(uuid.uuid4())

    with connect(db_path) as connection:
        identity = connection.execute(
            """
            SELECT principal_id, tenant_id
            FROM principals
            WHERE principal_id = ?
            """,
            (principal_id,),
        ).fetchone()

        if identity is None:
            raise ValueError("Principal could not be resolved.")

        tenant_id = identity["tenant_id"]

        document = connection.execute(
            """
            SELECT document_id
            FROM documents
            WHERE document_id = ?
              AND tenant_id = ?
              AND owner_id = ?
            """,
            (
                document_id,
                tenant_id,
                principal_id,
            ),
        ).fetchone()

        if document is None:
            raise ValueError("Document not found or access denied.")

        connection.execute(
            """
            DELETE FROM chunks_fts
            WHERE document_id = ?
            """,
            (document_id,),
        )

        connection.execute(
            """
            DELETE FROM documents
            WHERE document_id = ?
              AND tenant_id = ?
              AND owner_id = ?
            """,
            (
                document_id,
                tenant_id,
                principal_id,
            ),
        )

        _record_audit(
            connection,
            request_id,
            principal_id,
            tenant_id,
            document_id,
            "DOCUMENT_DELETED",
            "ALLOW",
            "DOCUMENT_AND_INDEX_REMOVED",
        )

    return {
        "document_id": document_id,
        "status": "deleted",
        "request_id": request_id,
    }
