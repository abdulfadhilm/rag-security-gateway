import uuid
from datetime import UTC, datetime

from app.database import connect
from app.retrieval import _record_audit


def _resolve_actor(connection, principal: dict) -> dict:
    if not isinstance(principal, dict):
        raise ValueError("A valid principal is required.")

    principal_id = principal.get("principal_id")

    if not isinstance(principal_id, str) or not principal_id:
        raise ValueError("A valid principal is required.")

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

    return dict(identity)


def grant_permission(
    principal: dict,
    document_id: str,
    target_principal_id: str,
    db_path: str | None = None,
) -> dict:
    if not isinstance(document_id, str) or not document_id.strip():
        raise ValueError("A valid document ID is required.")

    if not isinstance(target_principal_id, str) or not target_principal_id:
        raise ValueError("A valid target principal is required.")

    request_id = str(uuid.uuid4())

    with connect(db_path) as connection:
        actor = _resolve_actor(connection, principal)

        document = connection.execute(
            """
            SELECT document_id, status
            FROM documents
            WHERE document_id = ?
              AND tenant_id = ?
              AND owner_id = ?
            """,
            (
                document_id,
                actor["tenant_id"],
                actor["principal_id"],
            ),
        ).fetchone()

        if document is None:
            raise ValueError("Document not found or access denied.")

        if document["status"] != "active":
            raise ValueError("Only active documents can be shared.")

        target = connection.execute(
            """
            SELECT principal_id, tenant_id
            FROM principals
            WHERE principal_id = ?
            """,
            (target_principal_id,),
        ).fetchone()

        if target is None or target["tenant_id"] != actor["tenant_id"]:
            raise ValueError("Target principal is not in the same tenant.")

        if target_principal_id == actor["principal_id"]:
            raise ValueError("Document owner already has access.")

        cursor = connection.execute(
            """
            INSERT OR IGNORE INTO permissions (
                document_id,
                principal_id,
                granted_by,
                created_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                document_id,
                target_principal_id,
                actor["principal_id"],
                datetime.now(UTC).isoformat(),
            ),
        )

        if cursor.rowcount == 1:
            _record_audit(
                connection,
                request_id,
                actor["principal_id"],
                actor["tenant_id"],
                document_id,
                "PERMISSION_GRANTED",
                "ALLOW",
                "DOCUMENT_ACCESS_GRANTED",
            )

    return {
        "document_id": document_id,
        "principal_id": target_principal_id,
        "status": "granted",
    }


def revoke_permission(
    principal: dict,
    document_id: str,
    target_principal_id: str,
    db_path: str | None = None,
) -> dict:
    if not isinstance(document_id, str) or not document_id.strip():
        raise ValueError("A valid document ID is required.")

    if not isinstance(target_principal_id, str) or not target_principal_id:
        raise ValueError("A valid target principal is required.")

    request_id = str(uuid.uuid4())

    with connect(db_path) as connection:
        actor = _resolve_actor(connection, principal)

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
                actor["tenant_id"],
                actor["principal_id"],
            ),
        ).fetchone()

        if document is None:
            raise ValueError("Document not found or access denied.")

        cursor = connection.execute(
            """
            DELETE FROM permissions
            WHERE document_id = ?
              AND principal_id = ?
            """,
            (document_id, target_principal_id),
        )

        if cursor.rowcount == 0:
            raise ValueError("Permission does not exist.")

        _record_audit(
            connection,
            request_id,
            actor["principal_id"],
            actor["tenant_id"],
            document_id,
            "PERMISSION_REVOKED",
            "ALLOW",
            "DOCUMENT_ACCESS_REVOKED",
        )

    return {
        "document_id": document_id,
        "principal_id": target_principal_id,
        "status": "revoked",
    }
