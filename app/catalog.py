from app.database import connect


def list_documents(
    principal: dict,
    limit: int = 50,
    db_path: str | None = None,
) -> list[dict]:
    if not isinstance(principal, dict):
        raise ValueError("A valid resolved principal is required.")

    principal_id = principal.get("principal_id")

    if not isinstance(principal_id, str) or not principal_id:
        raise ValueError("A valid resolved principal is required.")

    if not isinstance(limit, int) or isinstance(limit, bool):
        raise ValueError("Document limit must be an integer.")

    if limit < 1 or limit > 100:
        raise ValueError("Document limit must be between 1 and 100.")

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

        rows = connection.execute(
            """
            SELECT
                d.document_id,
                d.title,
                d.source,
                d.status,
                d.owner_id,
                d.created_at,
                d.content_hash,
                (
                    SELECT COUNT(*)
                    FROM chunks AS c
                    WHERE c.document_id = d.document_id
                ) AS chunk_count
            FROM documents AS d
            WHERE d.tenant_id = ?
              AND (
                    d.owner_id = ?
                    OR EXISTS (
                        SELECT 1
                        FROM permissions AS p
                        WHERE p.document_id = d.document_id
                          AND p.principal_id = ?
                    )
              )
            ORDER BY d.created_at DESC
            LIMIT ?
            """,
            (
                identity["tenant_id"],
                principal_id,
                principal_id,
                limit,
            ),
        ).fetchall()

    return [dict(row) for row in rows]


def list_audit_events(
    principal: dict,
    limit: int = 100,
    db_path: str | None = None,
) -> list[dict]:
    if not isinstance(principal, dict):
        raise ValueError("A valid resolved principal is required.")

    principal_id = principal.get("principal_id")

    if not isinstance(principal_id, str) or not principal_id:
        raise ValueError("A valid resolved principal is required.")

    if not isinstance(limit, int) or isinstance(limit, bool):
        raise ValueError("Audit limit must be an integer.")

    if limit < 1 or limit > 200:
        raise ValueError("Audit limit must be between 1 and 200.")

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

        rows = connection.execute(
            """
            SELECT
                event_id,
                request_id,
                timestamp,
                principal_id,
                tenant_id,
                document_id,
                event,
                decision,
                reason_code
            FROM audit_events
            WHERE tenant_id = ?
            ORDER BY event_id DESC
            LIMIT ?
            """,
            (
                identity["tenant_id"],
                limit,
            ),
        ).fetchall()

    return [dict(row) for row in rows]
