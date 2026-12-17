import sqlite3


def resolve_principal(
    principal_id: str,
    connection: sqlite3.Connection,
) -> dict | None:
    if not principal_id:
        return None

    row = connection.execute(
        """
        SELECT principal_id, tenant_id, display_name
        FROM principals
        WHERE principal_id = ?
        """,
        (principal_id,),
    ).fetchone()

    if row is None:
        return None

    return dict(row)
