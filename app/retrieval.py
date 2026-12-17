import re
import sqlite3
import uuid
from datetime import UTC, datetime

from app.chunking import split_into_chunks
from app.config import MAX_QUERY_LENGTH, MAX_RETRIEVAL_LIMIT
from app.database import connect
from app.integrity import verify_hash


def _record_audit(
    connection: sqlite3.Connection,
    request_id: str,
    principal_id: str,
    tenant_id: str,
    document_id: str | None,
    event: str,
    decision: str,
    reason_code: str,
) -> None:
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
            datetime.now(UTC).isoformat(),
            principal_id,
            tenant_id,
            document_id,
            event,
            decision,
            reason_code,
        ),
    )


def _prepare_search_query(query: str) -> str:
    if not isinstance(query, str):
        raise ValueError("A valid search query is required.")

    query = query.strip()

    if not query:
        raise ValueError("Search query cannot be empty.")

    if len(query) > MAX_QUERY_LENGTH:
        raise ValueError("Search query exceeds the allowed length.")

    terms = re.findall(r"\w+", query, flags=re.UNICODE)

    if not terms:
        raise ValueError("Search query must contain searchable terms.")

    return " OR ".join(f'"{term}"' for term in terms)


def retrieve_documents(
    principal: dict,
    query: str,
    limit: int = 5,
    db_path: str | None = None,
) -> dict:
    if not isinstance(principal, dict):
        raise ValueError("A valid resolved principal is required.")

    principal_id = principal.get("principal_id")

    if not isinstance(principal_id, str) or not principal_id:
        raise ValueError("A valid resolved principal is required.")

    if not isinstance(limit, int) or isinstance(limit, bool):
        raise ValueError("Retrieval limit must be an integer.")

    if limit < 1 or limit > MAX_RETRIEVAL_LIMIT:
        raise ValueError("Retrieval limit is outside the allowed range.")

    search_expression = _prepare_search_query(query)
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

        rows = connection.execute(
            """
            SELECT
                c.chunk_id,
                c.document_id,
                c.chunk_index,
                c.content AS chunk_content,
                chunks_fts.content AS indexed_content,
                d.title,
                d.source,
                d.content AS document_content,
                d.content_hash,
                d.created_at
            FROM chunks_fts
            JOIN chunks AS c
                ON c.chunk_id = chunks_fts.chunk_id
            JOIN documents AS d
                ON d.document_id = c.document_id
            WHERE chunks_fts MATCH ?
              AND c.tenant_id = ?
              AND d.tenant_id = ?
              AND d.status = 'active'
              AND (
                    c.owner_id = ?
                    OR EXISTS (
                        SELECT 1
                        FROM permissions AS p
                        WHERE p.document_id = c.document_id
                          AND p.principal_id = ?
                    )
              )
            ORDER BY bm25(chunks_fts)
            LIMIT ?
            """,
            (
                search_expression,
                tenant_id,
                tenant_id,
                principal_id,
                principal_id,
                limit,
            ),
        ).fetchall()

        results = []
        integrity_cache = {}

        for row in rows:
            document_id = row["document_id"]

            if document_id not in integrity_cache:
                document_content = row["document_content"]
                expected_hash = row["content_hash"]

                document_valid = verify_hash(
                    document_content,
                    expected_hash,
                )

                expected_chunks = (
                    split_into_chunks(document_content) if document_valid else []
                )

                integrity_cache[document_id] = {
                    "valid": document_valid,
                    "chunks": expected_chunks,
                }

                if not document_valid:
                    _record_audit(
                        connection,
                        request_id,
                        principal_id,
                        tenant_id,
                        document_id,
                        "INTEGRITY_VIOLATION",
                        "DENY",
                        "DOCUMENT_HASH_MISMATCH",
                    )

            integrity = integrity_cache[document_id]

            if not integrity["valid"]:
                continue

            chunk_index = row["chunk_index"]
            expected_chunks = integrity["chunks"]

            chunk_valid = (
                isinstance(chunk_index, int)
                and 0 <= chunk_index < len(expected_chunks)
                and row["chunk_content"] == expected_chunks[chunk_index]
                and row["indexed_content"] == row["chunk_content"]
            )

            if not chunk_valid:
                _record_audit(
                    connection,
                    request_id,
                    principal_id,
                    tenant_id,
                    document_id,
                    "CHUNK_INTEGRITY_VIOLATION",
                    "DENY",
                    "CHUNK_CONTENT_MISMATCH",
                )
                continue

            results.append(
                {
                    "document_id": document_id,
                    "title": row["title"],
                    "chunk_id": row["chunk_id"],
                    "chunk_index": chunk_index,
                    "content": row["chunk_content"],
                    "source": row["source"],
                    "content_hash": row["content_hash"],
                    "created_at": row["created_at"],
                }
            )

        if results:
            _record_audit(
                connection,
                request_id,
                principal_id,
                tenant_id,
                None,
                "RETRIEVAL_ALLOWED",
                "ALLOW",
                "AUTHORIZED_RESULTS_FOUND",
            )
        else:
            _record_audit(
                connection,
                request_id,
                principal_id,
                tenant_id,
                None,
                "RETRIEVAL_DENIED",
                "DENY",
                "NO_AUTHORIZED_RESULTS",
            )

    return {
        "request_id": request_id,
        "principal_id": principal_id,
        "tenant_id": tenant_id,
        "result_count": len(results),
        "results": results,
    }
