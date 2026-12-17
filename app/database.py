import sqlite3
from pathlib import Path

from app.config import DATABASE_PATH, DEMO_PRINCIPALS

SCHEMA = """
CREATE TABLE IF NOT EXISTS principals (
    principal_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    display_name TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
    document_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    source TEXT,
    content_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES principals(principal_id)
);

CREATE TABLE IF NOT EXISTS chunks (
    chunk_id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    content TEXT NOT NULL,
    FOREIGN KEY (document_id) REFERENCES documents(document_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_documents_tenant
ON documents(tenant_id);

CREATE INDEX IF NOT EXISTS idx_chunks_document
ON chunks(document_id);

CREATE INDEX IF NOT EXISTS idx_chunks_tenant
ON chunks(tenant_id);

CREATE TABLE IF NOT EXISTS permissions (
    document_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    granted_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (document_id, principal_id),
    FOREIGN KEY (document_id) REFERENCES documents(document_id)
        ON DELETE CASCADE,
    FOREIGN KEY (principal_id) REFERENCES principals(principal_id),
    FOREIGN KEY (granted_by) REFERENCES principals(principal_id)
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    principal_id TEXT,
    tenant_id TEXT,
    document_id TEXT,
    event TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason_code TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp
ON audit_events(timestamp);

CREATE INDEX IF NOT EXISTS idx_audit_principal
ON audit_events(principal_id);

CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    chunk_id UNINDEXED,
    document_id UNINDEXED,
    tenant_id UNINDEXED,
    content,
    tokenize='unicode61'
);
"""


def connect(db_path: str | Path | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else DATABASE_PATH
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database(db_path: str | Path | None = None) -> None:
    with connect(db_path) as connection:
        connection.executescript(SCHEMA)

        for principal_id, details in DEMO_PRINCIPALS.items():
            connection.execute(
                """
                INSERT OR IGNORE INTO principals
                (principal_id, tenant_id, display_name)
                VALUES (?, ?, ?)
                """,
                (
                    principal_id,
                    details["tenant_id"],
                    details["display_name"],
                ),
            )


def get_connection(db_path: str | Path | None = None):
    return connect(db_path)
