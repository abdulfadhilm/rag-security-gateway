# Architecture

## 1. Purpose

RAG Security Gateway provides a security-focused API for document ingestion, access control, retrieval and deletion.

It demonstrates security controls around the data lifecycle of a multi-tenant RAG document store. It does not implement an LLM or embedding pipeline.

## 2. System components

### API layer

`app/main.py` creates the FastAPI application and exposes the HTTP endpoints.

The API resolves a demo principal from the `X-Demo-Principal` header. Missing or unknown identities are rejected.

### Identity

`app/identity.py` resolves registered principals from SQLite.

The database stores the principal identifier, tenant identifier and display name.

### Ingestion

`app/ingestion.py` coordinates document validation, normalization, inspection, PII redaction, chunking and persistence.

The ingestion flow:

1. Validate the principal and document fields.
2. Normalize title and content using Unicode normalization.
3. Validate document and source metadata limits.
4. Inspect original content for configured suspicious patterns.
5. Detect and redact supported PII patterns.
6. Quarantine suspicious documents.
7. Generate a document identifier, timestamp and SHA-256 hash.
8. Persist the document and, when accepted, its chunks and FTS5 records.
9. Record security-relevant audit events.

Quarantined documents are not indexed for retrieval.

### Chunking

`app/chunking.py` splits accepted content into overlapping chunks.

The configured chunk size is 800 characters with 100 characters of overlap.

### Search index

SQLite FTS5 provides lexical full-text retrieval.

`app/retrieval.py` converts user queries into a constrained FTS expression and executes parameterized SQL.

This is not semantic or vector retrieval.

### Permissions

`app/permissions.py` implements owner-controlled permission grants and revocations.

The service resolves the actor and target identities from the database and checks tenant boundaries.

### Integrity

`app/integrity.py` calculates and verifies SHA-256 hashes.

Retrieval also compares stored chunk content and FTS-index content with the expected chunks derived from the stored document.

### Context construction

`app/context_builder.py` constructs a bounded context representation from authorized retrieval results.

Retrieved content is explicitly delimited as untrusted content. The builder enforces configured chunk and character limits.

No LLM consumes this context in the current implementation.

### Catalog and audit

`app/catalog.py` lists documents visible to the principal and tenant-scoped audit events.

Audit records contain event metadata and reason codes, not raw document bodies or complete search queries.

### Deletion

`app/deletion.py` removes the document, its chunks, FTS5 records and associated permissions.

The deletion audit event is retained.

## 3. Data model

### principals

Stores the registered demo identities.

Important fields:

- `principal_id`
- `tenant_id`
- `display_name`

### documents

Stores the document record.

Important fields:

- `document_id`
- `tenant_id`
- `owner_id`
- `title`
- `content`
- `source`
- `content_hash`
- `status`
- `created_at`

### chunks

Stores chunk records associated with documents.

Important fields:

- `chunk_id`
- `document_id`
- `tenant_id`
- `owner_id`
- `chunk_index`
- `content`

### chunks_fts

SQLite FTS5 virtual table used for lexical search.

The chunk identifier, document identifier and tenant identifier are stored as unindexed metadata fields.

### permissions

Stores document-level permission grants.

The document and principal pair is unique.

### audit_events

Stores security event metadata, including request ID, timestamp, principal, tenant, document, event, decision and reason code.

## 4. Retrieval authorization flow

1. Resolve the principal from the database.
2. Derive the tenant identifier from the registered identity.
3. Validate the query and result limit.
4. Search the FTS5 index.
5. Restrict results to the resolved tenant.
6. Require document ownership or an explicit permission.
7. Exclude non-active documents.
8. Verify document hash integrity.
9. Verify chunk and indexed-content consistency.
10. Record an allow or deny audit event.
11. Return authorized results and bounded context.

Authorization is enforced in the database query, not merely by filtering results after retrieval.

## 5. Transaction boundaries

Document persistence is performed inside a SQLite connection context manager.

The document, chunks, FTS5 records and related audit events are written within the same database transaction. A transaction failure prevents a partial ingestion from being committed.

Foreign-key enforcement is enabled on database connections.

## 6. Runtime configuration

The database path can be overridden using:

`RAG_DATABASE_PATH`

The default database location is:

`data/rag_security.db`

Other limits, including document size, title length, query length, chunk size and retrieval limit, are defined in `app/config.py`.

## 7. Deployment boundary

The current system is a local, single-process engineering demonstration.

It does not provide distributed storage, production identity federation, a secrets-management service, a vector database or a production LLM integration.
