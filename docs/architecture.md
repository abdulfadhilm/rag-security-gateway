# Architecture

RAG Security Gateway is a FastAPI application backed by SQLite. It demonstrates document ingestion, access control, retrieval and deletion for multiple tenants.

It does not include an LLM, embedding pipeline or vector database.

## Application flow

```text
HTTP request
    |
    v
FastAPI
    |
    v
Demo identity lookup
    |
    +--> Document ingestion
    |       |
    |       +--> Validation and normalization
    |       +--> Suspicious-content inspection
    |       +--> PII detection and redaction
    |       +--> Chunking
    |       +--> SQLite storage
    |       +--> FTS5 indexing
    |
    +--> Permission management
    |
    +--> Retrieval
    |       |
    |       +--> Tenant and permission checks
    |       +--> Integrity verification
    |       +--> Audit event
    |       +--> Bounded context
    |
    +--> Document listing and deletion
```

## Main modules

| Module | Responsibility |
|---|---|
| `main.py` | FastAPI application and routes |
| `identity.py` | Resolves registered demo principals |
| `ingestion.py` | Validates and stores documents |
| `injection.py` | Checks selected suspicious patterns |
| `pii.py` | Detects and redacts supported PII |
| `chunking.py` | Splits content into overlapping chunks |
| `database.py` | SQLite connections and schema |
| `retrieval.py` | FTS5 search and authorization |
| `permissions.py` | Grants and revokes document access |
| `integrity.py` | SHA-256 verification |
| `context_builder.py` | Builds bounded untrusted context |
| `catalog.py` | Lists documents and audit events |
| `deletion.py` | Removes documents and related records |
| `schemas.py` | Request and response models |
| `config.py` | Application limits and settings |

## Ingestion

1. Resolve the demo principal.
2. Validate and normalize document fields.
3. Inspect the original content for configured suspicious patterns.
4. Detect and redact supported email and phone values.
5. Quarantine matching suspicious documents.
6. Split accepted content into overlapping chunks.
7. Calculate the document SHA-256 hash.
8. Store the document, chunks and FTS5 entries.
9. Record relevant audit events.

Quarantined documents are not indexed for retrieval.

The configured chunk size is 800 characters with 100 characters of overlap.

## Retrieval

1. Resolve the principal from the database.
2. Derive the tenant from the registered identity.
3. Validate the query and result limit.
4. Search the SQLite FTS5 index.
5. Apply tenant, document status and permission checks.
6. Verify document and chunk/index consistency.
7. Record the retrieval decision.
8. Return authorized results and bounded context.

Authorization is applied in the retrieval query. It is not based only on filtering results after search.

## Data model

| Table | Purpose |
|---|---|
| `principals` | Demo identities and tenant associations |
| `documents` | Document content and metadata |
| `chunks` | Document chunks |
| `chunks_fts` | SQLite FTS5 search index |
| `permissions` | Document-level access grants |
| `audit_events` | Security event metadata |

The FTS5 table stores searchable chunk content and unindexed identifiers used to associate results with their records.

## Storage and transactions

SQLite is the local persistence layer. Document, chunk, index and related audit writes use database transactions. Foreign-key enforcement is enabled on database connections.

The default database path is `data/rag_security.db`. It can be changed with the `RAG_DATABASE_PATH` environment variable.

## Deployment scope

The application is designed for local development and demonstration. It does not provide production identity federation, distributed storage, external key management, an LLM integration or deployment hardening.
