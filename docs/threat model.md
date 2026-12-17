# Threat model

## 1. Scope

This threat model covers the document ingestion, storage, permission, retrieval, context construction, audit and deletion functions implemented by RAG Security Gateway.

The system is a local engineering demonstration. The controls described here should not be interpreted as a production security certification.

## 2. Assets

- Tenant-owned documents.
- Document chunks and search-index records.
- Principal and tenant associations.
- Document permissions.
- Retrieved content and constructed context.
- Document integrity metadata.
- Security audit events.

## 3. Trust boundaries

### Client to API

Requests are untrusted. The API validates payloads and requires a registered demo principal header.

### API to identity store

The supplied principal identifier is resolved against the database. Tenant identity is derived from the registered record.

### Ingestion to storage

Document content is untrusted. Validation, suspicious-pattern inspection and selected PII redaction occur before accepted content is stored and indexed.

### Retrieval to caller

Retrieved content is treated as untrusted data. Authorization and integrity checks are performed before results are returned.

### Application to database

SQL statements use parameterized values. Tenant and permission restrictions are applied in retrieval queries.

## 4. Threats and mitigations

| Threat | Implemented mitigation | Remaining limitation |
|---|---|---|
| Cross-tenant document access | Tenant-scoped retrieval and listing | Demo identity system is not production authentication |
| Unauthorized reader access | Owner or explicit document permission required | No external identity provider |
| Forged tenant identifier | Services resolve registered identity and tenant from SQLite | Application database itself remains trusted |
| Malicious document instructions | Selected suspicious patterns trigger quarantine | Rule-based detection is incomplete |
| PII stored in documents | Email and phone patterns are redacted before storage | Other PII types may remain |
| FTS query manipulation | Query tokenization and parameterized SQL | Search is lexical, not semantic |
| Document modification | SHA-256 comparison | A database attacker may modify both content and hash |
| Chunk modification | Recomputed expected chunks and content comparison | Does not protect a fully compromised database |
| FTS index mismatch | Indexed content compared with chunk content | Database-level compromise remains in scope |
| Context confusion | Explicit untrusted-content boundaries and size limits | No LLM-level enforcement is implemented |
| Unauthorized deletion | Owner-only deletion | No administrator recovery workflow |
| Audit data leakage | Metadata-only audit records | Operational log retention is not implemented |

## 5. Security events

The application records events for important operations, including:

- Document ingestion.
- PII detection and redaction.
- Document quarantine.
- Permission grants and revocations.
- Allowed and denied retrieval.
- Document and chunk integrity violations.
- Document deletion.

Audit records use identifiers and reason codes rather than raw document bodies, complete queries or detected PII values.

## 6. Out of scope

The current project does not claim protection against:

- Every prompt-injection or document-poisoning technique.
- Compromise of the host operating system or Python environment.
- An attacker with unrestricted direct write access to the SQLite database.
- Production credential theft or identity-provider compromise.
- Distributed denial of service.
- Advanced malware or executable document payloads.
- Model-specific prompt injection, because no LLM is connected.
- Complete PII discovery across arbitrary document formats.

## 7. Future hardening

Potential production extensions include:

- Federated identity and authenticated service tokens.
- External key management and signed integrity manifests.
- Stronger document inspection and content provenance.
- Structured security monitoring and retention controls.
- Backup and recovery procedures.
- Resource quotas and request throttling.
- LLM-connected evaluation of retrieved-context attacks.
- Independent security testing and deployment hardening.
