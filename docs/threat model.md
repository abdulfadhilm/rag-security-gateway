# Threat model

## Scope

This document covers the security boundaries in document ingestion, storage, permissions, retrieval, context construction, audit and deletion.

The application is a local engineering demonstration, not a production security platform.

## Assets

- Tenant documents and their chunks.
- Search index records.
- Principal and tenant associations.
- Document permissions.
- Retrieved content and constructed context.
- Integrity metadata.
- Audit events.

## Trust boundaries

| Boundary | Assumption |
|---|---|
| Client to API | Requests and document content are untrusted |
| API to identity store | Tenant identity must come from the registered principal |
| Ingestion to storage | Content must be inspected before acceptance |
| Retrieval to caller | Results must pass authorization and integrity checks |
| Application to database | SQL values must be parameterized |

## Threats and controls

| Threat | Implemented control | Limitation |
|---|---|---|
| Cross-tenant access | Tenant-scoped queries | Demo identities are not production authentication |
| Unauthorized document access | Owner and explicit permission checks | No external identity provider |
| Forged tenant identity | Tenant is resolved from the principal record | The local database is trusted |
| Suspicious document instructions | Selected patterns trigger quarantine | Rule-based detection is incomplete |
| Email or phone exposure | Supported patterns are redacted before storage | Other PII types may remain |
| Search query manipulation | Query processing and parameterized SQL | Search is lexical |
| Document modification | SHA-256 verification | Content and hash share the same database |
| Chunk or index modification | Stored chunks and index are checked against expected content | Does not protect a fully compromised database |
| Context confusion | Untrusted-content delimiters and size limits | No LLM-level enforcement is implemented |
| Unauthorized deletion | Owner-only deletion | No administrator recovery workflow |
| Audit data exposure | Metadata and reason codes instead of raw content | Metadata alone may not support full forensic analysis |

## Audit events

The application records events for document ingestion, PII detection, quarantine, permission changes, retrieval decisions, integrity violations and deletion.

Audit records avoid raw document bodies, full search queries and detected PII values.

## Out of scope

The current implementation does not protect against:

- Every prompt-injection or document-poisoning technique.
- Host or Python environment compromise.
- An attacker with unrestricted database write access.
- Production credential theft or identity-provider compromise.
- Distributed denial of service.
- Every form of personal data in arbitrary document formats.
- Model-specific attacks, because no LLM is connected.

## Future hardening

Possible extensions include production identity and access tokens, external key management, signed integrity records, stronger document inspection, monitoring and retention controls, backup and recovery, request throttling, LLM-connected security evaluation and independent security testing.
