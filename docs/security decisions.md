# Security decisions

This document records the implementation choices and their trade-offs.

## 1. SQLite and FTS5

Decision: use SQLite with FTS5.

Reason:
- No external database service is required.
- The project remains easy to run locally.
- FTS5 provides lexical search suitable for demonstrating authorization at retrieval time.

Trade-off:
- This is not vector search or semantic retrieval.
- SQLite is not a distributed multi-tenant database architecture.

## 2. Demo principal registry

Decision: use registered demo principal identifiers supplied through `X-Demo-Principal`.

Reason:
- It makes tenant and permission scenarios reproducible.
- It avoids introducing an external identity dependency.

Trade-off:
- The header is not a production authentication mechanism.
- The demo identities must not be used as real credentials.

## 3. Tenant identity resolution

Decision: resolve principal and tenant information from the database.

Reason:
- Caller-supplied tenant identifiers must not define authorization scope.
- Service operations use registered identity records.

Trade-off:
- The local principal registry is still a simplified identity model.

## 4. Document permissions

Decision: document owners can grant or revoke access for registered principals in the same tenant.

Reason:
- This demonstrates document-level authorization independently of tenant isolation.

Trade-off:
- There are no group, role hierarchy or external policy-engine integrations.

## 5. Suspicious-content inspection

Decision: inspect normalized document text with a limited set of rule-based patterns and quarantine matches.

Reason:
- The approach is deterministic and testable without an external model.

Trade-off:
- Pattern matching can miss attacks and may flag benign content.
- It is not a comprehensive prompt-injection detector.

## 6. PII handling

Decision: detect selected email and phone patterns and redact them before persistence.

Reason:
- Sensitive values should not be stored or indexed when these supported patterns are detected.

Trade-off:
- The detector does not identify every personal or sensitive data type.
- Redaction is not a substitute for a complete data-loss-prevention system.

## 7. Document integrity

Decision: calculate a SHA-256 hash of stored document content and verify it during retrieval.

Decision: also compare retrieved chunk content and FTS5 content against expected chunk data derived from the stored document.

Reason:
- These checks detect common accidental or isolated modifications.

Trade-off:
- The expected hash is stored in the same SQLite database.
- An attacker able to change both the content and its hash may bypass the document hash check.
- The design is not a signed or externally anchored integrity manifest.

## 8. Context boundaries

Decision: construct bounded context with explicit untrusted-content delimiters.

Reason:
- Downstream consumers should be able to distinguish retrieved material from trusted application instructions.
- Size limits constrain the context output.

Trade-off:
- Delimiters alone do not make malicious text safe.
- There is no connected LLM to evaluate model-level resistance.

## 9. Audit privacy

Decision: store event metadata, identifiers and reason codes rather than raw document content, full queries or PII values.

Reason:
- Security monitoring should not unnecessarily duplicate sensitive content.

Trade-off:
- Metadata-only events provide less detail for forensic reconstruction.

## 10. Deletion

Decision: delete the document, chunks, FTS5 entries and associated permissions, while retaining the deletion audit event.

Reason:
- Removal must cover all application-managed copies used for retrieval and authorization.
- Audit history should preserve evidence that the operation occurred.

Trade-off:
- Backup retention and external storage deletion are outside the current system.

## 11. Local-first dependencies

Decision: avoid paid APIs, external LLM services and heavyweight infrastructure.

Reason:
- The complete project should be reproducible on a modest local development machine.

Trade-off:
- The implementation focuses on deterministic security controls rather than model-based evaluation or large-scale retrieval.
