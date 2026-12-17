# API reference

Base URL:

`http://127.0.0.1:8000`

Interactive documentation:

`/docs`

## Authentication

All endpoints except `GET /health` require the demo identity header:

`X-Demo-Principal`

Supported seeded identities:

- `alpha_owner`
- `alpha_reader`
- `beta_owner`
- `beta_reader`

These identifiers are for local testing only.

## GET /health

Returns the service health status.

Example response:

```json
{
  "status": "healthy",
  "service": "RAG Security Gateway"
}
```

## POST /documents

Creates a document.

Header: `X-Demo-Principal`

Request body:

```json
{
  "title": "Security Policy",
  "content": "Authorized access is required.",
  "source": "internal policy"
}
```

Constraints:
- Title: 1 to 120 characters.
- Content: 1 to 100000 characters.
- Source: optional, maximum 250 characters.

Returns HTTP 201 on successful creation.

Suspicious documents may be stored with quarantined status and are not indexed for retrieval.

Supported email and phone patterns are redacted before storage.

## GET /documents

Lists documents visible to the authenticated demo principal.

Query parameters:

| Parameter | Default | Limits |
|---|---:|---|
| `limit` | 50 | 1–100 |

Document content is not returned in the listing.

## GET /retrieve

Searches authorized document chunks using SQLite FTS5 lexical search.

Query parameters:

| Parameter | Required | Default | Limits |
|---|---|---:|---|
| `query` | Yes | — | 1–500 characters |
| `limit` | No | 5 | 1–10 |

Authorization checks include tenant scope, document status, ownership or explicit permission.

Document and chunk integrity are checked before results are returned.

The response includes the authorized results and a bounded context representation.

This endpoint does not perform vector or semantic search.

## POST /documents/{document_id}/permissions

Grants a registered principal access to a document.

Request body:

```json
{
  "principal_id": "alpha_reader"
}
```

Only the document owner can grant access. The target must belong to the same tenant.

## DELETE /documents/{document_id}/permissions/{principal_id}

Revokes a principal's permission to access a document.

Only the document owner can revoke access.

## DELETE /documents/{document_id}

Deletes a document.

Only the document owner can perform this operation.

The deletion removes:
- The document record.
- Associated chunks.
- FTS5 index entries.
- Associated permission records.

The deletion audit event is retained.

## GET /audit

Lists audit events scoped to the caller's tenant.

Query parameters:

| Parameter | Default | Limits |
|---|---:|---|
| `limit` | 100 | 1–200 |

Audit responses contain event metadata and reason codes, not raw document bodies or full search queries.

## Error behaviour

| HTTP status | Meaning |
|---|---|
| 200 | Successful read or operation |
| 201 | Document created |
| 400 | Service validation or authorization operation rejected |
| 401 | Missing or unknown demo principal |
| 422 | Request validation failed |
| 500 | Unexpected server-side failure |

Exact response details depend on the endpoint and validation path.

## Local example

```powershell
$headers = @{
    "X-Demo-Principal" = "alpha_owner"
}

$body = @{
    title = "Security Policy"
    content = "Authorized access is required."
    source = "internal policy"
} | ConvertTo-Json

Invoke-RestMethod `
    -Method Post `
    -Uri "http://127.0.0.1:8000/documents" `
    -Headers $headers `
    -ContentType "application/json" `
    -Body $body
```
