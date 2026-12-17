# API reference

Base URL: `http://127.0.0.1:8000`

Interactive documentation: `http://127.0.0.1:8000/docs`

## Authentication

All endpoints except `GET /health` require the `X-Demo-Principal` header.

Available local identities:

- `alpha_owner`
- `alpha_reader`
- `beta_owner`
- `beta_reader`

These are test identities, not production credentials.

## Endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/health` | Service health |
| POST | `/documents` | Create a document |
| GET | `/documents` | List visible documents |
| GET | `/retrieve` | Search authorized chunks |
| POST | `/documents/{document_id}/permissions` | Grant document access |
| DELETE | `/documents/{document_id}/permissions/{principal_id}` | Revoke document access |
| DELETE | `/documents/{document_id}` | Delete a document |
| GET | `/audit` | List tenant audit events |

## GET /health

Returns the service status.

Example:

```json
{
  "status": "healthy",
  "service": "RAG Security Gateway"
}
```

## POST /documents

Creates a document for the authenticated demo principal.

Example request:

```json
{
  "title": "Security Policy",
  "content": "Authorized access is required.",
  "source": "internal policy"
}
```

Limits:

- Title: 1 to 120 characters.
- Content: 1 to 100000 characters.
- Source: optional, maximum 250 characters.

Returns HTTP 201 when the request creates a document.

Matching suspicious-content rules may place a document in quarantine. Quarantined documents are not indexed for retrieval. Supported email and phone patterns are redacted before storage.

## GET /documents

Lists documents visible to the caller. Document bodies are not included.

| Parameter | Default | Range |
|---|---:|---:|
| `limit` | 50 | 1 to 100 |

## GET /retrieve

Searches authorized document chunks using SQLite FTS5.

| Parameter | Required | Default | Range |
|---|---|---:|---|
| `query` | Yes | - | 1 to 500 characters |
| `limit` | No | 5 | 1 to 10 |

Results are restricted by tenant, document status, ownership or explicit permission. Document and chunk integrity checks run before results are returned.

The response includes matching results and bounded context. This is lexical search, not vector or semantic search.

## POST /documents/{document_id}/permissions

Grants access to a registered principal in the same tenant.

Example body:

```json
{
  "principal_id": "alpha_reader"
}
```

Only the document owner can grant access.

## DELETE /documents/{document_id}/permissions/{principal_id}

Revokes a principal's access. Only the document owner can perform this operation.

## DELETE /documents/{document_id}

Deletes a document. Only the owner can perform this operation.

Deletion removes the document, chunks, FTS5 entries and associated permissions. The deletion audit event is retained.

## GET /audit

Returns audit events for the caller's tenant.

| Parameter | Default | Range |
|---|---:|---:|
| `limit` | 100 | 1 to 200 |

Audit responses contain event metadata and reason codes, not raw document bodies or full search queries.

## Common HTTP status codes

| Status | Meaning |
|---|---|
| 200 | Successful operation |
| 201 | Document created |
| 400 | Operation rejected |
| 401 | Missing or unknown demo principal |
| 422 | Request validation failed |
| 500 | Unexpected server error |

## PowerShell example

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
