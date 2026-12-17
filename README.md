# RAG Security Gateway

A security-focused document ingestion and retrieval API built to demonstrate practical controls for multi-tenant Retrieval-Augmented Generation (RAG) systems.

The project focuses on protecting documents and retrieved context through tenant isolation, document permissions, content inspection, PII redaction, integrity verification and privacy-conscious audit logging.

## What it does

- Validates and normalizes incoming document content.
- Detects selected suspicious instruction patterns and quarantines matching documents.
- Detects and redacts email addresses and phone numbers before storage.
- Splits accepted documents into overlapping text chunks.
- Indexes chunks using SQLite FTS5 for lexical retrieval.
- Enforces tenant boundaries and document-level permissions during retrieval.
- Verifies stored document hashes and checks chunk/index consistency.
- Builds bounded context with explicit untrusted-content boundaries.
- Records security-relevant audit events without storing raw queries or document content.
- Deletes documents, chunks, search-index entries and permissions while preserving audit history.

## Architecture

```text
Client
  |
  | X-Demo-Principal
  v
FastAPI
  |
  +--> Demo identity resolution
  |
  +--> Document ingestion
  |      |
  |      +--> Validation and normalization
  |      +--> Suspicious-content inspection
  |      +--> PII detection and redaction
  |      +--> Chunking
  |      +--> SQLite document storage
  |      +--> SQLite FTS5 indexing
  |
  +--> Permission management
  |
  +--> Secure retrieval
  |      |
  |      +--> Tenant and permission filters
  |      +--> Document and chunk integrity checks
  |      +--> Retrieval audit events
  |      +--> Bounded context construction
  |
  +--> Document deletion
  |
  v
SQLite
```

## API documentation

The interactive API reference is available through Swagger UI when the application is running.

![API documentation](screenshots/api%20documentation.png)

## Technology

- Python 3.13
- FastAPI
- Pydantic
- SQLite
- SQLite FTS5
- pytest
- HTTPX
- Ruff

No external LLM, embedding service or paid API is required.

## Project structure

```text
RAG Security Gateway/
|
+-- app/
|   +-- __init__.py
|   +-- catalog.py
|   +-- chunking.py
|   +-- config.py
|   +-- context_builder.py
|   +-- database.py
|   +-- deletion.py
|   +-- identity.py
|   +-- ingestion.py
|   +-- injection.py
|   +-- integrity.py
|   +-- main.py
|   +-- permissions.py
|   +-- pii.py
|   +-- retrieval.py
|   +-- schemas.py
|
+-- data/
|
+-- docs/
|   +-- architecture.md
|   +-- threat model.md
|   +-- security decisions.md
|   +-- api.md
|
+-- screenshots/
|
+-- tests/
|   +-- conftest.py
|   +-- test_api.py
|   +-- test_security.py
|
+-- .github/
|   +-- workflows/
|       +-- ci.yml
|
+-- .gitignore
+-- LICENSE
+-- README.md
+-- pyproject.toml
+-- requirements.txt
+-- requirements-dev.txt
```

## Requirements

- Python 3.13
- pip
- Git

SQLite must include FTS5 support. The standard Python SQLite build used by the project has been verified with FTS5.

## Setup on Windows

Open PowerShell in the project directory.

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install development dependencies:

```powershell
python -m pip install -r requirements-dev.txt
```

## Run the API

```powershell
uvicorn app.main:app --reload
```

The API is available at:

- http://127.0.0.1:8000
- http://127.0.0.1:8000/docs
- http://127.0.0.1:8000/openapi.json

The health endpoint is:

```text
GET /health
```

## Demo identities

The application seeds four demo principals:

| Principal | Tenant | Role in demo |
|---|---|---|
| `alpha_owner` | alpha | Document owner |
| `alpha_reader` | alpha | Reader |
| `beta_owner` | beta | Document owner |
| `beta_reader` | beta | Reader |

Send the identity in the `X-Demo-Principal` HTTP header.

Example:

```powershell
$headers = @{
    "X-Demo-Principal" = "alpha_owner"
}
```

These identities are for local demonstration and testing only. They are not production authentication.

## Example API usage

Create a document:

```powershell
$body = @{
    title = "Security Policy"
    content = "Access to confidential systems requires authorization."
    source = "internal policy"
} | ConvertTo-Json

Invoke-RestMethod `
    -Method Post `
    -Uri "http://127.0.0.1:8000/documents" `
    -Headers $headers `
    -ContentType "application/json" `
    -Body $body
```

List authorized documents:

```powershell
Invoke-RestMethod `
    -Uri "http://127.0.0.1:8000/documents" `
    -Headers $headers
```

Retrieve matching content:

```powershell
Invoke-RestMethod `
    -Uri "http://127.0.0.1:8000/retrieve?query=authorization&limit=5" `
    -Headers $headers
```

The API also provides permission management, document deletion and tenant-scoped audit listing. See [API documentation](docs/api.md).

## Security controls

| Area | Implementation |
|---|---|
| Identity | Database-resolved demo principal |
| Tenant isolation | Tenant-scoped SQL filters |
| Document access | Owner and explicit permission checks |
| Suspicious documents | Rule-based inspection and quarantine |
| PII | Email and phone detection and redaction |
| Integrity | SHA-256 document hash and chunk/index consistency checks |
| Retrieval | SQLite FTS5 with parameterized SQL |
| Context | Explicit untrusted-content boundaries and size limits |
| Deletion | Removal of document, chunks, FTS entries and permissions |
| Audit | Security event metadata without raw document content |

## Tests and quality checks

Run the test suite:

```powershell
python -m pytest -q
```

Run lint:

```powershell
ruff check app tests
```

Check formatting:

```powershell
ruff format --check app tests
```

Compile the application:

```powershell
python -m compileall -q app tests
```

Check installed dependencies:

```powershell
python -m pip check
```

## Security limitations

This is an engineering demonstration, not a production-ready RAG security platform.

- Retrieval is lexical SQLite FTS5 search, not vector or semantic search.
- There is no connected LLM. Context construction is deterministic and does not prove model-level prompt-injection resistance.
- Suspicious-content inspection uses a limited set of rules. It cannot detect every malicious document.
- PII detection covers selected email and phone patterns, not every form of personal information.
- Demo principal IDs are not a substitute for production authentication or authorization infrastructure.
- SHA-256 verification compares content with its stored hash. An attacker able to modify both the database content and its hash may bypass this check.
- SQLite is used as a local persistence layer. Distributed deployment, production key management and operational hardening are outside this project's scope.

## Documentation

- [Architecture](docs/architecture.md)
- [Threat model](docs/threat%20model.md)
- [Security decisions](docs/security%20decisions.md)
- [API reference](docs/api.md)

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
