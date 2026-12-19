# RAG Security Gateway

A local service for secure document ingestion and retrieval in multi-tenant AI applications.

## Problem

When an application retrieves information from documents, users should only see content they are allowed to access. Documents may also contain personal information or malicious instructions.

## Approach

RAG Security Gateway checks documents before storing them and controls access when information is retrieved. It separates data by tenant, applies document permissions and verifies retrieved content before building a limited context for an AI application.

## Features

- **Document validation:** Checks document titles, content and input limits.
- **Content inspection:** Detects selected suspicious instructions and quarantines flagged documents.
- **PII redaction:** Detects and redacts email addresses and phone numbers.
- **Tenant isolation:** Keeps documents separated between tenants.
- **Access control:** Supports document ownership and reader permissions.
- **Integrity checks:** Uses SHA-256 hashes to check stored documents and chunks.
- **Full-text search:** Finds matching content using SQLite FTS5.
- **Context building:** Creates a limited context from authorised search results.
- **Audit logging:** Records security events without storing document content.
- **Document management:** Supports permission changes and document deletion.

## Technologies

| Technology | Use |
|---|---|
| Python | Application logic |
| FastAPI | API development |
| SQLite | Data storage |
| SQLite FTS5 | Full-text search |
| Pydantic | Input validation |
| Uvicorn | Running the API |

## API Preview

![API documentation](screenshots/api%20documentation.png)

The API includes interactive documentation through Swagger UI.

## Getting Started

### Requirements

- Python 3.13
- Git
- pip

### Installation

Clone the repository:

```bash
git clone https://github.com/abdulfadhilm/rag-security-gateway.git
cd rag-security-gateway
```

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the dependencies:

```powershell
python -m pip install -r requirements.txt
```

### Start the Application

```powershell
python -m uvicorn app.main:app --reload
```

Open Swagger UI:

http://127.0.0.1:8000/docs

The API runs locally at:

http://127.0.0.1:8000

## Demo Access

The project includes four predefined identities for testing tenant access and permissions.

| Identity | Tenant | Role |
|---|---|---|
| `alpha_owner` | Alpha | Owner |
| `alpha_reader` | Alpha | Reader |
| `beta_owner` | Beta | Owner |
| `beta_reader` | Beta | Reader |

Send the selected identity in the `X-Demo-Principal` request header.

These identities are for local demonstration. They are not a production authentication system.

## Limitations

- Search is based on keyword matching, not semantic or vector search.
- Suspicious-content detection uses a limited set of patterns.
- PII detection covers selected email and phone-number formats.
- The project prepares retrieval context but does not connect to an LLM.
- SHA-256 checks cannot protect against an attacker who can change both the stored document and its hash.
- SQLite is used for local storage; distributed deployment is not included.

## Documentation

- [API Reference](docs/api.md)
- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat%20model.md)

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
