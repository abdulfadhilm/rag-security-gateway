import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATABASE_PATH = Path(
    os.getenv(
        "RAG_DATABASE_PATH",
        str(PROJECT_ROOT / "data" / "rag_security.db"),
    )
)

MAX_DOCUMENT_SIZE = 100_000
MAX_TITLE_LENGTH = 120
MAX_QUERY_LENGTH = 500
DEFAULT_RETRIEVAL_LIMIT = 5
MAX_RETRIEVAL_LIMIT = 10

CHUNK_SIZE = 800
CHUNK_OVERLAP = 100

DEMO_PRINCIPALS = {
    "alpha_owner": {
        "tenant_id": "alpha",
        "display_name": "Alpha Owner",
    },
    "alpha_reader": {
        "tenant_id": "alpha",
        "display_name": "Alpha Reader",
    },
    "beta_owner": {
        "tenant_id": "beta",
        "display_name": "Beta Owner",
    },
    "beta_reader": {
        "tenant_id": "beta",
        "display_name": "Beta Reader",
    },
}
