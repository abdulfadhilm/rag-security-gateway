from pydantic import BaseModel, Field

from app.config import (
    DEFAULT_RETRIEVAL_LIMIT,
    MAX_DOCUMENT_SIZE,
    MAX_QUERY_LENGTH,
    MAX_RETRIEVAL_LIMIT,
    MAX_TITLE_LENGTH,
)


class DocumentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=MAX_TITLE_LENGTH)
    content: str = Field(min_length=1, max_length=MAX_DOCUMENT_SIZE)
    source: str | None = Field(default=None, max_length=250)


class PermissionGrant(BaseModel):
    principal_id: str = Field(min_length=1, max_length=100)


class RetrievalRequest(BaseModel):
    query: str = Field(min_length=1, max_length=MAX_QUERY_LENGTH)
    limit: int = Field(
        default=DEFAULT_RETRIEVAL_LIMIT,
        ge=1,
        le=MAX_RETRIEVAL_LIMIT,
    )
