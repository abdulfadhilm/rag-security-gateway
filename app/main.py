from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query

from app.catalog import list_audit_events, list_documents
from app.config import DATABASE_PATH
from app.context_builder import build_context
from app.database import connect, initialize_database
from app.deletion import delete_document
from app.identity import resolve_principal
from app.ingestion import ingest_document
from app.permissions import grant_permission, revoke_permission
from app.retrieval import retrieve_documents
from app.schemas import DocumentCreate, PermissionGrant


def create_app(db_path: str | Path | None = None) -> FastAPI:
    database = Path(db_path) if db_path else DATABASE_PATH
    initialize_database(database)

    application = FastAPI(
        title="RAG Security Gateway",
        description=(
            "A security-focused document ingestion and retrieval API "
            "with tenant isolation, permissions, integrity checks, "
            "PII redaction and audit logging."
        ),
        version="1.0.0",
    )

    def get_principal(
        x_demo_principal: str | None = Header(
            default=None,
            alias="X-Demo-Principal",
        ),
    ) -> dict:
        if not x_demo_principal:
            raise HTTPException(
                status_code=401,
                detail="X-Demo-Principal header is required.",
            )

        with connect(database) as connection:
            principal = resolve_principal(
                x_demo_principal,
                connection,
            )

        if principal is None:
            raise HTTPException(
                status_code=401,
                detail="Unknown demo principal.",
            )

        return principal

    def handle_value_error(error: ValueError):
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error

    @application.get("/health")
    def health():
        return {
            "status": "healthy",
            "service": "RAG Security Gateway",
        }

    @application.post("/documents", status_code=201)
    def create_document(
        payload: DocumentCreate,
        principal: dict = Depends(get_principal),
    ):
        try:
            return ingest_document(
                principal=principal,
                title=payload.title,
                content=payload.content,
                source=payload.source,
                db_path=str(database),
            )
        except ValueError as error:
            handle_value_error(error)

    @application.get("/documents")
    def get_documents(
        limit: int = Query(default=50, ge=1, le=100),
        principal: dict = Depends(get_principal),
    ):
        try:
            return {
                "documents": list_documents(
                    principal,
                    limit=limit,
                    db_path=str(database),
                )
            }
        except ValueError as error:
            handle_value_error(error)

    @application.get("/retrieve")
    def retrieve(
        query: str = Query(..., min_length=1, max_length=500),
        limit: int = Query(default=5, ge=1, le=10),
        principal: dict = Depends(get_principal),
    ):
        try:
            result = retrieve_documents(
                principal=principal,
                query=query,
                limit=limit,
                db_path=str(database),
            )

            context = build_context(result["results"])

            return {
                **result,
                "context": context,
            }
        except ValueError as error:
            handle_value_error(error)

    @application.post("/documents/{document_id}/permissions")
    def create_permission(
        document_id: str,
        payload: PermissionGrant,
        principal: dict = Depends(get_principal),
    ):
        try:
            return grant_permission(
                principal=principal,
                document_id=document_id,
                target_principal_id=payload.principal_id,
                db_path=str(database),
            )
        except ValueError as error:
            handle_value_error(error)

    @application.delete("/documents/{document_id}/permissions/{principal_id}")
    def delete_permission(
        document_id: str,
        principal_id: str,
        principal: dict = Depends(get_principal),
    ):
        try:
            return revoke_permission(
                principal=principal,
                document_id=document_id,
                target_principal_id=principal_id,
                db_path=str(database),
            )
        except ValueError as error:
            handle_value_error(error)

    @application.delete("/documents/{document_id}")
    def remove_document(
        document_id: str,
        principal: dict = Depends(get_principal),
    ):
        try:
            return delete_document(
                principal=principal,
                document_id=document_id,
                db_path=str(database),
            )
        except ValueError as error:
            handle_value_error(error)

    @application.get("/audit")
    def get_audit_events(
        limit: int = Query(default=100, ge=1, le=200),
        principal: dict = Depends(get_principal),
    ):
        try:
            return {
                "events": list_audit_events(
                    principal,
                    limit=limit,
                    db_path=str(database),
                )
            }
        except ValueError as error:
            handle_value_error(error)

    return application


app = create_app()
