"""Standalone retrieval-time RAG tenant isolation, RBAC & PII scrub microservice (OWASP LLM08)."""

from __future__ import annotations

import os
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from cerberus import __version__
from cerberus.audit_log import AuditLogStore, get_audit_store_from_env
from cerberus.rag_guard import RagChunkGuard, RetrievalChunk
from cerberus.selector import RuntimeSelection, select_runtime_profile
from services._http_guards import SecurityAndBodyLimitMiddleware


class ChunkItemModel(BaseModel):
    chunk_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(max_length=128)
    allowed_roles: List[str] = Field(default_factory=list, max_length=64)
    text: str
    source_uri: str = Field(default="", max_length=512)


class FilterChunksRequest(BaseModel):
    requesting_tenant_id: str = Field(max_length=128)
    requesting_roles: List[str] = Field(default_factory=list, max_length=64)
    chunks: List[ChunkItemModel] = Field(max_length=128)
    run_tag: Optional[str] = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,32}$")


def create_rag_guard_app(
    selection: Optional[RuntimeSelection] = None,
    allow_unrestricted_chunks: bool = False,
    audit_store: Optional[AuditLogStore] = None,
) -> FastAPI:
    active_sel = selection if selection is not None else select_runtime_profile()
    active_audit: Optional[AuditLogStore] = (
        audit_store if audit_store is not None else get_audit_store_from_env()
    )
    guard = RagChunkGuard(allow_unrestricted_chunks=allow_unrestricted_chunks)

    enable_docs = os.getenv("CERBERUS_ENABLE_OPENAPI_DOCS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    service = FastAPI(
        title="Kryptopyle RAG Chunk Guard Service",
        version=__version__,
        docs_url="/docs" if enable_docs else None,
        redoc_url="/redoc" if enable_docs else None,
        openapi_url="/openapi.json" if enable_docs else None,
    )
    service.add_middleware(
        SecurityAndBodyLimitMiddleware,
        max_body_bytes=(active_sel.max_payload_bytes * 2) + 16384,
    )
    service.state.selection = active_sel
    service.state.guard = guard
    service.state.audit_store = active_audit

    audit_warn_lock = threading.Lock()
    last_audit_warn = [0.0]

    def _emit_audit(**kwargs: Any) -> None:
        if active_audit is None:
            return
        try:
            active_audit.record(**kwargs)
        except Exception as exc:
            now_m = time.monotonic()
            with audit_warn_lock:
                if now_m - last_audit_warn[0] >= 60.0:
                    last_audit_warn[0] = now_m
                    sys.stderr.write(
                        f"[kryptopyle:rag_guard] audit write failed: {type(exc).__name__}\n"
                    )

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "rag_guard",
            "profile": active_sel.profile.value,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/filter-chunks")
    def filter_chunks(req: FilterChunksRequest) -> Dict[str, Any]:
        t0 = time.perf_counter()
        total_bytes = sum(
            len(c.text.encode("utf-8")) + len(c.source_uri.encode("utf-8"))
            for c in req.chunks
        )
        if total_bytes > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Total chunk payload exceeds {active_sel.profile.value} limit "
                    f"({active_sel.max_payload_bytes} bytes)"
                ),
            )
        domain_chunks = [
            RetrievalChunk(
                chunk_id=c.chunk_id,
                tenant_id=c.tenant_id,
                allowed_roles=frozenset(c.allowed_roles),
                text=c.text,
                source_uri=c.source_uri,
            )
            for c in req.chunks
        ]
        try:
            approved, rejected = guard.filter_chunks(
                requesting_tenant_id=req.requesting_tenant_id,
                requesting_roles=req.requesting_roles,
                chunks=domain_chunks,
                run_tag=req.run_tag,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if rejected:
            _emit_audit(
                service="rag_guard",
                action="BLOCK",
                severity="MEDIUM",
                owasp_llm_id="LLM08:2025",
                mitre_atlas_tactic="AML.TA0009",
                principal_id=req.requesting_tenant_id,
                reason_code="RAG_CHUNKS_FILTERED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        else:
            _emit_audit(
                service="rag_guard",
                action="ALLOW",
                severity="INFO",
                principal_id=req.requesting_tenant_id,
                reason_code="RAG_CHUNKS_APPROVED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        return {
            "approved_chunks": approved,
            "rejected_reasons": rejected,
            "approved_count": len(approved),
            "rejected_count": len(rejected),
            "owasp_llm_id": "LLM08:2025" if rejected else "NONE",
        }

    return service


app = create_rag_guard_app()
