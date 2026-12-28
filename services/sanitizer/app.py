"""Standalone zero-leak PII sanitizer HTTP microservice with runtime profile awareness."""

from __future__ import annotations

import os
import sys
import threading
import time
from collections import Counter
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from cerberus import __version__
from cerberus.audit_log import AuditLogStore, get_audit_store_from_env
from cerberus.sanitizer import sanitize_single_pass
from cerberus.selector import RuntimeSelection, select_runtime_profile
from services._http_guards import SecurityAndBodyLimitMiddleware


class SanitizeRequest(BaseModel):
    text: str
    run_tag: Optional[str] = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,32}$")


def create_sanitizer_app(
    selection: Optional[RuntimeSelection] = None,
    audit_store: Optional[AuditLogStore] = None,
) -> FastAPI:
    active_sel = selection if selection is not None else select_runtime_profile()
    active_audit: Optional[AuditLogStore] = (
        audit_store if audit_store is not None else get_audit_store_from_env()
    )
    enable_docs = os.getenv("CERBERUS_ENABLE_OPENAPI_DOCS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    service = FastAPI(
        title="Kryptopyle Sanitizer Service",
        version=__version__,
        docs_url="/docs" if enable_docs else None,
        redoc_url="/redoc" if enable_docs else None,
        openapi_url="/openapi.json" if enable_docs else None,
    )
    service.add_middleware(
        SecurityAndBodyLimitMiddleware,
        max_body_bytes=(active_sel.max_payload_bytes * 2) + 4096,
    )
    service.state.selection = active_sel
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
                        f"[kryptopyle:sanitizer] audit write failed: {type(exc).__name__}\n"
                    )

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "sanitizer",
            "profile": active_sel.profile.value,
            "default_cipher": active_sel.default_cipher,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/sanitize")
    def sanitize(req: SanitizeRequest) -> Dict[str, Any]:
        t0 = time.perf_counter()
        if not active_sel.is_service_enabled("sanitizer"):
            raise HTTPException(
                status_code=503,
                detail=f"Service 'sanitizer' is disabled under '{active_sel.profile.value}' policy",
            )
        if len(req.text.encode("utf-8")) > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Payload exceeds {active_sel.profile.value} limit ({active_sel.max_payload_bytes} bytes)",
            )
        try:
            res = sanitize_single_pass(req.text, run_tag=req.run_tag)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if res.quarantined:
            _emit_audit(
                service="sanitizer",
                action="QUARANTINE",
                severity="HIGH",
                owasp_llm_id="LLM01:2025",
                mitre_atlas_tactic="AML.TA0005",
                nist_ai_rmf_function="MANAGE",
                reason_code="POLICY_TRAP",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
            raise HTTPException(
                status_code=403, detail="Input quarantined by security policy"
            )
        _emit_audit(
            service="sanitizer",
            action="ALLOW",
            severity="INFO",
            owasp_llm_id="LLM02:2025" if res.vault else "NONE",
            redacted_kind_counts=dict(Counter(res.kinds.values())),
            run_tag=res.run_tag,
            reason_code="SANITIZED" if res.vault else "CLEAN",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )
        return {
            "run_tag": res.run_tag,
            "sanitized_text": res.sanitized_text,
            "token_count": len(res.vault),
            "kinds": res.kinds,
        }

    return service


app = create_sanitizer_app()
