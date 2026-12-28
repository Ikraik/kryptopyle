"""Standalone sliding-window request & token-budget limiter microservice (OWASP LLM10)."""

from __future__ import annotations

import os
import sys
import threading
import time
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from cerberus import __version__
from cerberus.audit_log import AuditLogStore, get_audit_store_from_env
from cerberus.rate_budget import SlidingWindowRateBudget
from cerberus.selector import RuntimeSelection, select_runtime_profile
from services._http_guards import SecurityAndBodyLimitMiddleware


class CheckBudgetRequest(BaseModel):
    principal_id: str = Field(min_length=1, max_length=128)
    prompt_text: str
    requested_max_tokens: int = Field(default=256, ge=1, le=4096)


def create_rate_budget_app(
    selection: Optional[RuntimeSelection] = None,
    limiter: Optional[SlidingWindowRateBudget] = None,
    audit_store: Optional[AuditLogStore] = None,
) -> FastAPI:
    active_sel = selection if selection is not None else select_runtime_profile()
    active_audit: Optional[AuditLogStore] = (
        audit_store if audit_store is not None else get_audit_store_from_env()
    )
    active_limiter = (
        limiter if limiter is not None else SlidingWindowRateBudget()
    )

    enable_docs = os.getenv("CERBERUS_ENABLE_OPENAPI_DOCS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    service = FastAPI(
        title="Kryptopyle Rate & Token Budget Service",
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
    service.state.limiter = active_limiter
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
                        f"[kryptopyle:rate_budget] audit write failed: {type(exc).__name__}\n"
                    )

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "rate_budget",
            "profile": active_sel.profile.value,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/check-budget")
    def check_budget(req: CheckBudgetRequest) -> Dict[str, object]:
        t0 = time.perf_counter()
        if len(req.prompt_text.encode("utf-8")) > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Prompt exceeds {active_sel.profile.value} limit "
                    f"({active_sel.max_payload_bytes} bytes)"
                ),
            )
        try:
            decision = active_limiter.check_and_consume(
                principal_id=req.principal_id,
                prompt_text=req.prompt_text,
                requested_max_tokens=req.requested_max_tokens,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not decision.allowed:
            _emit_audit(
                service="rate_budget",
                action="RATE_LIMIT",
                severity="MEDIUM",
                owasp_llm_id="LLM10:2025",
                mitre_atlas_tactic="AML.TA0011",
                principal_id=req.principal_id,
                reason_code="RATE_OR_TOKEN_LIMIT",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
            raise HTTPException(
                status_code=429,
                detail=decision.to_dict(),
                headers={"Retry-After": str(active_limiter.window_seconds)},
            )
        _emit_audit(
            service="rate_budget",
            action="ALLOW",
            severity="INFO",
            principal_id=req.principal_id,
            reason_code="BUDGET_OK",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )
        return decision.to_dict()

    return service


app = create_rate_budget_app()
