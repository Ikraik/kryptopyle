"""Standalone post-LLM output sink validator microservice (OWASP LLM05)."""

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
from cerberus.egress_filter import OutputEgressFilter
from cerberus.selector import RuntimeSelection, select_runtime_profile
from services._http_guards import SecurityAndBodyLimitMiddleware


class ValidateOutputRequest(BaseModel):
    output_text: str
    target_sink: str = Field(default="generic", min_length=1, max_length=32)


def create_egress_filter_app(
    selection: Optional[RuntimeSelection] = None,
    block_private_ssrf_ips: bool = True,
    audit_store: Optional[AuditLogStore] = None,
) -> FastAPI:
    active_sel = selection if selection is not None else select_runtime_profile()
    active_audit: Optional[AuditLogStore] = (
        audit_store if audit_store is not None else get_audit_store_from_env()
    )
    egress_filter = OutputEgressFilter(block_private_ssrf_ips=block_private_ssrf_ips)

    enable_docs = os.getenv("CERBERUS_ENABLE_OPENAPI_DOCS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    service = FastAPI(
        title="Kryptopyle Output Egress Filter Service",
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
    service.state.egress_filter = egress_filter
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
                        f"[kryptopyle:egress_filter] audit write failed: {type(exc).__name__}\n"
                    )

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "egress_filter",
            "profile": active_sel.profile.value,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/validate-output")
    def validate_output(req: ValidateOutputRequest) -> Dict[str, object]:
        t0 = time.perf_counter()
        if len(req.output_text.encode("utf-8")) > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Output exceeds {active_sel.profile.value} limit "
                    f"({active_sel.max_payload_bytes} bytes)"
                ),
            )
        try:
            res = egress_filter.validate(
                output_text=req.output_text,
                target_sink=req.target_sink,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not res.safe:
            _emit_audit(
                service="egress_filter",
                action="BLOCK",
                severity="HIGH",
                owasp_llm_id="LLM05:2025",
                mitre_atlas_tactic="AML.TA0005",
                reason_code=f"EGRESS_BLOCKED:{req.target_sink}",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        else:
            _emit_audit(
                service="egress_filter",
                action="ALLOW",
                severity="INFO",
                owasp_llm_id="NONE",
                reason_code=f"EGRESS_OK:{req.target_sink}",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        return res.to_dict()

    return service


app = create_egress_filter_app()
