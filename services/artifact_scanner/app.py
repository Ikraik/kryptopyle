"""Standalone zero-execution model artifact format scanner & AI-BOM microservice (OWASP LLM03)."""

from __future__ import annotations

import base64
import binascii
import os
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from cerberus import __version__
from cerberus.artifact_scanner import ArtifactFormatScanner, ModelArtifactReport
from cerberus.audit_log import AuditLogStore, get_audit_store_from_env
from cerberus.selector import RuntimeSelection, select_runtime_profile
from services._http_guards import SecurityAndBodyLimitMiddleware

_MAX_BOM_ARTIFACTS = 32


class ArtifactScanItem(BaseModel):
    name: str = Field(min_length=1, max_length=256)
    content_b64: str
    expected_sha256: Optional[str] = Field(default=None, max_length=128)


class GenerateBomRequest(BaseModel):
    system_name: str = Field(min_length=1, max_length=128)
    artifacts: List[ArtifactScanItem] = Field(max_length=_MAX_BOM_ARTIFACTS)
    plugins: Dict[str, List[str]] = Field(default_factory=dict)
    license_id: str = Field(default="PolyForm-Noncommercial-1.0.0", max_length=128)


def create_artifact_scanner_app(
    selection: Optional[RuntimeSelection] = None,
    allow_pickle_formats: bool = False,
    audit_store: Optional[AuditLogStore] = None,
) -> FastAPI:
    active_sel = selection if selection is not None else select_runtime_profile()
    active_audit: Optional[AuditLogStore] = (
        audit_store if audit_store is not None else get_audit_store_from_env()
    )
    scanner = ArtifactFormatScanner(allow_pickle_formats=allow_pickle_formats)
    max_b64_len = ((active_sel.max_payload_bytes + 2) // 3) * 4

    enable_docs = os.getenv("CERBERUS_ENABLE_OPENAPI_DOCS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    service = FastAPI(
        title="Kryptopyle Artifact Scanner Service",
        version=__version__,
        docs_url="/docs" if enable_docs else None,
        redoc_url="/redoc" if enable_docs else None,
        openapi_url="/openapi.json" if enable_docs else None,
    )
    service.add_middleware(
        SecurityAndBodyLimitMiddleware,
        max_body_bytes=(max_b64_len * 4) + 16384,
    )
    service.state.selection = active_sel
    service.state.scanner = scanner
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
                        f"[kryptopyle:artifact_scanner] audit write failed: {type(exc).__name__}\n"
                    )

    def _decode_bounded(b64_data: str) -> bytes:
        if len(b64_data) > max_b64_len:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Artifact slice exceeds {active_sel.profile.value} limit "
                    f"({active_sel.max_payload_bytes} bytes)"
                ),
            )
        try:
            raw = base64.b64decode(b64_data.encode("ascii"), validate=True)
        except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
            raise HTTPException(
                status_code=400, detail="Invalid base64 artifact payload"
            ) from exc
        if len(raw) > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Artifact slice exceeds {active_sel.profile.value} limit "
                    f"({active_sel.max_payload_bytes} bytes)"
                ),
            )
        return raw

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "artifact_scanner",
            "profile": active_sel.profile.value,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/scan-artifact")
    def scan_artifact(req: ArtifactScanItem) -> Dict[str, Any]:
        t0 = time.perf_counter()
        raw = _decode_bounded(req.content_b64)
        report = scanner.scan_bytes(
            name=req.name,
            raw_bytes=raw,
            expected_sha256=req.expected_sha256,
        )
        if not report.approved:
            _emit_audit(
                service="artifact_scanner",
                action="SCAN_REJECT",
                severity="HIGH",
                owasp_llm_id="LLM03:2025",
                reason_code="ARTIFACT_REJECTED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        else:
            _emit_audit(
                service="artifact_scanner",
                action="ALLOW",
                severity="INFO",
                owasp_llm_id="NONE",
                reason_code="ARTIFACT_APPROVED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        return report.to_dict()

    @service.post("/generate-bom")
    def generate_bom(req: GenerateBomRequest) -> Dict[str, Any]:
        t0 = time.perf_counter()
        if len(req.plugins) > 64 or any(len(v) > 64 for v in req.plugins.values()):
            raise HTTPException(
                status_code=400,
                detail="plugins map exceeds allowed count limits (max 64 plugins, 64 scopes each)",
            )
        reports: List[ModelArtifactReport] = []
        total_decoded = 0
        agg_limit = active_sel.max_payload_bytes * 4
        for item in req.artifacts:
            raw = _decode_bounded(item.content_b64)
            total_decoded += len(raw)
            if total_decoded > agg_limit:
                raise HTTPException(
                    status_code=413,
                    detail=f"Aggregate BOM artifact bytes exceed limit ({agg_limit} bytes)",
                )
            reports.append(
                scanner.scan_bytes(
                    name=item.name,
                    raw_bytes=raw,
                    expected_sha256=item.expected_sha256,
                )
            )
        bom = scanner.build_ai_bom(
            system_name=req.system_name,
            artifacts=reports,
            plugins=req.plugins,
            license_id=req.license_id,
        )
        approved = bool(bom["approved"])
        _emit_audit(
            service="artifact_scanner",
            action="ALLOW" if approved else "SCAN_REJECT",
            severity="INFO" if approved else "HIGH",
            owasp_llm_id="NONE" if approved else "LLM03:2025",
            nist_ai_rmf_function="MAP",
            reason_code="AI_BOM_GENERATED",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )
        return bom

    return service


app = create_artifact_scanner_app()
