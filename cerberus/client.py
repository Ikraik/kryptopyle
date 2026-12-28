"""Unified Ring 1 guard client supporting zero-network local execution and HTTP microservices."""

from __future__ import annotations

import math
import sys
import threading
import time
from collections import Counter
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

from cerberus.egress_filter import OutputEgressFilter
from cerberus.rag_guard import RagChunkGuard, RetrievalChunk
from cerberus.rate_budget import SlidingWindowRateBudget
from cerberus.sanitizer import sanitize_single_pass
from cerberus.selector import select_runtime_profile

if TYPE_CHECKING:
    from cerberus.audit_log import AuditLogStore

_VALID_MODES = frozenset({"local", "http"})
_DEFAULT_SANITIZER_URL = "http://127.0.0.1:8001"
_DEFAULT_EGRESS_FILTER_URL = "http://127.0.0.1:8003"
_DEFAULT_RAG_GUARD_URL = "http://127.0.0.1:8004"
_DEFAULT_RATE_BUDGET_URL = "http://127.0.0.1:8005"


def _validate_service_url(name: str, url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{name} must be a non-empty HTTP(S) URL")
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"{name} must use http:// or https:// with a valid host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{name} must not contain userinfo credentials")
    if parsed.query or parsed.fragment:
        raise ValueError(f"{name} must not contain query strings or fragments")
    return cleaned


def _normalize_roles(roles: Iterable[str]) -> List[str]:
    if isinstance(roles, (str, bytes)):
        raise ValueError("roles must be an iterable of role strings, not a bare string")
    result: List[str] = []
    for item in roles:
        if not isinstance(item, str):
            raise ValueError("Each role must be a string")
        stripped = item.strip()
        if stripped:
            result.append(stripped)
    return result


def _normalize_chunk(chunk: Union[RetrievalChunk, Mapping[str, Any]]) -> RetrievalChunk:
    if isinstance(chunk, RetrievalChunk):
        return chunk
    if not isinstance(chunk, Mapping):
        raise TypeError("Each RAG chunk must be a RetrievalChunk or mapping")
    for req_key in ("chunk_id", "tenant_id", "text"):
        if req_key not in chunk or not isinstance(chunk[req_key], str):
            raise ValueError(f"RAG chunk mapping requires string field '{req_key}'")
    chunk_id = chunk["chunk_id"].strip()
    if not chunk_id:
        raise ValueError("RAG chunk 'chunk_id' must be non-empty")
    raw_roles = chunk.get("allowed_roles", ())
    if isinstance(raw_roles, (str, bytes)):
        raise ValueError("RAG chunk 'allowed_roles' must be an iterable of strings")
    allowed_roles = frozenset(_normalize_roles(raw_roles))
    raw_uri = chunk.get("source_uri", "")
    if not isinstance(raw_uri, str):
        raise ValueError("RAG chunk 'source_uri' must be a string")
    return RetrievalChunk(
        chunk_id=chunk_id,
        tenant_id=chunk["tenant_id"],
        allowed_roles=allowed_roles,
        text=chunk["text"],
        source_uri=raw_uri,
    )


def _elapsed_ms(start: float) -> float:
    return max(0.0, (time.perf_counter() - start) * 1000.0)


class KryptopyleGuardClient:
    """Client orchestrating Ring 1 rate budget, sanitizer, RAG guard, and egress filter checks.

    Supports ``mode="local"`` (in-process, zero network) and ``mode="http"`` (microservice calls
    via ``httpx.Client`` with ``trust_env=False`` and ``follow_redirects=False``). Never calls
    frozen broker routes (``/ingest`` or ``/wrap/{agent_id}``).
    """

    def __init__(
        self,
        *,
        mode: str = "local",
        sanitizer_url: str = _DEFAULT_SANITIZER_URL,
        rag_guard_url: str = _DEFAULT_RAG_GUARD_URL,
        rate_budget_url: str = _DEFAULT_RATE_BUDGET_URL,
        egress_filter_url: str = _DEFAULT_EGRESS_FILTER_URL,
        timeout_seconds: float = 10.0,
        audit_store: Optional[AuditLogStore] = None,
        rag_guard: Optional[RagChunkGuard] = None,
        rate_budget: Optional[SlidingWindowRateBudget] = None,
        egress_filter: Optional[OutputEgressFilter] = None,
        http_client: Optional[Any] = None,
        max_payload_bytes: Optional[int] = None,
    ) -> None:
        if not isinstance(mode, str) or mode.strip().lower() not in _VALID_MODES:
            raise ValueError(f"mode must be one of {sorted(_VALID_MODES)}")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
            raise ValueError("timeout_seconds must be a positive number")
        timeout_val = float(timeout_seconds)
        if not math.isfinite(timeout_val) or timeout_val <= 0.0:
            raise ValueError("timeout_seconds must be a positive finite number")

        self.mode = mode.strip().lower()
        self.timeout_seconds = timeout_val
        self.max_payload_bytes = (
            max(1024, int(max_payload_bytes))
            if max_payload_bytes is not None
            else select_runtime_profile().max_payload_bytes
        )
        if audit_store is not None:
            self._audit_store = audit_store
        else:
            from cerberus.audit_log import get_audit_store_from_env

            self._audit_store = get_audit_store_from_env()
        self._audit_warn_lock = threading.Lock()
        self._last_audit_warn = 0.0

        self.sanitizer_url = _validate_service_url("sanitizer_url", sanitizer_url)
        self.rag_guard_url = _validate_service_url("rag_guard_url", rag_guard_url)
        self.rate_budget_url = _validate_service_url("rate_budget_url", rate_budget_url)
        self.egress_filter_url = _validate_service_url("egress_filter_url", egress_filter_url)

        self._rag_guard = rag_guard if rag_guard is not None else RagChunkGuard()
        self._rate_budget = (
            rate_budget if rate_budget is not None else SlidingWindowRateBudget()
        )
        self._egress_filter = (
            egress_filter if egress_filter is not None else OutputEgressFilter()
        )

        self._http_client: Optional[Any] = None
        self._owns_http_client = False
        if self.mode == "http":
            if http_client is not None:
                self._http_client = http_client
            else:
                import httpx

                self._http_client = httpx.Client(
                    timeout=self.timeout_seconds,
                    trust_env=False,
                    follow_redirects=False,
                )
                self._owns_http_client = True

    def close(self) -> None:
        """Close the owned HTTP client if this instance created one."""
        if self._owns_http_client and self._http_client is not None:
            self._http_client.close()
            self._http_client = None
            self._owns_http_client = False

    def __enter__(self) -> KryptopyleGuardClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _emit_audit(
        self,
        *,
        service: str,
        action: str,
        severity: str = "INFO",
        owasp_llm_id: str = "NONE",
        mitre_atlas_tactic: str = "NONE",
        nist_ai_rmf_function: str = "MEASURE",
        reason_code: str = "OK",
        redacted_kind_counts: Optional[Mapping[str, int]] = None,
        principal_id: str = "",
        run_tag: str = "",
        latency_ms: float = 0.0,
    ) -> None:
        store = self._audit_store
        if store is None:
            return
        try:
            store.record(
                service=service,
                action=action,
                severity=severity,
                owasp_llm_id=owasp_llm_id,
                mitre_atlas_tactic=mitre_atlas_tactic,
                nist_ai_rmf_function=nist_ai_rmf_function,
                reason_code=reason_code,
                redacted_kind_counts=redacted_kind_counts,
                principal_id=principal_id,
                run_tag=run_tag,
                latency_ms=latency_ms,
            )
        except Exception as exc:
            now_m = time.monotonic()
            with self._audit_warn_lock:
                if now_m - self._last_audit_warn >= 60.0:
                    self._last_audit_warn = now_m
                    sys.stderr.write(
                        f"[kryptopyle:client] audit write failed: {type(exc).__name__}\n"
                    )

    def _post_json(
        self,
        service_name: str,
        base_url: str,
        path: str,
        payload: Mapping[str, Any],
        allowed_statuses: Tuple[int, ...] = (200,),
    ) -> Tuple[int, Dict[str, Any]]:
        if self._http_client is None:
            raise RuntimeError("HTTP client is closed")
        resp = self._http_client.post(f"{base_url}{path}", json=payload)
        if resp.status_code not in allowed_statuses:
            raise RuntimeError(
                f"{service_name} request failed with HTTP {resp.status_code}"
            )
        try:
            body = resp.json()
        except ValueError as exc:
            raise RuntimeError(
                f"{service_name} returned non-JSON response (HTTP {resp.status_code})"
            ) from exc
        if not isinstance(body, dict):
            raise RuntimeError(
                f"{service_name} returned unexpected JSON payload type"
            )
        return resp.status_code, body

    def sanitize(
        self,
        text: str,
        run_tag: Optional[str] = None,
        *,
        principal_id: str = "",
    ) -> Dict[str, Any]:
        """Sanitize untrusted text or quarantine it fail-closed on canary traps."""
        if not isinstance(text, str):
            raise ValueError("text must be a string")
        start = time.perf_counter()

        if self.mode == "local":
            if len(text.encode("utf-8")) > self.max_payload_bytes:
                raise ValueError(
                    f"text exceeds max_payload_bytes ({self.max_payload_bytes})"
                )
            res = sanitize_single_pass(text, run_tag=run_tag)
            elapsed = _elapsed_ms(start)
            if res.quarantined:
                self._emit_audit(
                    service="sanitizer",
                    action="QUARANTINE",
                    severity="HIGH",
                    owasp_llm_id="LLM01:2025",
                    mitre_atlas_tactic="AML.TA0005",
                    nist_ai_rmf_function="MANAGE",
                    reason_code="CANARY_QUARANTINE",
                    principal_id=principal_id,
                    run_tag=res.run_tag,
                    latency_ms=elapsed,
                )
                return {
                    "allowed": False,
                    "quarantined": True,
                    "run_tag": res.run_tag,
                    "sanitized_text": "",
                    "token_count": 0,
                    "kinds": {},
                    "owasp_llm_id": "LLM01:2025",
                    "reason": "Input quarantined by security policy",
                }
            kinds_map = dict(res.kinds)
            kind_counts = dict(Counter(kinds_map.values()))
            self._emit_audit(
                service="sanitizer",
                action="ALLOW",
                severity="INFO",
                owasp_llm_id="NONE",
                mitre_atlas_tactic="NONE",
                nist_ai_rmf_function="MEASURE",
                reason_code="SANITIZED" if kinds_map else "CLEAN",
                redacted_kind_counts=kind_counts or None,
                principal_id=principal_id,
                run_tag=res.run_tag,
                latency_ms=elapsed,
            )
            return {
                "allowed": True,
                "quarantined": False,
                "run_tag": res.run_tag,
                "sanitized_text": res.sanitized_text,
                "token_count": len(res.vault),
                "kinds": kinds_map,
                "owasp_llm_id": "NONE",
            }

        payload: Dict[str, Any] = {"text": text}
        if run_tag is not None:
            payload["run_tag"] = run_tag
        status, body = self._post_json(
            "sanitizer",
            self.sanitizer_url,
            "/sanitize",
            payload,
            allowed_statuses=(200, 403),
        )
        elapsed = _elapsed_ms(start)
        if status == 403:
            self._emit_audit(
                service="sanitizer",
                action="QUARANTINE",
                severity="HIGH",
                owasp_llm_id="LLM01:2025",
                mitre_atlas_tactic="AML.TA0005",
                nist_ai_rmf_function="MANAGE",
                reason_code="CANARY_QUARANTINE",
                run_tag=run_tag or "",
                latency_ms=elapsed,
            )
            return {
                "allowed": False,
                "quarantined": True,
                "run_tag": run_tag or "",
                "sanitized_text": "",
                "token_count": 0,
                "kinds": {},
                "owasp_llm_id": "LLM01:2025",
                "reason": "Input quarantined by security policy",
            }

        raw_kinds = body.get("kinds")
        kinds_map = dict(raw_kinds) if isinstance(raw_kinds, dict) else {}
        kind_counts = dict(Counter(str(v) for v in kinds_map.values()))
        resolved_tag = str(body.get("run_tag", run_tag or ""))
        self._emit_audit(
            service="sanitizer",
            action="ALLOW",
            severity="INFO",
            owasp_llm_id="NONE",
            mitre_atlas_tactic="NONE",
            nist_ai_rmf_function="MEASURE",
            reason_code="SANITIZED" if kinds_map else "CLEAN",
            redacted_kind_counts=kind_counts or None,
            run_tag=resolved_tag,
            latency_ms=elapsed,
        )
        return {
            "allowed": True,
            "quarantined": False,
            "run_tag": resolved_tag,
            "sanitized_text": str(body.get("sanitized_text", "")),
            "token_count": int(body.get("token_count", 0)),
            "kinds": kinds_map,
            "owasp_llm_id": "NONE",
        }

    def filter_rag_chunks(
        self,
        tenant_id: str,
        roles: Iterable[str],
        chunks: Sequence[Union[RetrievalChunk, Mapping[str, Any]]],
        run_tag: Optional[str] = None,
        *,
        principal_id: str = "",
    ) -> Dict[str, Any]:
        """Filter retrieved RAG chunks fail-closed by tenant, RBAC roles, and PII scrubbing."""
        if not isinstance(tenant_id, str):
            raise ValueError("tenant_id must be a string")
        role_list = _normalize_roles(roles)
        domain_chunks = [_normalize_chunk(item) for item in chunks]
        start = time.perf_counter()

        if self.mode == "local":
            total_bytes = sum(len(c.text.encode("utf-8")) for c in domain_chunks)
            if total_bytes > self.max_payload_bytes * 4:
                raise ValueError(
                    f"RAG chunk payload exceeds limit ({self.max_payload_bytes * 4} bytes)"
                )
            approved, rejected = self._rag_guard.filter_chunks(
                requesting_tenant_id=tenant_id,
                requesting_roles=role_list,
                chunks=domain_chunks,
                run_tag=run_tag,
            )
            result: Dict[str, Any] = {
                "approved_chunks": approved,
                "rejected_reasons": rejected,
                "approved_count": len(approved),
                "rejected_count": len(rejected),
                "owasp_llm_id": "LLM08:2025" if rejected else "NONE",
            }
        else:
            payload: Dict[str, Any] = {
                "requesting_tenant_id": tenant_id,
                "requesting_roles": role_list,
                "chunks": [
                    {
                        "chunk_id": c.chunk_id,
                        "tenant_id": c.tenant_id,
                        "allowed_roles": sorted(c.allowed_roles),
                        "text": c.text,
                        "source_uri": c.source_uri,
                    }
                    for c in domain_chunks
                ],
            }
            if run_tag is not None:
                payload["run_tag"] = run_tag
            _status, body = self._post_json(
                "rag_guard",
                self.rag_guard_url,
                "/filter-chunks",
                payload,
                allowed_statuses=(200,),
            )
            approved = list(body.get("approved_chunks", []))
            rejected = list(body.get("rejected_reasons", []))
            result = {
                "approved_chunks": approved,
                "rejected_reasons": rejected,
                "approved_count": int(body.get("approved_count", len(approved))),
                "rejected_count": int(body.get("rejected_count", len(rejected))),
                "owasp_llm_id": str(
                    body.get("owasp_llm_id", "LLM08:2025" if rejected else "NONE")
                ),
            }

        elapsed = _elapsed_ms(start)
        audit_tag = run_tag or (
            str(result["approved_chunks"][0].get("run_tag", ""))
            if result["approved_chunks"]
            else ""
        )
        if result["rejected_count"] > 0:
            self._emit_audit(
                service="rag_guard",
                action="BLOCK",
                severity="MEDIUM",
                owasp_llm_id="LLM08:2025",
                mitre_atlas_tactic="AML.TA0009",
                nist_ai_rmf_function="MANAGE",
                reason_code="CHUNK_POLICY_REJECTED",
                principal_id=principal_id,
                run_tag=audit_tag,
                latency_ms=elapsed,
            )
        else:
            self._emit_audit(
                service="rag_guard",
                action="ALLOW",
                severity="INFO",
                owasp_llm_id="NONE",
                mitre_atlas_tactic="NONE",
                nist_ai_rmf_function="MEASURE",
                reason_code="CHUNKS_APPROVED",
                principal_id=principal_id,
                run_tag=audit_tag,
                latency_ms=elapsed,
            )
        return result

    def check_rate_budget(
        self,
        principal_id: str,
        prompt_text: str,
        requested_max_tokens: int = 256,
    ) -> Dict[str, Any]:
        """Enforce sliding-window per-principal request and token budgets."""
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("principal_id must be a non-empty string")
        if not isinstance(prompt_text, str):
            raise ValueError("prompt_text must be a string")
        if isinstance(requested_max_tokens, bool) or int(requested_max_tokens) <= 0:
            raise ValueError("requested_max_tokens must be a positive integer")
        pid = principal_id.strip()[:128]
        start = time.perf_counter()

        if self.mode == "local":
            decision = self._rate_budget.check_and_consume(
                principal_id=pid,
                prompt_text=prompt_text,
                requested_max_tokens=int(requested_max_tokens),
            )
            result: Dict[str, Any] = decision.to_dict()
        else:
            status, body = self._post_json(
                "rate_budget",
                self.rate_budget_url,
                "/check-budget",
                {
                    "principal_id": pid,
                    "prompt_text": prompt_text,
                    "requested_max_tokens": int(requested_max_tokens),
                },
                allowed_statuses=(200, 429),
            )
            if status == 429:
                detail = body.get("detail")
                if isinstance(detail, dict):
                    result = dict(detail)
                    result["allowed"] = False
                else:
                    result = {
                        "allowed": False,
                        "owasp_llm_id": "LLM10:2025",
                        "reason": str(detail or "Rate or token budget exceeded"),
                        "effective_max_tokens": 0,
                        "window_tokens_used": 0,
                        "window_requests_used": 0,
                    }
            else:
                result = dict(body)

        elapsed = _elapsed_ms(start)
        if result.get("allowed"):
            self._emit_audit(
                service="rate_budget",
                action="ALLOW",
                severity="INFO",
                owasp_llm_id="NONE",
                mitre_atlas_tactic="NONE",
                nist_ai_rmf_function="MEASURE",
                reason_code="BUDGET_OK",
                principal_id=pid,
                latency_ms=elapsed,
            )
        else:
            self._emit_audit(
                service="rate_budget",
                action="RATE_LIMIT",
                severity="MEDIUM",
                owasp_llm_id="LLM10:2025",
                mitre_atlas_tactic="AML.TA0011",
                nist_ai_rmf_function="MANAGE",
                reason_code="BUDGET_EXCEEDED",
                principal_id=pid,
                latency_ms=elapsed,
            )
        return result

    def validate_egress(
        self,
        output_text: str,
        target_sink: str = "generic",
        *,
        principal_id: str = "",
    ) -> Dict[str, Any]:
        """Validate generated model output for XSS, SQLi, shell injection, and SSRF risks."""
        if not isinstance(output_text, str):
            raise ValueError("output_text must be a string")
        start = time.perf_counter()

        if self.mode == "local":
            if len(output_text.encode("utf-8")) > self.max_payload_bytes:
                raise ValueError(
                    f"output_text exceeds max_payload_bytes ({self.max_payload_bytes})"
                )
            res = self._egress_filter.validate(
                output_text=output_text,
                target_sink=target_sink,
            )
            result: Dict[str, Any] = res.to_dict()
        else:
            _status, body = self._post_json(
                "egress_filter",
                self.egress_filter_url,
                "/validate-output",
                {
                    "output_text": output_text,
                    "target_sink": target_sink,
                },
                allowed_statuses=(200,),
            )
            result = {
                "safe": bool(body.get("safe", False)),
                "target_sink": str(body.get("target_sink", target_sink)),
                "owasp_llm_id": str(body.get("owasp_llm_id", "NONE")),
                "violations": list(body.get("violations", [])),
            }

        elapsed = _elapsed_ms(start)
        if result["safe"]:
            self._emit_audit(
                service="egress_filter",
                action="ALLOW",
                severity="INFO",
                owasp_llm_id="NONE",
                mitre_atlas_tactic="NONE",
                nist_ai_rmf_function="MEASURE",
                reason_code="EGRESS_SAFE",
                principal_id=principal_id,
                latency_ms=elapsed,
            )
        else:
            self._emit_audit(
                service="egress_filter",
                action="BLOCK",
                severity="HIGH",
                owasp_llm_id="LLM05:2025",
                mitre_atlas_tactic="AML.TA0005",
                nist_ai_rmf_function="MANAGE",
                reason_code="EGRESS_UNSAFE",
                principal_id=principal_id,
                latency_ms=elapsed,
            )
        return result

    def guard_turn(
        self,
        principal_id: str,
        user_text: str,
        *,
        llm_output: Optional[str] = None,
        target_sink: str = "generic",
        rag_chunks: Optional[Sequence[Union[RetrievalChunk, Mapping[str, Any]]]] = None,
        tenant_id: Optional[str] = None,
        roles: Iterable[str] = (),
        requested_max_tokens: int = 256,
    ) -> Dict[str, Any]:
        """Run rate budget -> sanitizer -> optional RAG guard -> optional egress validation."""
        budget_res = self.check_rate_budget(
            principal_id=principal_id,
            prompt_text=user_text,
            requested_max_tokens=requested_max_tokens,
        )
        if not budget_res.get("allowed"):
            return {
                "allowed": False,
                "stage": "rate_budget",
                "owasp_llm_id": str(budget_res.get("owasp_llm_id", "LLM10:2025")),
                "rate_budget": budget_res,
                "sanitizer": None,
                "rag_guard": None,
                "egress_filter": None,
            }

        sanitize_res = self.sanitize(user_text, principal_id=principal_id)
        if not sanitize_res.get("allowed") or sanitize_res.get("quarantined"):
            return {
                "allowed": False,
                "stage": "sanitizer",
                "owasp_llm_id": str(sanitize_res.get("owasp_llm_id", "LLM01:2025")),
                "rate_budget": budget_res,
                "sanitizer": sanitize_res,
                "rag_guard": None,
                "egress_filter": None,
            }

        rag_res: Optional[Dict[str, Any]] = None
        if rag_chunks is not None:
            if not isinstance(tenant_id, str) or not tenant_id.strip():
                self._emit_audit(
                    service="rag_guard",
                    action="BLOCK",
                    severity="MEDIUM",
                    owasp_llm_id="LLM08:2025",
                    mitre_atlas_tactic="AML.TA0009",
                    nist_ai_rmf_function="MANAGE",
                    reason_code="MISSING_TENANT_ID",
                    principal_id=principal_id.strip()[:128],
                    run_tag=str(sanitize_res.get("run_tag", "")),
                )
                return {
                    "allowed": False,
                    "stage": "rag_guard",
                    "owasp_llm_id": "LLM08:2025",
                    "reason": "tenant_id is required when rag_chunks are provided",
                    "rate_budget": budget_res,
                    "sanitizer": sanitize_res,
                    "rag_guard": None,
                    "egress_filter": None,
                }
            rag_res = self.filter_rag_chunks(
                tenant_id=tenant_id,
                roles=roles,
                chunks=rag_chunks,
                run_tag=sanitize_res.get("run_tag") or None,
                principal_id=principal_id,
            )
            # Fail closed strictly on structured quarantine prefix (never match arbitrary chunk IDs)
            if any(
                str(reason).startswith("QUARANTINED:")
                or "quarantined by security policy" in str(reason).lower()
                or "quarantined: forbidden" in str(reason).lower()
                for reason in rag_res.get("rejected_reasons", [])
            ):
                return {
                    "allowed": False,
                    "stage": "rag_guard",
                    "owasp_llm_id": "LLM08:2025",
                    "reason": "One or more retrieved RAG chunks were quarantined by security policy",
                    "rate_budget": budget_res,
                    "sanitizer": sanitize_res,
                    "rag_guard": rag_res,
                    "egress_filter": None,
                }

        egress_res: Optional[Dict[str, Any]] = None
        if llm_output is not None:
            egress_res = self.validate_egress(
                output_text=llm_output,
                target_sink=target_sink,
                principal_id=principal_id,
            )
            if not egress_res.get("safe"):
                return {
                    "allowed": False,
                    "stage": "egress_filter",
                    "owasp_llm_id": str(egress_res.get("owasp_llm_id", "LLM05:2025")),
                    "rate_budget": budget_res,
                    "sanitizer": sanitize_res,
                    "rag_guard": rag_res,
                    "egress_filter": egress_res,
                }

        return {
            "allowed": True,
            "stage": "complete",
            "owasp_llm_id": "NONE",
            "rate_budget": budget_res,
            "sanitizer": sanitize_res,
            "rag_guard": rag_res,
            "egress_filter": egress_res,
        }
