"""FastAPI Key-Wrap Broker microservice with profile selector & dual-AEAD cipher negotiation."""

from __future__ import annotations

import binascii
import copy
import hashlib
import json
import os
import secrets
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, Optional, Tuple

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from cerberus import __version__
from cerberus.audit_log import AuditLogStore, get_audit_store_from_env
from cerberus.crypto import (
    UntrustedAgentError,
    create_batch_session,
    public_key_fingerprint,
    wrap_with_session,
)
from cerberus.interfaces import TrustProvider, VaultBackend
from cerberus.routing import build_scoped_view, ingest_and_route
from cerberus.sanitizer import QuarantineError
from cerberus.selector import RuntimeSelection, select_runtime_profile
from services._http_guards import SecurityAndBodyLimitMiddleware

TTL_SECONDS = 60
_DEFAULT_MAX_ENTRIES = 4096


def _env_truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes"}


class IngestRequest(BaseModel):
    text: str


class WrapRequest(BaseModel):
    ingest_id: str = Field(min_length=1, max_length=128)
    agent_pub_b64: str = Field(min_length=1, max_length=128)
    cipher: Optional[str] = Field(default=None, max_length=32)


class EnvFingerprintTrustProvider:
    """Fail-closed Phase 1 trust provider reading pinned SHA-256 fingerprints from env."""

    def _trusted_map(self) -> Dict[str, str]:
        fps: Dict[str, str] = {}
        prefix = "TRUSTED_FP_"
        for key, val in os.environ.items():
            if key.startswith(prefix) and val.strip():
                agent_name = key[len(prefix) :].lower()
                fps[agent_name] = val.strip()
        return fps

    def verify_agent(
        self, agent_id: str, agent_pub_b64: str
    ) -> Optional[Tuple[str, ...]]:
        trusted = self._trusted_map()
        raw_req = os.getenv("CERBERUS_REQUIRE_PINNED_FP")
        require_pinned = (
            True
            if raw_req is None or not raw_req.strip()
            else raw_req.strip().lower() in {"1", "true", "yes"}
        )
        allow_dev_unpinned = _env_truthy("CERBERUS_ALLOW_UNPINNED_DEV")

        # Validate public key encoding & low-order point checks unconditionally
        fp = public_key_fingerprint(agent_pub_b64)

        # Fail closed by default unless explicit dev opt-in is set and strict pinning is off
        if not trusted:
            if allow_dev_unpinned and not require_pinned:
                return None
            raise UntrustedAgentError(
                "No trusted agent fingerprints configured (set TRUSTED_FP_<AGENT>)"
            )

        expected_fp = trusted.get(agent_id.strip().lower())
        if not expected_fp or not secrets.compare_digest(
            fp.encode("utf-8"), expected_fp.lower().encode("utf-8")
        ):
            raise UntrustedAgentError(
                f"Untrusted public key fingerprint for agent '{agent_id}'"
            )
        return None


def _compute_entry_hash(result: Dict[str, Any]) -> str:
    payload = {
        "run_tag": result.get("run_tag"),
        "sanitized_text": result.get("sanitized_text"),
        "vault": result.get("vault"),
        "kinds": result.get("kinds"),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class InMemoryTTLVault:
    """Thread-safe, bounded-LRU, integrity-checked ephemeral 60s TTL in-memory vault."""

    def __init__(self, max_entries: int = _DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max(1, int(max_entries))
        self.entries: OrderedDict[str, Dict[str, Any]] = OrderedDict()
        self._lock = threading.RLock()
        self.lru_evictions: int = 0

    def purge_expired(self) -> None:
        with self._lock:
            now = time.monotonic()
            expired_keys = [k for k, v in self.entries.items() if v["expires_at"] <= now]
            for k in expired_keys:
                self.entries.pop(k, None)

    def ingest(self, text: str, ttl_seconds: int = TTL_SECONDS) -> Dict[str, Any]:
        if isinstance(ttl_seconds, bool) or int(ttl_seconds) <= 0:
            raise ValueError("ttl_seconds must be a positive integer")
        result = ingest_and_route(text)
        if result["quarantined"]:
            raise QuarantineError(result["reason"] or "Canary trap triggered")

        ingest_id = secrets.token_urlsafe(16)
        integrity_hash = _compute_entry_hash(result)
        with self._lock:
            self.purge_expired()
            while len(self.entries) >= self.max_entries:
                self.entries.popitem(last=False)
                self.lru_evictions += 1
            self.entries[ingest_id] = {
                "expires_at": time.monotonic() + int(ttl_seconds),
                "integrity_hash": integrity_hash,
                "result": result,
            }
        return {
            "ingest_id": ingest_id,
            "run_tag": result["run_tag"],
            "sanitized_text": result["sanitized_text"],
            "ttl_seconds": int(ttl_seconds),
        }

    def remaining_ttl(self, ingest_id: str) -> int:
        with self._lock:
            entry = self.entries.get(ingest_id)
            if entry is None:
                return 0
            rem = int(entry["expires_at"] - time.monotonic())
            return max(0, rem)

    def resolve_view(
        self,
        ingest_id: str,
        agent_id: str,
        allowed_kinds_override: Optional[Tuple[str, ...]] = None,
    ) -> Any:
        norm_agent = agent_id.strip().lower()
        with self._lock:
            self.purge_expired()
            entry = self.entries.get(ingest_id)
            if entry is None:
                raise KeyError("Ingest ID not found or expired")
            self.entries.move_to_end(ingest_id)

            res = entry["result"]
            expected_hash = entry.get("integrity_hash", "")
            if expected_hash and not secrets.compare_digest(
                _compute_entry_hash(res).encode("utf-8"),
                expected_hash.encode("utf-8"),
            ):
                self.entries.pop(ingest_id, None)
                raise PermissionError("Vault entry integrity check failed")

            if allowed_kinds_override is not None:
                return build_scoped_view(
                    agent_id=norm_agent,
                    raw_text=res["raw_text"],
                    run_tag=res["run_tag"],
                    spans=res["spans"],
                    vault=res["vault"],
                    kinds=res["kinds"],
                    allowed_kinds=allowed_kinds_override,
                )

            scoped_views = res["scoped_views"]
            if norm_agent not in scoped_views:
                raise LookupError(f"Unknown agent '{norm_agent}'")
            return copy.deepcopy(scoped_views[norm_agent])


def create_broker_app(
    vault: Optional[VaultBackend] = None,
    trust_provider: Optional[TrustProvider] = None,
    ttl_seconds: int = TTL_SECONDS,
    selection: Optional[RuntimeSelection] = None,
    audit_store: Optional[AuditLogStore] = None,
) -> FastAPI:
    active_vault: VaultBackend = vault if vault is not None else InMemoryTTLVault()
    active_trust: TrustProvider = (
        trust_provider if trust_provider is not None else EnvFingerprintTrustProvider()
    )
    active_sel: RuntimeSelection = (
        selection if selection is not None else select_runtime_profile()
    )
    active_audit: Optional[AuditLogStore] = (
        audit_store if audit_store is not None else get_audit_store_from_env()
    )

    service = FastAPI(title="Kryptopyle Key-Wrap Broker", version=__version__)
    service.add_middleware(
        SecurityAndBodyLimitMiddleware,
        max_body_bytes=(active_sel.max_payload_bytes * 2) + 4096,
    )
    service.state.vault = active_vault
    service.state.trust_provider = active_trust
    service.state.selection = active_sel
    service.state.audit_store = active_audit

    def _emit_audit(**kwargs: Any) -> None:
        if active_audit is None:
            return
        try:
            active_audit.record(**kwargs)
        except Exception:
            pass

    def _enforce_edge_service_gate() -> None:
        if not active_sel.is_service_enabled("broker"):
            raise HTTPException(
                status_code=503,
                detail=(
                    f"Service 'broker' is disabled by default on '{active_sel.profile.value}' "
                    "to protect mobile CPU/battery; forward to homelab_base or set "
                    "CERBERUS_ALLOW_HEAVY_EDGE=1 to run locally at user's risk."
                ),
            )

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "broker",
            "profile": active_sel.profile.value,
            "default_cipher": active_sel.default_cipher,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/ingest")
    def ingest(req: IngestRequest) -> Dict[str, Any]:
        t0 = time.perf_counter()
        _enforce_edge_service_gate()
        if len(req.text.encode("utf-8")) > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Payload exceeds {active_sel.profile.value} limit ({active_sel.max_payload_bytes} bytes)",
            )
        try:
            entry = active_vault.ingest(req.text, ttl_seconds=ttl_seconds)
        except QuarantineError as exc:
            _emit_audit(
                service="broker",
                action="QUARANTINE",
                severity="HIGH",
                owasp_llm_id="LLM01:2025",
                mitre_atlas_tactic="AML.TA0005",
                reason_code="POLICY_TRAP",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
            raise HTTPException(
                status_code=403, detail="Input quarantined by security policy"
            ) from exc
        _emit_audit(
            service="broker",
            action="ALLOW",
            severity="INFO",
            owasp_llm_id="LLM02:2025",
            run_tag=str(entry.get("run_tag", "")),
            reason_code="VAULT_INGESTED",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )
        return entry

    @service.post("/wrap/{agent_id}")
    def wrap_for_agent(agent_id: str, req: WrapRequest) -> Dict[str, Any]:
        t0 = time.perf_counter()
        _enforce_edge_service_gate()
        norm_agent = agent_id.strip().lower()

        def _audit_wrap_block(severity: str, reason_code: str) -> None:
            _emit_audit(
                service="broker",
                action="BLOCK",
                severity=severity,
                owasp_llm_id="LLM06:2025",
                principal_id=norm_agent,
                reason_code=reason_code,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        try:
            chosen_cipher = active_sel.negotiate_cipher(req.cipher)
        except ValueError as exc:
            _audit_wrap_block("LOW", "WRAP_INVALID")
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            _audit_wrap_block("HIGH", "WRAP_DENIED")
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        try:
            lease_scopes = active_trust.verify_agent(norm_agent, req.agent_pub_b64)
        except UntrustedAgentError as exc:
            _audit_wrap_block("HIGH", "WRAP_DENIED")
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (ValueError, binascii.Error) as exc:
            _audit_wrap_block("LOW", "WRAP_INVALID")
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        try:
            view = active_vault.resolve_view(
                req.ingest_id,
                norm_agent,
                allowed_kinds_override=lease_scopes,
            )
        except KeyError as exc:
            _audit_wrap_block("LOW", "INGEST_NOT_FOUND")
            raise HTTPException(
                status_code=404, detail="Ingest ID not found or expired"
            ) from exc
        except LookupError as exc:
            _audit_wrap_block("LOW", "AGENT_NOT_FOUND")
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            _audit_wrap_block("HIGH", "WRAP_DENIED")
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        effective_ttl = ttl_seconds
        if hasattr(active_vault, "remaining_ttl"):
            rem = int(active_vault.remaining_ttl(req.ingest_id))  # type: ignore[attr-defined]
            if rem > 0:
                effective_ttl = max(1, min(ttl_seconds, rem))

        try:
            session = create_batch_session(
                agent_id=norm_agent,
                agent_pub_b64=req.agent_pub_b64,
                trusted_fingerprints=None,
                ttl_seconds=effective_ttl,
                cipher=chosen_cipher,
            )
        except (ValueError, binascii.Error) as exc:
            _audit_wrap_block("LOW", "WRAP_INVALID")
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        bundle = wrap_with_session(session, view)
        _emit_audit(
            service="broker",
            action="UNWRAP",
            severity="INFO",
            owasp_llm_id="LLM06:2025",
            principal_id=norm_agent,
            reason_code=f"SCOPED_WRAP:{chosen_cipher}",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )
        return bundle

    return service


_DEFAULT_VAULT = InMemoryTTLVault()
_DEFAULT_TRUST = EnvFingerprintTrustProvider()
app = create_broker_app(vault=_DEFAULT_VAULT, trust_provider=_DEFAULT_TRUST)
