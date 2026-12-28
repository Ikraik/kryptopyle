"""Kryptopyle (Project Cerberus) core package: sanitizer, selector, routing, crypto, and Ring 1 guards."""

import importlib
from typing import TYPE_CHECKING, Dict, Tuple

__version__ = "0.3.1"

from cerberus.artifact_scanner import ArtifactFormatScanner, ModelArtifactReport
from cerberus.crypto import (
    SessionExpiredError,
    UntrustedAgentError,
    _derive_session_key,
    _make_aead,
    agent_unwrap_session,
    create_batch_session,
    derive_pub_b64_from_priv_b64,
    generate_x25519_keypair_b64,
    public_key_fingerprint,
    wrap_with_session,
)
from cerberus.egress_filter import OutputEgressFilter, OutputFilterResult
from cerberus.interfaces import TrustProvider, VaultBackend
from cerberus.rag_guard import RagChunkGuard, RetrievalChunk
from cerberus.rate_budget import BudgetDecision, SlidingWindowRateBudget
from cerberus.routing import DEFAULT_AGENT_SCOPES, ingest_and_route
from cerberus.sanitizer import (
    CANARY_TRAPS,
    QuarantineError,
    SanitizeResult,
    check_canary_traps,
    sanitize_single_pass,
)
from cerberus.selector import (
    CIPHER_AES_256_GCM,
    CIPHER_CHACHA20_POLY1305,
    STATELESS_UTILITY_SERVICES,
    SUPPORTED_CIPHERS,
    DeploymentProfile,
    RuntimeSelection,
    select_runtime_profile,
)

__all__ = [
    "ArtifactFormatScanner",
    "AuditEvent",
    "AuditLogStore",
    "BudgetDecision",
    "CANARY_TRAPS",
    "CIPHER_AES_256_GCM",
    "CIPHER_CHACHA20_POLY1305",
    "DEFAULT_AGENT_SCOPES",
    "DeploymentProfile",
    "KryptopyleGuardClient",
    "ModelArtifactReport",
    "OutputEgressFilter",
    "OutputFilterResult",
    "PreflightCheck",
    "PreflightReport",
    "QuarantineError",
    "RagChunkGuard",
    "RetrievalChunk",
    "RuntimeSelection",
    "STATELESS_UTILITY_SERVICES",
    "SUPPORTED_CIPHERS",
    "SanitizeResult",
    "SessionExpiredError",
    "SlidingWindowRateBudget",
    "TrustProvider",
    "UntrustedAgentError",
    "VaultBackend",
    "__version__",
    "_derive_session_key",
    "_make_aead",
    "agent_unwrap_session",
    "check_canary_traps",
    "create_batch_session",
    "derive_pub_b64_from_priv_b64",
    "generate_x25519_keypair_b64",
    "ingest_and_route",
    "public_key_fingerprint",
    "run_preflight_checks",
    "sanitize_single_pass",
    "select_runtime_profile",
    "wrap_with_session",
]

_LAZY_EXPORTS: Dict[str, Tuple[str, str]] = {
    "AuditEvent": ("cerberus.audit_log", "AuditEvent"),
    "AuditLogStore": ("cerberus.audit_log", "AuditLogStore"),
    "KryptopyleGuardClient": ("cerberus.client", "KryptopyleGuardClient"),
    "PreflightCheck": ("cerberus.preflight", "PreflightCheck"),
    "PreflightReport": ("cerberus.preflight", "PreflightReport"),
    "run_preflight_checks": ("cerberus.preflight", "run_preflight_checks"),
}

if TYPE_CHECKING:
    from cerberus.audit_log import AuditEvent, AuditLogStore
    from cerberus.client import KryptopyleGuardClient
    from cerberus.preflight import PreflightCheck, PreflightReport, run_preflight_checks


def __getattr__(name: str) -> object:
    if name in _LAZY_EXPORTS:
        module_name, attr_name = _LAZY_EXPORTS[name]
        module = importlib.import_module(module_name)
        return getattr(module, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
