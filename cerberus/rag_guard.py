"""Stateless retrieval-time RAG tenant isolation, RBAC & PII redaction guard (OWASP LLM08)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

from cerberus.sanitizer import sanitize_single_pass


@dataclass(frozen=True)
class RetrievalChunk:
    chunk_id: str
    tenant_id: str
    allowed_roles: FrozenSet[str]
    text: str
    source_uri: str = ""


class RagChunkGuard:
    """Filters retrieved vector chunks fail-closed by tenant equality, RBAC roles, and PII scrubbing."""

    def __init__(self, allow_unrestricted_chunks: bool = False) -> None:
        self.allow_unrestricted_chunks = allow_unrestricted_chunks

    def filter_chunks(
        self,
        requesting_tenant_id: str,
        requesting_roles: Iterable[str],
        chunks: Sequence[RetrievalChunk],
        run_tag: Optional[str] = None,
    ) -> Tuple[List[Dict[str, str]], List[str]]:
        req_tenant = requesting_tenant_id.strip() if isinstance(requesting_tenant_id, str) else ""
        caller_roles = {r.strip().lower() for r in requesting_roles if isinstance(r, str) and r.strip()}
        base_tag = run_tag if run_tag is not None else secrets.token_hex(4)
        approved: List[Dict[str, str]] = []
        rejected_reasons: List[str] = []

        if not req_tenant:
            for chunk in chunks:
                rejected_reasons.append(f"Chunk '{chunk.chunk_id}' rejected: missing caller tenant")
            return approved, rejected_reasons

        for chunk in chunks:
            chunk_tenant = chunk.tenant_id.strip() if isinstance(chunk.tenant_id, str) else ""
            if not chunk_tenant or chunk_tenant != req_tenant:
                rejected_reasons.append(
                    f"Cross-tenant access denied for chunk '{chunk.chunk_id}'"
                )
                continue

            doc_roles = {
                r.strip().lower()
                for r in chunk.allowed_roles
                if isinstance(r, str) and r.strip()
            }
            if not doc_roles:
                if not self.allow_unrestricted_chunks:
                    rejected_reasons.append(
                        f"RBAC denied chunk '{chunk.chunk_id}': missing allowed_roles policy"
                    )
                    continue
            elif not caller_roles.intersection(doc_roles):
                rejected_reasons.append(
                    f"RBAC denied chunk '{chunk.chunk_id}' for caller roles"
                )
                continue

            san = sanitize_single_pass(chunk.text, run_tag=base_tag)
            if san.quarantined:
                rejected_reasons.append(
                    f"Chunk '{chunk.chunk_id}' quarantined by security policy"
                )
                continue

            safe_uri = ""
            if chunk.source_uri:
                uri_san = sanitize_single_pass(chunk.source_uri, run_tag=base_tag)
                if uri_san.quarantined:
                    rejected_reasons.append(
                        f"Chunk '{chunk.chunk_id}' source_uri quarantined by security policy"
                    )
                    continue
                safe_uri = uri_san.sanitized_text

            approved.append(
                {
                    "chunk_id": chunk.chunk_id,
                    "tenant_id": chunk_tenant,
                    "source_uri": safe_uri,
                    "sanitized_text": san.sanitized_text,
                    "run_tag": san.run_tag,
                }
            )

        return approved, rejected_reasons
