"""Stateless retrieval-time RAG tenant isolation, RBAC & PII redaction guard (OWASP LLM08)."""

from __future__ import annotations

import re
import secrets
import unicodedata
from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

from cerberus.sanitizer import sanitize_single_pass

_CONTROL_TOKEN_RE = re.compile(
    r"(?:<start_of_turn>|<end_of_turn>|<\|im_start\|>|<\|im_end\|>|<\|system\|>"
    r"|<\|start_header_id\|>|<\|end_header_id\|>|<\|eot_id\|>|<\|user\|>|<\|assistant\|>"
    r"|\[/?INST\]|<<\s*/?SYS\s*>>|</?\s*tool_call\b[^>]*>|</?\s*untrusted_log\b[^>]*>)",
    re.IGNORECASE,
)


def _strip_cf(text: str) -> str:
    return "".join(
        ch for ch in text if unicodedata.category(ch) not in {"Cf", "Cc"} or ch in "\r\n\t"
    )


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
            for idx, _chunk in enumerate(chunks):
                rejected_reasons.append(f"DENIED: chunk#{idx} rejected: missing caller tenant")
            return approved, rejected_reasons

        for idx, chunk in enumerate(chunks):
            chunk_label = f"chunk#{idx}"
            chunk_tenant = chunk.tenant_id.strip() if isinstance(chunk.tenant_id, str) else ""
            if not chunk_tenant or chunk_tenant != req_tenant:
                rejected_reasons.append(
                    f"DENIED: Cross-tenant access denied for {chunk_label}"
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
                        f"DENIED: RBAC denied {chunk_label}: missing allowed_roles policy"
                    )
                    continue
            elif not caller_roles.intersection(doc_roles):
                rejected_reasons.append(
                    f"DENIED: RBAC denied {chunk_label} for caller roles"
                )
                continue

            if _CONTROL_TOKEN_RE.search(_strip_cf(chunk.text)) or (
                chunk.source_uri and _CONTROL_TOKEN_RE.search(_strip_cf(chunk.source_uri))
            ):
                rejected_reasons.append(
                    f"QUARANTINED: {chunk_label} forbidden control delimiter"
                )
                continue

            suffix = f"_c{idx}"
            chunk_tag = f"{base_tag[: max(1, 32 - len(suffix))]}{suffix}"
            id_san = sanitize_single_pass(chunk.chunk_id, run_tag=chunk_tag)
            if id_san.quarantined or _CONTROL_TOKEN_RE.search(_strip_cf(chunk.chunk_id)):
                rejected_reasons.append(
                    f"QUARANTINED: {chunk_label} rejected by security policy"
                )
                continue

            san = sanitize_single_pass(chunk.text, run_tag=chunk_tag)
            if san.quarantined:
                rejected_reasons.append(
                    f"QUARANTINED: {chunk_label} rejected by security policy"
                )
                continue

            safe_uri = ""
            if chunk.source_uri:
                uri_san = sanitize_single_pass(chunk.source_uri, run_tag=chunk_tag)
                if uri_san.quarantined:
                    rejected_reasons.append(
                        f"QUARANTINED: {chunk_label} source_uri rejected by security policy"
                    )
                    continue
                safe_uri = uri_san.sanitized_text

            approved.append(
                {
                    "chunk_id": id_san.sanitized_text,
                    "tenant_id": chunk_tenant,
                    "source_uri": safe_uri,
                    "sanitized_text": san.sanitized_text,
                    "run_tag": san.run_tag,
                }
            )

        return approved, rejected_reasons
