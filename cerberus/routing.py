"""Least-privilege per-agent token routing and O(N) span-safe scoped view builders."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from cerberus.sanitizer import sanitize_single_pass

# Immutable default per-agent least-privilege token visibility policy.
DEFAULT_AGENT_SCOPES: Mapping[str, Tuple[str, ...]] = MappingProxyType(
    {
        "net_triage": ("IP", "IP_PORT"),
        "hr_compliance": ("EMAIL", "SSN", "PHONE"),
    }
)


def build_scoped_view(
    agent_id: str,
    raw_text: str,
    run_tag: str,
    spans: Sequence[Tuple[int, int, str]],
    vault: Mapping[str, str],
    kinds: Mapping[str, str],
    allowed_kinds: Iterable[str],
) -> Dict[str, Any]:
    """Reconstruct an agent's scoped view in a single O(N) pass with zero placeholder spoofing."""
    allowed_set = {k.strip().upper() for k in allowed_kinds if isinstance(k, str) and k.strip()}
    revealed_tokens: Dict[str, str] = {}
    out_parts: List[str] = []
    last_end = 0

    for start, end, placeholder in spans:
        out_parts.append(raw_text[last_end:start])
        tok_kind = kinds.get(placeholder, "")
        if tok_kind in allowed_set and placeholder in vault:
            orig = vault[placeholder]
            revealed_tokens[placeholder] = orig
            out_parts.append(orig)
        else:
            out_parts.append(placeholder)
        last_end = end
    out_parts.append(raw_text[last_end:])

    return {
        "agent_id": agent_id,
        "run_tag": run_tag,
        "allowed_kinds": sorted(allowed_set),
        "text": "".join(out_parts),
        "revealed_tokens": revealed_tokens,
    }


def ingest_and_route(
    text: str,
    agent_scopes: Optional[Mapping[str, Tuple[str, ...]]] = None,
    run_tag: Optional[str] = None,
) -> Dict[str, Any]:
    """Sanitize input text and build least-privilege per-agent scoped views."""
    res = sanitize_single_pass(text, run_tag=run_tag)
    if res.quarantined:
        return {
            "quarantined": True,
            "reason": res.quarantine_reason,
            "run_tag": res.run_tag,
            "sanitized_text": "[QUARANTINED]",
            "vault": {},
            "kinds": {},
            "spans": (),
            "scoped_views": {},
        }

    scopes = dict(DEFAULT_AGENT_SCOPES if agent_scopes is None else agent_scopes)
    scoped_views: Dict[str, Dict[str, Any]] = {}

    for agent_id, allowed_kinds in scopes.items():
        scoped_views[agent_id] = build_scoped_view(
            agent_id=agent_id,
            raw_text=text,
            run_tag=res.run_tag,
            spans=res.spans,
            vault=res.vault,
            kinds=res.kinds,
            allowed_kinds=allowed_kinds,
        )

    return {
        "quarantined": False,
        "reason": None,
        "run_tag": res.run_tag,
        "sanitized_text": res.sanitized_text,
        "vault": res.vault,
        "kinds": res.kinds,
        "spans": res.spans,
        "raw_text": text,
        "scoped_views": scoped_views,
    }
