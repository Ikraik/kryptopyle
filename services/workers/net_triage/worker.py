"""Zero-egress net_triage microservice client for least-privilege field unwrapping."""

from __future__ import annotations

import os
import re
import sys
from typing import Any, Optional

import httpx

from cerberus.crypto import agent_unwrap_session, derive_pub_b64_from_priv_b64
from cerberus.selector import RuntimeSelection, select_runtime_profile

_AGENT_ID_RE = re.compile(r"^[a-z0-9_-]{1,64}$")

SAMPLE_LOG = (
    "Alert from 10.24.8.15:8443 (build 2.4.1.0) user alice@corp.local "
    "SSN 123-45-6789 reported auth failure."
)


def fetch_and_unwrap(
    log_text: str,
    priv_b64: str,
    broker_url: str = "http://broker:8000",
    agent_id: str = "net_triage",
    *,
    selection: Optional[RuntimeSelection] = None,
    transport: Optional[httpx.BaseTransport] = None,
) -> Any:
    norm_agent = agent_id.strip().lower()
    if not _AGENT_ID_RE.fullmatch(norm_agent):
        raise ValueError(f"Invalid agent_id '{agent_id}'")
    active_sel = selection if selection is not None else select_runtime_profile()
    pub_b64 = derive_pub_b64_from_priv_b64(priv_b64)

    with httpx.Client(
        base_url=broker_url,
        timeout=10.0,
        trust_env=False,
        follow_redirects=False,
        transport=transport,
    ) as client:
        ingest_resp = client.post("/ingest", json={"text": log_text})
        ingest_resp.raise_for_status()
        ingest_id = ingest_resp.json()["ingest_id"]

        wrap_resp = client.post(
            f"/wrap/{norm_agent}",
            json={
                "ingest_id": ingest_id,
                "agent_pub_b64": pub_b64,
                "cipher": active_sel.default_cipher,
            },
        )
        wrap_resp.raise_for_status()
        bundle = wrap_resp.json()

    return agent_unwrap_session(
        bundle,
        priv_b64,
        expected_agent_id=norm_agent,
        allowed_ciphers=active_sel.allowed_ciphers,
    )


def main() -> None:
    broker_url = os.getenv("BROKER_URL", "http://broker:8000")
    priv_b64 = os.getenv("NET_TRIAGE_PRIV_B64", "").strip()
    if not priv_b64 or priv_b64.startswith("replace_with_"):
        sys.stderr.write(
            "NET_TRIAGE_PRIV_B64 is not configured with a valid X25519 private key.\n"
        )
        raise SystemExit(1)
    try:
        scoped_view = fetch_and_unwrap(
            SAMPLE_LOG, priv_b64=priv_b64, broker_url=broker_url
        )
    except Exception as exc:
        sys.stderr.write(f"net_triage worker failed: {type(exc).__name__}: {exc}\n")
        raise SystemExit(1)
    # Never log unwrapped PII/sensitive field values to stdout
    token_count = (
        len(scoped_view.get("revealed_tokens", {}))
        if isinstance(scoped_view, dict)
        else 0
    )
    run_tag = scoped_view.get("run_tag", "") if isinstance(scoped_view, dict) else ""
    print(
        f"net_triage unwrapped scoped view OK (run_tag={run_tag}, revealed_count={token_count})"
    )


if __name__ == "__main__":
    main()
