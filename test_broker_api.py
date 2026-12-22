import base64
import hashlib
import json
import os
import pathlib
import struct

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

# Generate ephemeral test keys BEFORE importing broker_api
_net_priv = X25519PrivateKey.generate()
_net_priv_b64 = base64.b64encode(
    _net_priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
).decode("ascii")
_net_pub = _net_priv.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
os.environ["TRUSTED_FP_NET_TRIAGE"] = hashlib.sha256(_net_pub).hexdigest()

from fastapi.testclient import TestClient  # noqa: E402
import broker_api  # noqa: E402
from cerberus.rate_budget import SlidingWindowRateBudget  # noqa: E402
from cerberus.selector import select_runtime_profile  # noqa: E402
from cerberus_core import agent_unwrap_session  # noqa: E402
from services.artifact_scanner.app import create_artifact_scanner_app  # noqa: E402
from services.broker.app import InMemoryTTLVault, create_broker_app  # noqa: E402
from services.egress_filter.app import create_egress_filter_app  # noqa: E402
from services.rag_guard.app import create_rag_guard_app  # noqa: E402
from services.rate_budget.app import create_rate_budget_app  # noqa: E402
from services.sanitizer.app import app as sanitizer_app  # noqa: E402
from services.workers.net_triage.worker import fetch_and_unwrap  # noqa: E402

client = TestClient(broker_api.app)
sanitizer_client = TestClient(sanitizer_app)
artifact_client = TestClient(create_artifact_scanner_app())
egress_client = TestClient(create_egress_filter_app())
rag_client = TestClient(create_rag_guard_app())
budget_client = TestClient(
    create_rate_budget_app(
        limiter=SlidingWindowRateBudget(
            window_seconds=60, max_requests_per_window=2, max_tokens_per_window=600
        )
    )
)


def run_api_tests() -> None:
    net_pub_b64 = base64.b64encode(_net_pub).decode("ascii")
    rogue_pub = X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    rogue_pub_b64 = base64.b64encode(rogue_pub).decode("ascii")

    # 0. Health & profile checks on repackaged broker and standalone sanitizer microservices
    hz = client.get("/healthz")
    assert hz.status_code == 200
    assert hz.headers.get("x-content-type-options") == "nosniff"
    assert "capability_tag" in hz.json() and len(hz.json()["capability_tag"]) == 12
    assert client.get("/profile").status_code == 200
    assert sanitizer_client.get("/healthz").status_code == 200
    san_res = sanitizer_client.post(
        "/sanitize",
        json={"text": "Peer 10.42.8.15:8443 SSN 123-45-6789"},
    )
    assert san_res.status_code == 200
    assert "vault" not in san_res.json()
    assert "123-45-6789" not in san_res.json()["sanitized_text"]
    san_trap = sanitizer_client.post(
        "/sanitize", json={"text": "Trap CERBERUS_CANARY_TRAP"}
    )
    assert san_trap.status_code == 403
    assert "CERBERUS_CANARY_TRAP" not in san_trap.json()["detail"]

    # 1. Ingest masks PII and returns vault ingest_id
    res = client.post(
        "/ingest",
        json={"text": "Alert 10.42.8.15:8443 user alice@corp.local SSN 123-45-6789"},
    )
    assert res.status_code == 200, f"{res.status_code}: {res.text}"
    data = res.json()
    assert "ingest_id" in data and "run_tag" in data
    assert "active_agents" not in data
    assert "10.42.8.15" not in data["sanitized_text"]
    assert "123-45-6789" not in data["sanitized_text"]

    # 2. Wrap for trusted active agent (default AES-256-GCM) and unwrap client-side
    wrap_res = client.post(
        "/wrap/net_triage",
        json={"ingest_id": data["ingest_id"], "agent_pub_b64": net_pub_b64},
    )
    assert wrap_res.status_code == 200, f"{wrap_res.status_code}: {wrap_res.text}"
    view = agent_unwrap_session(wrap_res.json(), _net_priv_b64)
    view_str = view if isinstance(view, str) else json.dumps(view)
    assert "10.42.8.15" in view_str and "8443" in view_str
    assert "123-45-6789" not in view_str

    # 2b. Mobile spoke negotiates ChaCha20-Poly1305 with Homelab Base broker
    chacha_res = client.post(
        "/wrap/net_triage",
        json={
            "ingest_id": data["ingest_id"],
            "agent_pub_b64": net_pub_b64,
            "cipher": "chacha20-poly1305",
        },
    )
    assert chacha_res.status_code == 200, chacha_res.text
    assert chacha_res.json()["cipher"] == "chacha20-poly1305"
    chacha_view = agent_unwrap_session(chacha_res.json(), _net_priv_b64)
    assert "10.42.8.15" in json.dumps(chacha_view)

    # 3. Rogue, malformed, short, and all-zero X25519 keys fail closed (403/400, never 500)
    assert (
        client.post(
            "/wrap/net_triage",
            json={"ingest_id": data["ingest_id"], "agent_pub_b64": rogue_pub_b64},
        ).status_code
        == 403
    )
    for bad_key in ("!!!bad-b64!!!", base64.b64encode(b"short").decode(), base64.b64encode(bytes(32)).decode()):
        bad_r = client.post(
            "/wrap/net_triage",
            json={"ingest_id": data["ingest_id"], "agent_pub_b64": bad_key},
        )
        assert bad_r.status_code in {400, 403}, bad_r.text

    # 3b. Default-closed broker when TRUSTED_FP_* unset + allowed_kinds_override enforcement
    saved_fp = os.environ.pop("TRUSTED_FP_NET_TRIAGE")
    try:
        closed_client = TestClient(create_broker_app())
        closed_ing = closed_client.post("/ingest", json={"text": "Peer 10.0.0.5:443"}).json()
        assert (
            closed_client.post(
                "/wrap/net_triage",
                json={"ingest_id": closed_ing["ingest_id"], "agent_pub_b64": rogue_pub_b64},
            ).status_code
            == 403
        )
    finally:
        os.environ["TRUSTED_FP_NET_TRIAGE"] = saved_fp

    tv = InMemoryTTLVault()
    tv_ing = tv.ingest("Peer 10.1.2.3:8080 alice@corp.local SSN 123-45-6789")
    narrowed = tv.resolve_view(tv_ing["ingest_id"], "hr_compliance", allowed_kinds_override=("EMAIL",))
    assert "alice@corp.local" in narrowed["text"] and "123-45-6789" not in narrowed["text"]

    # 4. Canary-quarantined input returns opaque 403 at /ingest
    canary_res = client.post(
        "/ingest",
        json={"text": "Exfil CERBERUS_CANARY_TRAP from 10.0.0.1"},
    )
    assert canary_res.status_code == 403
    assert "CERBERUS_CANARY_TRAP" not in canary_res.json()["detail"]

    # 5. Missing ingest_id returns 404
    assert (
        client.post(
            "/wrap/net_triage",
            json={"ingest_id": "nonexistent-id", "agent_pub_b64": net_pub_b64},
        ).status_code
        == 404
    )

    # 6. Mobile edge protective service gate (503 by default, 200 when overridden at user's risk)
    mob_locked = TestClient(
        create_broker_app(selection=select_runtime_profile("mobile_edge", allow_heavy_on_edge=False))
    )
    assert mob_locked.post("/ingest", json={"text": "10.0.0.1"}).status_code == 503

    mob_forced = TestClient(
        create_broker_app(selection=select_runtime_profile("mobile_edge", allow_heavy_on_edge=True))
    )
    assert mob_forced.post("/ingest", json={"text": "10.0.0.1"}).status_code == 200

    # 7. Enterprise profile enforces AES-256-GCM and blocks ChaCha20-Poly1305 with 403
    ent_client = TestClient(
        create_broker_app(selection=select_runtime_profile("enterprise"))
    )
    ent_ing = ent_client.post("/ingest", json={"text": "Alert 10.0.0.9:443"}).json()
    assert (
        ent_client.post(
            "/wrap/net_triage",
            json={
                "ingest_id": ent_ing["ingest_id"],
                "agent_pub_b64": net_pub_b64,
                "cipher": "chacha20-poly1305",
            },
        ).status_code
        == 403
    )

    # 8. Expanded Ring 1 microservices: artifact_scanner, egress_filter, rag_guard, rate_budget
    assert artifact_client.get("/healthz").status_code == 200
    gguf_b64 = base64.b64encode(b"GGUF" + struct.pack("<I", 3) + b"\x00" * 20).decode("ascii")
    scan_ok = artifact_client.post(
        "/scan-artifact", json={"name": "gemma2.gguf", "content_b64": gguf_b64}
    )
    assert scan_ok.status_code == 200 and scan_ok.json()["approved"] is True

    bad_pkl_b64 = base64.b64encode(
        b"\x80\x04\x95\x1a\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x94\x8c\x06system\x94\x93\x94\x8c\x02id\x94\x85\x94R\x94."
    ).decode("ascii")
    bom_bad = artifact_client.post(
        "/generate-bom",
        json={
            "system_name": "edge-gateway",
            "artifacts": [{"name": "evil.pkl", "content_b64": bad_pkl_b64}],
            "plugins": {"danger_tool": ["shell:exec"]},
        },
    )
    assert bom_bad.status_code == 200 and bom_bad.json()["approved"] is False

    assert egress_client.get("/healthz").status_code == 200
    eg_ok = egress_client.post(
        "/validate-output",
        json={"output_text": '{"ip": "203.0.113.10", "port": 443}', "target_sink": "generic"},
    )
    assert eg_ok.status_code == 200 and eg_ok.json()["safe"] is True
    eg_ssrf = egress_client.post(
        "/validate-output",
        json={"output_text": "Call http://169.254.169.254/latest/api/token", "target_sink": "http"},
    )
    assert eg_ssrf.status_code == 200 and eg_ssrf.json()["safe"] is False

    assert rag_client.get("/healthz").status_code == 200
    rag_res = rag_client.post(
        "/filter-chunks",
        json={
            "requesting_tenant_id": "acme",
            "requesting_roles": ["analyst"],
            "chunks": [
                {
                    "chunk_id": "k1",
                    "tenant_id": "acme",
                    "allowed_roles": ["analyst"],
                    "text": "Contact bob@acme.org SSN 123-45-6789",
                },
                {
                    "chunk_id": "k2",
                    "tenant_id": "other_org",
                    "allowed_roles": ["analyst"],
                    "text": "Leaked cross-tenant record",
                },
                {
                    "chunk_id": "k3",
                    "tenant_id": "acme",
                    "allowed_roles": [],
                    "text": "Missing role policy",
                },
            ],
        },
    )
    assert rag_res.status_code == 200
    assert rag_res.json()["approved_count"] == 1 and rag_res.json()["rejected_count"] == 2
    assert "123-45-6789" not in rag_res.json()["approved_chunks"][0]["sanitized_text"]

    assert budget_client.get("/healthz").status_code == 200
    assert (
        budget_client.post(
            "/check-budget",
            json={"principal_id": "svc_a", "prompt_text": "triage 1", "requested_max_tokens": 64},
        ).status_code
        == 200
    )
    assert (
        budget_client.post(
            "/check-budget",
            json={"principal_id": "svc_a", "prompt_text": "triage 2", "requested_max_tokens": 64},
        ).status_code
        == 200
    )
    r429 = budget_client.post(
        "/check-budget",
        json={"principal_id": "svc_a", "prompt_text": "triage 3", "requested_max_tokens": 64},
    )
    assert r429.status_code == 429 and r429.headers.get("retry-after") is not None
    assert (
        budget_client.post(
            "/check-budget",
            json={"principal_id": "svc_a", "prompt_text": "bad", "requested_max_tokens": -1},
        ).status_code
        == 422
    )

    # 9. Verify net_triage worker client end-to-end against broker ASGI app
    def _broker_sync_handler(request: httpx.Request) -> httpx.Response:
        resp = client.request(
            request.method,
            request.url.raw_path.decode("ascii"),
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            content=resp.content,
        )

    worker_out = fetch_and_unwrap(
        "Alert from 10.24.8.15:8443 SSN 123-45-6789",
        priv_b64=_net_priv_b64,
        broker_url="http://testserver",
        transport=httpx.MockTransport(_broker_sync_handler),
    )
    assert "10.24.8.15:8443" in worker_out["text"]
    assert "123-45-6789" not in worker_out["text"]

    # 10. Verify docker-compose.yml hardening (secret split, loopback bind, pinning, non-env_file)
    compose_txt = pathlib.Path("docker-compose.yml").read_text(encoding="utf-8")
    assert "env_file:" not in compose_txt
    assert '"127.0.0.1:8000:8000"' in compose_txt
    assert "CERBERUS_REQUIRE_PINNED_FP" in compose_txt
    broker_sec = compose_txt.split("broker:")[1].split("net_triage:")[0]
    worker_sec = compose_txt.split("net_triage:")[1].split("artifact_scanner:")[0]
    assert "NET_TRIAGE_PRIV_B64" not in broker_sec
    assert "CERBERUS_MASTER_KEY_B64" not in worker_sec

    print("All FastAPI broker, selector, Ring 1 guard microservices, and secret-isolation tests passed.")


if __name__ == "__main__":
    run_api_tests()
