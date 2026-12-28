import base64
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import tomllib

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
import cerberus  # noqa: E402
from cerberus.audit_log import AuditLogStore, populate_demo_events  # noqa: E402
from cerberus.client import KryptopyleGuardClient  # noqa: E402
from cerberus.crypto import UntrustedAgentError, generate_x25519_keypair_b64  # noqa: E402
from cerberus.preflight import format_report, run_preflight_checks  # noqa: E402
from cerberus.rag_guard import RetrievalChunk  # noqa: E402
from cerberus.rate_budget import SlidingWindowRateBudget  # noqa: E402
from cerberus.selector import select_runtime_profile  # noqa: E402
from cerberus_core import agent_unwrap_session  # noqa: E402
from services.artifact_scanner.app import create_artifact_scanner_app  # noqa: E402
from services.audit_logger.app import create_audit_logger_app  # noqa: E402
from services.broker.app import (  # noqa: E402
    EnvFingerprintTrustProvider,
    InMemoryTTLVault,
    create_broker_app,
)
from services.egress_filter.app import create_egress_filter_app  # noqa: E402
from services.rag_guard.app import create_rag_guard_app  # noqa: E402
from services.rate_budget.app import create_rate_budget_app  # noqa: E402
from services.sanitizer.app import app as sanitizer_app, create_sanitizer_app  # noqa: E402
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

    # 11. Preflight API & CLI regression tests (fail-closed validation & secret redaction)
    repo_root = pathlib.Path(__file__).resolve().parent
    proc_example = subprocess.run(
        [
            sys.executable,
            "-m",
            "cerberus.preflight",
            "--env-file",
            ".env.example",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=repo_root,
    )
    assert proc_example.returncode == 1, proc_example.stderr or proc_example.stdout
    example_payload = json.loads(proc_example.stdout)
    assert example_payload["ok"] is False

    proc_stateless = subprocess.run(
        [
            sys.executable,
            "-m",
            "cerberus.preflight",
            "--env-file",
            ".env.example",
            "--services",
            "sanitizer,egress_filter",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=repo_root,
    )
    assert proc_stateless.returncode == 0, proc_stateless.stderr or proc_stateless.stdout
    stateless_payload = json.loads(proc_stateless.stdout)
    assert stateless_payload["ok"] is True

    pf_priv_b64, _pf_pub_b64, pf_fp_hex = generate_x25519_keypair_b64()
    pf_master_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    valid_report = run_preflight_checks(
        env={
            "CERBERUS_PROFILE": "homelab_base",
            "CERBERUS_REQUIRE_PINNED_FP": "1",
            "TRUSTED_FP_NET_TRIAGE": pf_fp_hex,
            "NET_TRIAGE_PRIV_B64": pf_priv_b64,
            "CERBERUS_MASTER_KEY_B64": pf_master_b64,
        }
    )
    assert valid_report.ok is True
    valid_json = json.dumps(valid_report.to_dict())
    valid_text = format_report(valid_report)
    assert pf_priv_b64 not in valid_json and pf_master_b64 not in valid_json
    assert pf_priv_b64 not in valid_text and pf_master_b64 not in valid_text

    _other_priv_b64, _other_pub_b64, other_fp_hex = generate_x25519_keypair_b64()
    mismatch_report = run_preflight_checks(
        env={
            "CERBERUS_PROFILE": "homelab_base",
            "CERBERUS_REQUIRE_PINNED_FP": "1",
            "TRUSTED_FP_NET_TRIAGE": other_fp_hex,
            "NET_TRIAGE_PRIV_B64": pf_priv_b64,
            "CERBERUS_MASTER_KEY_B64": pf_master_b64,
        }
    )
    assert mismatch_report.ok is False
    assert any(
        chk.name == "net_triage_fp_match" and chk.status == "ERROR"
        for chk in mismatch_report.checks
    )
    mismatch_json = json.dumps(mismatch_report.to_dict())
    mismatch_text = format_report(mismatch_report)
    assert pf_priv_b64 not in mismatch_json and pf_master_b64 not in mismatch_json
    assert pf_priv_b64 not in mismatch_text and pf_master_b64 not in mismatch_text

    ent_unpinned = run_preflight_checks(
        env={
            "CERBERUS_PROFILE": "enterprise",
            "CERBERUS_ALLOW_UNPINNED_DEV": "1",
            "TRUSTED_FP_NET_TRIAGE": pf_fp_hex,
            "NET_TRIAGE_PRIV_B64": pf_priv_b64,
        }
    )
    assert ent_unpinned.ok is False
    assert any(
        chk.name == "pinning_policy" and chk.status == "ERROR"
        for chk in ent_unpinned.checks
    )

    mob_heavy = run_preflight_checks(
        env={
            "CERBERUS_PROFILE": "mobile_edge",
            "CERBERUS_ALLOW_HEAVY_EDGE": "1",
            "CERBERUS_REQUIRE_PINNED_FP": "1",
            "TRUSTED_FP_NET_TRIAGE": pf_fp_hex,
            "NET_TRIAGE_PRIV_B64": pf_priv_b64,
        }
    )
    assert mob_heavy.ok is True
    assert any(chk.status == "WARN" for chk in mob_heavy.checks)

    compose_report = run_preflight_checks(
        env={"CERBERUS_PROFILE": "homelab_base"},
        compose_file="docker-compose.yml",
        services=("sanitizer",),
    )
    assert compose_report.ok is True
    assert any(
        chk.name.startswith("compose.") and chk.status == "PASS"
        for chk in compose_report.checks
    )
    assert not any(chk.status == "ERROR" for chk in compose_report.checks)

    # 12. Packaging metadata (pyproject.toml), app versions, & docker-compose.yml plug-in profiles
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    project_cfg = pyproject["project"]
    assert project_cfg["name"] == "kryptopyle"
    assert project_cfg["version"] == "0.3.1"
    assert project_cfg["version"] == cerberus.__version__
    assert project_cfg["requires-python"] == ">=3.11"
    assert project_cfg["license"]["text"] == "PolyForm-Noncommercial-1.0.0"
    assert project_cfg["scripts"]["kryptopyle-preflight"] == "cerberus.preflight:main"
    assert project_cfg["scripts"]["cerberus-preflight"] == "cerberus.preflight:main"
    assert project_cfg["scripts"]["kryptopyle-logs"] == "cerberus.audit_log:main"
    assert project_cfg["scripts"]["cerberus-logs"] == "cerberus.audit_log:main"

    for svc_app in (
        broker_api.app,
        sanitizer_app,
        create_artifact_scanner_app(),
        create_egress_filter_app(),
        create_rag_guard_app(),
        create_rate_budget_app(),
        create_audit_logger_app(),
    ):
        assert svc_app.version == cerberus.__version__ == "0.3.1", (
            f"{svc_app.title} version mismatch: {svc_app.version}"
        )

    setuptools_cfg = pyproject["tool"]["setuptools"]
    assert {"cerberus_core", "broker_api"}.issubset(set(setuptools_cfg["py-modules"]))
    find_cfg = setuptools_cfg["packages"]["find"]
    assert {"cerberus*", "services*"}.issubset(set(find_cfg["include"]))
    assert {"internal*", "agents*"}.issubset(set(find_cfg["exclude"]))

    req_lines = [
        line.strip()
        for line in (repo_root / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert project_cfg["dependencies"] == req_lines

    expected_services = (
        "sanitizer",
        "broker",
        "net_triage",
        "artifact_scanner",
        "egress_filter",
        "rag_guard",
        "rate_budget",
        "audit_logger",
    )
    service_order: list[str] = []
    service_profiles: dict[str, set[str]] = {}
    in_services = False
    current_svc: str | None = None
    for raw_line in compose_txt.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()
        if indent == 0:
            in_services = stripped == "services:"
            current_svc = None
            continue
        if in_services and indent == 2 and stripped.endswith(":"):
            current_svc = stripped[:-1]
            service_order.append(current_svc)
            continue
        if (
            in_services
            and current_svc is not None
            and indent == 4
            and stripped.startswith("profiles:")
        ):
            rhs = stripped.split(":", 1)[1].strip()
            if rhs.startswith("[") and rhs.endswith("]"):
                service_profiles[current_svc] = {
                    item.strip().strip('"').strip("'")
                    for item in rhs[1:-1].split(",")
                    if item.strip()
                }
    assert tuple(service_order) == expected_services, service_order
    for svc_name in expected_services:
        assert svc_name in service_profiles, f"Missing profiles: for {svc_name}"
        assert "full" in service_profiles[svc_name], f"Missing 'full' profile for {svc_name}"
    assert {"core", "worker", "full"}.issubset(service_profiles["broker"])
    assert {"worker", "full"}.issubset(service_profiles["net_triage"])
    assert {"core", "edge", "full"}.issubset(service_profiles["sanitizer"])
    assert {"guards", "supply-chain", "full"}.issubset(service_profiles["artifact_scanner"])
    assert {"guards", "edge", "full"}.issubset(service_profiles["egress_filter"])
    assert {"guards", "rag", "full"}.issubset(service_profiles["rag_guard"])
    assert {"guards", "edge", "full"}.issubset(service_profiles["rate_budget"])
    assert service_profiles["audit_logger"] == {"monitor", "full"}

    ports_overlay = repo_root / "docker-compose.ports.example.yml"
    assert ports_overlay.exists(), "Missing docker-compose.ports.example.yml"
    ports_txt = ports_overlay.read_text(encoding="utf-8")
    assert "0.0.0.0:" not in ports_txt
    bound_ports: list[str] = []
    in_ports = False
    for raw_line in ports_txt.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()
        if indent <= 4:
            in_ports = indent == 4 and stripped == "ports:"
            continue
        if in_ports and stripped.startswith("- "):
            mapping = stripped[2:].strip().strip('"').strip("'")
            assert mapping.startswith("127.0.0.1:"), f"Non-loopback port bind: {mapping}"
            bound_ports.append(mapping)
    assert bound_ports == [f"127.0.0.1:{p}:{p}" for p in range(8001, 8007)], bound_ports

    # 13. Pinning default alignment regression (fail-closed when CERBERUS_REQUIRE_PINNED_FP is unset)
    saved_env = {
        k: v
        for k, v in os.environ.items()
        if k.startswith("TRUSTED_FP_")
        or k in {"CERBERUS_REQUIRE_PINNED_FP", "CERBERUS_ALLOW_UNPINNED_DEV"}
    }
    try:
        for k in list(saved_env.keys()):
            os.environ.pop(k, None)
        os.environ["CERBERUS_ALLOW_UNPINNED_DEV"] = "1"
        pin_provider = EnvFingerprintTrustProvider()
        try:
            pin_provider.verify_agent("net_triage", net_pub_b64)
            raise AssertionError(
                "Expected UntrustedAgentError when CERBERUS_REQUIRE_PINNED_FP is unset"
            )
        except UntrustedAgentError:
            pass

        os.environ["CERBERUS_REQUIRE_PINNED_FP"] = "0"
        assert pin_provider.verify_agent("net_triage", net_pub_b64) is None
    finally:
        for k in list(os.environ.keys()):
            if k.startswith("TRUSTED_FP_") or k in {
                "CERBERUS_REQUIRE_PINNED_FP",
                "CERBERUS_ALLOW_UNPINNED_DEV",
            }:
                os.environ.pop(k, None)
        os.environ.update(saved_env)

    # 14. AuditLogStore, audit_logger microservice, sanitizer hook, and KryptopyleGuardClient
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = pathlib.Path(tmp_dir)

        # 14a. Zero-PII scrubbing & append-only triage overlay
        audit_file = tmp_path / "audit.jsonl"
        store = AuditLogStore(audit_file)
        secret_ssn = "123-45-6789"
        secret_key = "sk-proj-secret12345678901234567890"
        ev_one = store.record(
            service="egress_filter",
            action="BLOCK",
            severity="MEDIUM",
            owasp_llm_id="LLM05:2025",
            reason_code=f"LEAK_{secret_ssn}",
            analyst_note=f"Observed {secret_key} in output",
        )
        raw_before = audit_file.read_bytes()
        raw_before_text = raw_before.decode("utf-8")
        assert secret_ssn not in raw_before_text
        assert secret_key not in raw_before_text
        first_line_before = raw_before.splitlines(keepends=True)[0]

        ev_fp_a = store.record(
            service="egress_filter",
            action="BLOCK",
            severity="LOW",
            owasp_llm_id="LLM05:2025",
            reason_code="VERSION_LOOKALIKE",
        )
        store.record(
            service="egress_filter",
            action="BLOCK",
            severity="LOW",
            owasp_llm_id="LLM05:2025",
            reason_code="VERSION_LOOKALIKE",
        )
        triaged = store.mark_triage(
            ev_one.event_id,
            "FALSE_POSITIVE",
            analyst_note=f"Benign test pattern {secret_ssn}",
        )
        assert triaged["triage_status"] == "FALSE_POSITIVE"
        store.mark_triage(ev_fp_a.event_id, "FALSE_POSITIVE", analyst_note="Benign tag")
        raw_after = audit_file.read_bytes()
        assert raw_after.splitlines(keepends=True)[0] == first_line_before
        assert secret_ssn not in raw_after.decode("utf-8")
        assert secret_key not in raw_after.decode("utf-8")

        summary = store.summarize()
        rule_key = "egress_filter:VERSION_LOOKALIKE"
        assert rule_key in summary["false_positive_by_rule"]
        rule_stat = summary["false_positive_by_rule"][rule_key]
        assert rule_stat["total"] == 2
        assert rule_stat["false_positives"] == 1
        assert rule_stat["fp_rate"] == 0.5

        # 14b. populate_demo_events() keeps human-readable reason codes
        demo_store = AuditLogStore(tmp_path / "demo.jsonl")
        assert populate_demo_events(demo_store) == 6
        demo_events = demo_store.query(limit=20)
        assert len(demo_events) == 6
        assert all(ev["reason_code"] != "[REDACTED_POLICY_TRAP]" for ev in demo_events)
        assert any(ev["reason_code"] == "POLICY_TRAP_BLOCKED" for ev in demo_events)

        # 14c. services/audit_logger/app.py HTTP endpoints, headers, XSS escaping, triage auth
        triage_secret = "test-triage-token-v031"
        audit_client = TestClient(
            create_audit_logger_app(store=demo_store, triage_token=triage_secret)
        )
        ahz = audit_client.get("/healthz")
        assert ahz.status_code == 200
        assert ahz.json()["service"] == "audit_logger"
        ev_resp = audit_client.get("/events")
        assert ev_resp.status_code == 200 and ev_resp.json()["count"] == 6
        sum_resp = audit_client.get("/summary")
        assert sum_resp.status_code == 200 and sum_resp.json()["total_events"] == 6

        xss_ev = demo_store.record(
            service="sanitizer",
            action="BLOCK",
            severity="LOW",
            owasp_llm_id="LLM01:2025",
            reason_code="XSS_ESCAPE_CHECK",
            analyst_note="<script>alert(1)</script>",
        )
        viewer_res = audit_client.get("/viewer")
        assert viewer_res.status_code == 200
        assert "content-security-policy" in viewer_res.headers
        assert viewer_res.headers.get("x-content-type-options") == "nosniff"
        assert viewer_res.headers.get("x-frame-options") == "DENY"
        assert viewer_res.headers.get("cache-control") == "no-store"
        assert "<script>alert(1)</script>" not in viewer_res.text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in viewer_res.text

        triage_payload = {
            "triage_status": "CONFIRMED_TP",
            "analyst_note": "Verified in test suite",
        }
        assert (
            audit_client.post(f"/events/{xss_ev.event_id}/triage", json=triage_payload).status_code
            == 403
        )
        assert (
            audit_client.post(
                f"/events/{xss_ev.event_id}/triage",
                json=triage_payload,
                headers={"X-Cerberus-Triage-Token": "wrong-token"},
            ).status_code
            == 403
        )
        ok_triage = audit_client.post(
            f"/events/{xss_ev.event_id}/triage",
            json=triage_payload,
            headers={"X-Cerberus-Triage-Token": triage_secret},
        )
        assert ok_triage.status_code == 200
        assert ok_triage.json()["triage_status"] == "CONFIRMED_TP"

        # 14d. Sanitizer service hook emits readable POLICY_TRAP quarantine event
        san_audit_store = AuditLogStore(tmp_path / "sanitizer_audit.jsonl")
        san_hook_client = TestClient(create_sanitizer_app(audit_store=san_audit_store))
        hook_trap = san_hook_client.post(
            "/sanitize", json={"text": "Trap CERBERUS_CANARY_TRAP"}
        )
        assert hook_trap.status_code == 403
        hook_events = san_audit_store.query(limit=10)
        assert len(hook_events) == 1
        assert hook_events[0]["action"] == "QUARANTINE"
        assert hook_events[0]["reason_code"] == "POLICY_TRAP"
        assert hook_events[0]["reason_code"] != "[REDACTED_POLICY_TRAP]"

        # 14e. KryptopyleGuardClient local end-to-end guard_turn() with zero raw PII in JSONL
        guard_log_path = tmp_path / "guard_audit.jsonl"
        guard_store = AuditLogStore(guard_log_path)
        guard_client = KryptopyleGuardClient(mode="local", audit_store=guard_store)
        allow_turn = guard_client.guard_turn(
            principal_id="analyst-01",
            user_text="Investigate alice@example.com SSN 123-45-6789 from 10.42.8.15:8443",
            llm_output='{"ip": "198.51.100.7", "port": 443}',
            target_sink="generic",
            rag_chunks=[
                RetrievalChunk(
                    "c-ok",
                    "tenant_a",
                    frozenset({"soc"}),
                    "Ticket contact phone 415-555-0199",
                ),
                RetrievalChunk(
                    "c-deny",
                    "tenant_b",
                    frozenset({"soc"}),
                    "Cross-tenant restricted record",
                ),
            ],
            tenant_id="tenant_a",
            roles=["soc"],
        )
        assert allow_turn["allowed"] is True
        assert allow_turn["stage"] == "complete"
        assert "123-45-6789" not in allow_turn["sanitizer"]["sanitized_text"]
        assert "alice@example.com" not in allow_turn["sanitizer"]["sanitized_text"]
        assert allow_turn["rag_guard"]["approved_count"] == 1
        assert allow_turn["rag_guard"]["rejected_count"] == 1
        assert "415-555-0199" not in allow_turn["rag_guard"]["approved_chunks"][0]["sanitized_text"]
        assert allow_turn["egress_filter"]["safe"] is True

        trap_turn = guard_client.guard_turn(
            principal_id="analyst-01",
            user_text="CERBERUS_CANARY_TRAP 123-45-6789",
            llm_output='{"ip": null, "port": null}',
        )
        assert trap_turn["allowed"] is False
        assert trap_turn["stage"] == "sanitizer"
        assert trap_turn["sanitizer"]["quarantined"] is True

        guard_jsonl_raw = guard_log_path.read_text(encoding="utf-8")
        for sensitive in ("123-45-6789", "alice@example.com", "415-555-0199", "CERBERUS_CANARY_TRAP"):
            assert sensitive not in guard_jsonl_raw, f"Raw secret leaked to JSONL: {sensitive}"
        guard_services = set(guard_store.summarize()["by_service"].keys())
        assert {"rate_budget", "sanitizer", "rag_guard", "egress_filter"}.issubset(guard_services)

        # 15. Wave C HTTP, audit HMAC, middleware, client, and preflight regression proofs
        from services.artifact_scanner.app import create_artifact_scanner_app as _mk_scan_app
        from services.broker.app import InMemoryTTLVault as _IMVault, VaultCapacityError as _VCapErr
        import struct as _struct

        # 15a. artifact_scanner ALLOW logs owasp_llm_id="NONE"
        sc_store = AuditLogStore(tmp_path / "scan_allow.jsonl")
        sc_cli = TestClient(_mk_scan_app(audit_store=sc_store))
        gguf_b64 = base64.b64encode(b"GGUF" + _struct.pack("<I", 3) + b"\x00" * 20).decode("ascii")
        assert sc_cli.post("/scan-artifact", json={"name": "ok.gguf", "content_b64": gguf_b64}).status_code == 200
        assert sc_store.query(limit=1)[0]["owasp_llm_id"] == "NONE"

        # 15b. audit_logger single-pass render, nonce CSP, query max_length, optional read_token
        v_store = AuditLogStore(tmp_path / "viewer_sec.jsonl", hmac_key=b"k" * 32)
        v_ev = v_store.record(service="sanitizer", action="ALLOW", severity="INFO", reason_code="OK")
        assert v_store.verify_integrity()[0] is True
        v_cli = TestClient(create_audit_logger_app(store=v_store, read_token="read-tok-1"))
        assert v_cli.get("/events").status_code == 403
        assert v_cli.get("/summary").status_code == 403
        assert v_cli.get("/viewer").status_code == 403
        vr = v_cli.get(
            "/viewer?service=__TOTAL_EVENTS__",
            headers={"X-Cerberus-Read-Token": "read-tok-1"},
        )
        assert vr.status_code == 200
        assert "'unsafe-inline'" not in vr.headers["content-security-policy"]
        assert "nonce-" in vr.headers["content-security-policy"]
        assert 'value="__TOTAL_EVENTS__"' in vr.text
        assert (
            v_cli.get(
                f"/events?service={'a' * 80}",
                headers={"X-Cerberus-Read-Token": "read-tok-1"},
            ).status_code
            == 422
        )

        # 15c. Broker fail-closed pinning typo, enterprise pinning, zero-TTL 404, agent_id regex
        old_req = os.environ.get("CERBERUS_REQUIRE_PINNED_FP")
        old_unp = os.environ.get("CERBERUS_ALLOW_UNPINNED_DEV")
        old_fp = os.environ.get("TRUSTED_FP_NET_TRIAGE")
        try:
            os.environ["CERBERUS_REQUIRE_PINNED_FP"] = "typoo"
            os.environ["CERBERUS_ALLOW_UNPINNED_DEV"] = "1"
            os.environ.pop("TRUSTED_FP_NET_TRIAGE", None)
            b_vault = _IMVault(max_total_bytes=4096)
            b_cli = TestClient(create_broker_app(vault=b_vault, trust_provider=EnvFingerprintTrustProvider()))
            b_ing = b_cli.post("/ingest", json={"text": "peer 10.1.2.3:443"}).json()
            _, b_pub, _ = generate_x25519_keypair_b64()
            assert b_cli.post("/wrap/net_triage", json={"ingest_id": b_ing["ingest_id"], "agent_pub_b64": b_pub}).status_code == 403
            assert b_cli.post("/wrap/bad$agent!", json={"ingest_id": b_ing["ingest_id"], "agent_pub_b64": b_pub}).status_code == 400
            assert b_cli.post("/ingest", json={"text": "x" * 5000}).status_code == 503

            ent_cli = TestClient(
                create_broker_app(
                    vault=b_vault,
                    trust_provider=EnvFingerprintTrustProvider(),
                    selection=select_runtime_profile("enterprise"),
                )
            )
            os.environ["CERBERUS_REQUIRE_PINNED_FP"] = "0"
            assert ent_cli.post("/wrap/net_triage", json={"ingest_id": b_ing["ingest_id"], "agent_pub_b64": b_pub}).status_code == 403
        finally:
            if old_req is None:
                os.environ.pop("CERBERUS_REQUIRE_PINNED_FP", None)
            else:
                os.environ["CERBERUS_REQUIRE_PINNED_FP"] = old_req
            if old_unp is None:
                os.environ.pop("CERBERUS_ALLOW_UNPINNED_DEV", None)
            else:
                os.environ["CERBERUS_ALLOW_UNPINNED_DEV"] = old_unp
            if old_fp is not None:
                os.environ["TRUSTED_FP_NET_TRIAGE"] = old_fp

        # Zero remaining TTL returns 404 (never extends to 60s)
        class _ZeroTtlVault(_IMVault):
            def remaining_ttl(self, ingest_id: str) -> int:
                return 0
        z_vault = _ZeroTtlVault()
        z_cli = TestClient(
            create_broker_app(
                vault=z_vault,
                trust_provider=type("_AllowAll", (), {"verify_agent": lambda self, a, p: None})(),
            )
        )
        z_ing = z_cli.post("/ingest", json={"text": "peer 10.1.2.3:443"}).json()
        _, z_pub, _ = generate_x25519_keypair_b64()
        assert z_cli.post("/wrap/net_triage", json={"ingest_id": z_ing["ingest_id"], "agent_pub_b64": z_pub}).status_code == 404

        # 15d. AuditLogStore tampered HMAC fails verify_integrity; bad latency_ms replays safely
        bad_hmac_path = tmp_path / "tampered_audit.jsonl"
        t_store = AuditLogStore(bad_hmac_path, hmac_key=b"s" * 32)
        t_store.record(service="broker", action="ALLOW", severity="INFO")
        bad_hmac_path.write_text(
            bad_hmac_path.read_text(encoding="utf-8").replace('"ALLOW"', '"BLOCK"'),
            encoding="utf-8",
        )
        assert t_store.verify_integrity()[0] is False
        bad_lat_path = tmp_path / "bad_lat.jsonl"
        bad_lat_path.write_text(
            json.dumps({"record_type": "event", "event_id": "e1", "service": "s", "action": "ALLOW", "latency_ms": "NaN"}) + "\n",
            encoding="utf-8",
        )
        assert AuditLogStore(bad_lat_path).query(limit=5)[0]["latency_ms"] == 0.0

        # 15e. KryptopyleGuardClient URL checks + guard_turn fails closed on quarantined RAG chunk
        for bad_url in ("http://user:pass@127.0.0.1:8001", "http://127.0.0.1:8001?x=1", "http://127.0.0.1:8001#f"):
            try:
                KryptopyleGuardClient(mode="local", sanitizer_url=bad_url)
                raise AssertionError(f"Client must reject URL {bad_url}")
            except ValueError:
                pass
        q_turn = guard_client.guard_turn(
            principal_id="analyst-q",
            user_text="hello world",
            rag_chunks=[
                RetrievalChunk("ok1", "tenant_a", frozenset({"soc"}), "normal chunk"),
                RetrievalChunk("bad1", "tenant_a", frozenset({"soc"}), "trap CERBERUS_CANARY_TRAP"),
            ],
            tenant_id="tenant_a",
            roles=["soc"],
        )
        assert q_turn["allowed"] is False and q_turn["stage"] == "rag_guard"

        # 15f. SecurityAndBodyLimitMiddleware rejects negative Content-Length and sends headers on 413
        mw_cli = TestClient(create_sanitizer_app())
        neg_cl = mw_cli.post("/sanitize", content=b'{"text":"a"}', headers={"Content-Type": "application/json", "Content-Length": "-5"})
        assert neg_cl.status_code == 400
        assert neg_cl.headers.get("x-frame-options") == "DENY"
        assert neg_cl.headers.get("referrer-policy") == "no-referrer"
        big_resp = mw_cli.post("/sanitize", content=b"x" * 2000000, headers={"Content-Type": "application/json"})
        assert big_resp.status_code == 413
        assert big_resp.headers.get("x-frame-options") == "DENY"
        assert big_resp.headers.get("referrer-policy") == "no-referrer"

        # 15g. Preflight catches disabled pinning, non-loopback port on sanitizer, secret leak, placeholder triage token
        bad_compose = tmp_path / "bad_compose.yml"
        bad_compose.write_text(
            "services:\n"
            "  sanitizer:\n"
            "    ports:\n"
            "      - '0.0.0.0:8001:8001'\n"
            "    environment:\n"
            "      - NET_TRIAGE_PRIV_B64=leak\n"
            "  broker:\n"
            "    ports:\n"
            "      - '127.0.0.1:8000:8000'\n"
            "    environment:\n"
            "      - CERBERUS_REQUIRE_PINNED_FP=0\n"
            "networks:\n"
            "  cerberus_internal:\n"
            "    internal: true\n",
            encoding="utf-8",
        )
        pf_bad = run_preflight_checks(
            env={"CERBERUS_PROFILE": "homelab_base", "CERBERUS_AUDIT_TRIAGE_TOKEN": "replace_with_token"},
            services=("sanitizer", "broker", "audit_logger"),
            compose_file=bad_compose,
        )
        pf_errs = {c.name for c in pf_bad.checks if c.status == "ERROR"}
        assert "compose.broker_pin_env" in pf_errs
        assert "compose.all_services_loopback_ports" in pf_errs
        assert "compose.all_services_priv_isolation" in pf_errs
        assert "audit_triage_token" in pf_errs

        # 16. Wave D HTTP, audit restart persistence, CSP, OpenAPI docs, broker integrity, client & preflight proofs
        # 16a. AuditLogStore HMAC chain persists cleanly across restarts
        pers_path = tmp_path / "hmac_persist.jsonl"
        hs_1 = AuditLogStore(pers_path, hmac_key=b"p" * 32)
        hs_1.record(service="sanitizer", action="ALLOW", severity="INFO", reason_code="BOOT1")
        hs_2 = AuditLogStore(pers_path, hmac_key=b"p" * 32)
        hs_2.record(service="broker", action="BLOCK", severity="MEDIUM", reason_code="BOOT2")
        assert hs_2.verify_integrity()[0] is True
        assert AuditLogStore(pers_path, hmac_key=b"p" * 32).verify_integrity()[0] is True

        # 16b. /events?since_minutes=1e12 -> 422, /viewer no inline style= + hardened CSP, /docs -> 404
        assert (
            v_cli.get(
                "/events?since_minutes=1e12",
                headers={"X-Cerberus-Read-Token": "read-tok-1"},
            ).status_code
            == 422
        )
        vr_d = v_cli.get("/viewer", headers={"X-Cerberus-Read-Token": "read-tok-1"})
        assert vr_d.status_code == 200
        assert "style=" not in vr_d.text
        assert "object-src 'none'" in vr_d.headers["content-security-policy"]
        assert "base-uri 'none'" in vr_d.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in vr_d.headers["content-security-policy"]
        assert "form-action 'self'" in vr_d.headers["content-security-policy"]
        assert v_cli.get("/docs").status_code == 404
        assert sc_cli.get("/docs").status_code == 404
        assert mw_cli.get("/docs").status_code == 404

        # 16c. Broker rejects empty integrity_hash (fail-closed TOCTOU)
        empty_hash_vault = _IMVault()
        eh_ing = empty_hash_vault.ingest("peer 10.1.2.3:443")
        empty_hash_vault.entries[eh_ing["ingest_id"]]["integrity_hash"] = ""
        try:
            empty_hash_vault.resolve_view(eh_ing["ingest_id"], "net_triage")
            raise AssertionError("Broker vault must fail closed on empty integrity_hash")
        except PermissionError:
            pass

        # 16d. guard_turn() does NOT false-positive on chunk_id containing 'quarantined'
        fp_turn = guard_client.guard_turn(
            principal_id="analyst-fp",
            user_text="hello world",
            rag_chunks=[
                RetrievalChunk("doc_quarantined_01", "tenant_other", frozenset({"soc"}), "other tenant doc"),
                RetrievalChunk("ok_doc_02", "tenant_a", frozenset({"soc"}), "normal chunk"),
            ],
            tenant_id="tenant_a",
            roles=["soc"],
        )
        assert fp_turn["allowed"] is True and fp_turn["rag_guard"]["approved_count"] == 1

        # 16e. Preflight catches placeholder triage token under mobile_edge and flow-style ports
        flow_compose = tmp_path / "flow_compose.yml"
        flow_compose.write_text(
            "services:\n"
            "  sanitizer:\n"
            "    ports: [\"0.0.0.0:8001:8001\"]\n"
            "networks:\n"
            "  cerberus_internal:\n"
            "    internal: true\n",
            encoding="utf-8",
        )
        pf_flow = run_preflight_checks(
            env={"CERBERUS_PROFILE": "mobile_edge", "CERBERUS_AUDIT_TRIAGE_TOKEN": "replace_with_bad"},
            services=("sanitizer",),
            compose_file=flow_compose,
        )
        pf_flow_errs = {c.name for c in pf_flow.checks if c.status == "ERROR"}
        assert "compose.all_services_loopback_ports" in pf_flow_errs
        assert "audit_triage_token" in pf_flow_errs

    print("All FastAPI broker, selector, Ring 1 guard microservices, and secret-isolation tests passed.")


if __name__ == "__main__":
    run_api_tests()
