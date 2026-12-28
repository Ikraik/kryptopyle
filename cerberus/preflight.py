"""Fail-closed preflight validator CLI for Kryptopyle (Project Cerberus) deployments."""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import pathlib
import platform
import re
import secrets
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from cerberus.crypto import (
    derive_pub_b64_from_priv_b64,
    generate_x25519_keypair_b64,
    public_key_fingerprint,
)
from cerberus.selector import (
    CIPHER_AES_256_GCM,
    STATELESS_UTILITY_SERVICES,
    DeploymentProfile,
    RuntimeSelection,
    select_runtime_profile,
)

_VALID_STATUSES = frozenset({"PASS", "WARN", "ERROR"})
_TRUTHY_VALUES = frozenset({"1", "true", "yes"})
_FALSY_VALUES = frozenset({"0", "false", "no"})
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_YAML_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:")
_ENV_FILE_RE = re.compile(r"^\s*env_file\s*:")
_LOOPBACK_8000_RE = re.compile(r"""(?:^|[\s\-"'])127\.0\.0\.1:8000:8000(?:$|[\s"'])""")
_EXPOSED_8000_RE = re.compile(
    r"""^\s*-\s*["']?(?:0\.0\.0\.0:|\[::\]:)?8000:8000["']?\s*$"""
)
_INTERNAL_TRUE_RE = re.compile(r"^\s*internal\s*:\s*true\s*$", re.IGNORECASE)
_BROKER_PIN_RE = re.compile(r"\bCERBERUS_REQUIRE_PINNED_FP\b")
_NET_TRIAGE_PRIV_RE = re.compile(r"\bNET_TRIAGE_PRIV_B64\b")
_MASTER_KEY_RE = re.compile(r"\bCERBERUS_MASTER_KEY_B64\b")


@dataclass(frozen=True)
class PreflightCheck:
    """Single deterministic preflight validation check result."""

    name: str
    status: str
    message: str
    remediation: str = ""

    def __post_init__(self) -> None:
        if self.status not in _VALID_STATUSES:
            raise ValueError(
                f"Invalid preflight check status '{self.status}'; expected one of {sorted(_VALID_STATUSES)}"
            )

    def to_dict(self) -> Dict[str, str]:
        return {
            "name": self.name,
            "status": self.status,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class PreflightReport:
    """Aggregated fail-closed preflight report."""

    ok: bool
    profile: str
    services: Tuple[str, ...]
    checks: Tuple[PreflightCheck, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "profile": self.profile,
            "services": list(self.services),
            "checks": [check.to_dict() for check in self.checks],
        }


def _is_truthy(raw: str) -> bool:
    return raw.strip().lower() in _TRUTHY_VALUES


def _is_placeholder(raw: str) -> bool:
    return raw.strip().lower().startswith("replace_with_")


def _strip_env_quotes_and_comment(raw_val: str) -> str:
    val = raw_val.strip()
    if not val:
        return ""
    if val[0] in {"'", '"'}:
        quote = val[0]
        end_idx = val.find(quote, 1)
        if end_idx != -1:
            trailing = val[end_idx + 1 :]
            if not trailing.strip() or trailing.lstrip().startswith("#"):
                return val[1:end_idx]
        if len(val) >= 2 and val[-1] == quote:
            return val[1:-1]
        return val
    return re.split(r"\s+#", val, maxsplit=1)[0].strip()


def parse_env_file(path: Union[pathlib.Path, str]) -> Dict[str, str]:
    """Parse a dotenv-style file into a dict without modifying os.environ."""
    file_path = pathlib.Path(path)
    content = file_path.read_text(encoding="utf-8-sig")
    parsed: Dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export") and len(line) > 6 and line[6].isspace():
            line = line[6:].lstrip()
        if "=" not in line:
            continue
        key_part, val_part = line.split("=", 1)
        key = key_part.strip()
        if not _ENV_KEY_RE.fullmatch(key):
            continue
        parsed[key] = _strip_env_quotes_and_comment(val_part)
    return parsed


def generate_dev_env_snippet() -> str:
    """Generate a local development .env snippet with fresh random keys and warning notice."""
    priv_b64, _pub_b64, fp_hex = generate_x25519_keypair_b64()
    master_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    return "\n".join(
        [
            "# WARNING: Local development keys only. DO NOT commit .env to Git.",
            "# Scope each secret strictly to its owning service container.",
            "CERBERUS_PROFILE=homelab_base",
            "CERBERUS_ALLOW_HEAVY_EDGE=0",
            "CERBERUS_REQUIRE_PINNED_FP=1",
            "CERBERUS_ALLOW_UNPINNED_DEV=0",
            f"CERBERUS_MASTER_KEY_B64={master_b64}",
            f"TRUSTED_FP_NET_TRIAGE={fp_hex}",
            "# TRUSTED_FP_HR_COMPLIANCE=<64-char-sha256-hex-fingerprint>",
            f"NET_TRIAGE_PRIV_B64={priv_b64}",
            "# CERBERUS_AUDIT_LOG_PATH=logs/kryptopyle_audit.jsonl",
        ]
    )


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_compose_sections(
    text: str,
) -> Tuple[List[str], Dict[str, List[str]], List[str]]:
    """Extract uncommented lines, services blocks, and networks section without PyYAML."""
    uncommented: List[str] = []
    services: Dict[str, List[str]] = {}
    networks_lines: List[str] = []

    current_top: Optional[str] = None
    service_indent: Optional[int] = None
    current_service: Optional[str] = None

    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        uncommented.append(cleaned)

        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.lstrip(" ")

        if indent == 0:
            key_match = _YAML_KEY_RE.match(stripped)
            current_top = key_match.group(1) if key_match else None
            service_indent = None
            current_service = None
            continue

        if current_top == "services":
            if service_indent is None:
                service_indent = indent
            if indent == service_indent:
                svc_match = _YAML_KEY_RE.match(stripped)
                current_service = svc_match.group(1) if svc_match else None
                if current_service is not None:
                    services.setdefault(current_service, [])
            elif indent > service_indent and current_service is not None:
                services[current_service].append(cleaned)
        elif current_top == "networks":
            networks_lines.append(cleaned)

    return uncommented, services, networks_lines


def _check_compose_file(compose_path: pathlib.Path) -> List[PreflightCheck]:
    checks: List[PreflightCheck] = []
    if not compose_path.is_file():
        checks.append(
            PreflightCheck(
                name="compose_file",
                status="ERROR",
                message=f"Compose file not found: {compose_path}",
                remediation="Provide a valid docker-compose.yml path or pass --no-compose-check.",
            )
        )
        return checks

    try:
        raw_text = compose_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        checks.append(
            PreflightCheck(
                name="compose_file",
                status="ERROR",
                message=f"Failed to read compose file '{compose_path}': {type(exc).__name__}",
                remediation="Verify file permissions and UTF-8 encoding.",
            )
        )
        return checks

    uncommented, service_blocks, networks_lines = _parse_compose_sections(raw_text)

    if any(_ENV_FILE_RE.match(line) for line in uncommented):
        checks.append(
            PreflightCheck(
                name="compose.no_env_file",
                status="ERROR",
                message="docker-compose file contains forbidden 'env_file:' directive.",
                remediation="Remove 'env_file:' and pass only explicitly scoped environment variables per service.",
            )
        )
    else:
        checks.append(
            PreflightCheck(
                name="compose.no_env_file",
                status="PASS",
                message="No 'env_file:' directives found in compose file.",
            )
        )

    broker_lines = service_blocks.get("broker")
    if broker_lines is None:
        checks.append(
            PreflightCheck(
                name="compose.broker_block",
                status="ERROR",
                message="Compose file is missing 'broker:' service definition.",
                remediation="Define the 'broker' service with loopback port binding and scoped environment.",
            )
        )
    else:
        has_loopback = any(_LOOPBACK_8000_RE.search(line) for line in broker_lines)
        has_exposed = any(_EXPOSED_8000_RE.match(line) for line in broker_lines)
        if has_loopback and not has_exposed:
            checks.append(
                PreflightCheck(
                    name="compose.broker_loopback",
                    status="PASS",
                    message="Broker port 8000 is bound strictly to loopback (127.0.0.1:8000:8000).",
                )
            )
        else:
            checks.append(
                PreflightCheck(
                    name="compose.broker_loopback",
                    status="ERROR",
                    message="Broker must bind port 8000 strictly to '127.0.0.1:8000:8000' without wildcard exposure.",
                    remediation='Update broker ports to "127.0.0.1:8000:8000".',
                )
            )

        broker_pin_lines = [line for line in broker_lines if _BROKER_PIN_RE.search(line)]
        pin_disabled = any(
            re.search(r"(?:=|:-)\s*['\"]?(?:0|false|no)['\"]?\s*$", line, re.IGNORECASE)
            for line in broker_pin_lines
        )
        unpinned_enabled = any(
            re.search(
                r"\bCERBERUS_ALLOW_UNPINNED_DEV\b.*?(?:=|:-)\s*['\"]?(?:1|true|yes)['\"]?\s*$",
                line,
                re.IGNORECASE,
            )
            for line in broker_lines
        )
        if broker_pin_lines and not pin_disabled and not unpinned_enabled:
            checks.append(
                PreflightCheck(
                    name="compose.broker_pin_env",
                    status="PASS",
                    message="Broker service configures CERBERUS_REQUIRE_PINNED_FP fail-closed.",
                )
            )
        elif pin_disabled or unpinned_enabled:
            checks.append(
                PreflightCheck(
                    name="compose.broker_pin_env",
                    status="ERROR",
                    message="Broker service disables fingerprint pinning or enables unpinned dev mode.",
                    remediation="Set CERBERUS_REQUIRE_PINNED_FP=${CERBERUS_REQUIRE_PINNED_FP:-1} and remove CERBERUS_ALLOW_UNPINNED_DEV=1.",
                )
            )
        else:
            checks.append(
                PreflightCheck(
                    name="compose.broker_pin_env",
                    status="ERROR",
                    message="Broker service is missing CERBERUS_REQUIRE_PINNED_FP.",
                    remediation="Add CERBERUS_REQUIRE_PINNED_FP=${CERBERUS_REQUIRE_PINNED_FP:-1} to broker environment.",
                )
            )

        if any(_NET_TRIAGE_PRIV_RE.search(line) for line in broker_lines):
            checks.append(
                PreflightCheck(
                    name="compose.broker_secret_isolation",
                    status="ERROR",
                    message="Broker service must not receive NET_TRIAGE_PRIV_B64.",
                    remediation="Remove NET_TRIAGE_PRIV_B64 from broker environment and scope it solely to net_triage.",
                )
            )
        else:
            checks.append(
                PreflightCheck(
                    name="compose.broker_secret_isolation",
                    status="PASS",
                    message="NET_TRIAGE_PRIV_B64 is absent from broker service.",
                )
            )

    leaked_priv_svcs = sorted(
        svc
        for svc, lines in service_blocks.items()
        if svc != "net_triage" and any(_NET_TRIAGE_PRIV_RE.search(line) for line in lines)
    )
    leaked_master_svcs = sorted(
        svc
        for svc, lines in service_blocks.items()
        if svc != "broker" and any(_MASTER_KEY_RE.search(line) for line in lines)
    )
    if leaked_master_svcs:
        checks.append(
            PreflightCheck(
                name="compose.net_triage_secret_isolation",
                status="ERROR",
                message=f"CERBERUS_MASTER_KEY_B64 leaked into non-broker service(s): {', '.join(leaked_master_svcs)}.",
                remediation="Scope CERBERUS_MASTER_KEY_B64 strictly to the broker service.",
            )
        )
    else:
        checks.append(
            PreflightCheck(
                name="compose.net_triage_secret_isolation",
                status="PASS",
                message="CERBERUS_MASTER_KEY_B64 is absent from net_triage worker and all non-broker services.",
            )
        )
    if leaked_priv_svcs:
        checks.append(
            PreflightCheck(
                name="compose.all_services_priv_isolation",
                status="ERROR",
                message=f"NET_TRIAGE_PRIV_B64 leaked into non-worker service(s): {', '.join(leaked_priv_svcs)}.",
                remediation="Scope NET_TRIAGE_PRIV_B64 strictly to net_triage.",
            )
        )

    non_loopback_ports: List[str] = []
    for svc_name, lines in service_blocks.items():
        ports_indent: Optional[int] = None
        for line in lines:
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if ports_indent is not None:
                if indent <= ports_indent:
                    ports_indent = None
                elif stripped.startswith("-"):
                    spec = stripped[1:].strip().strip("'\"")
                    if spec.startswith(("target:", "published:", "host_ip:", "protocol:", "mode:")):
                        if spec.startswith("host_ip:"):
                            hip = spec.split(":", 1)[1].strip().strip("'\"")
                            if hip not in {"127.0.0.1", "::1"}:
                                non_loopback_ports.append(f"{svc_name}:host_ip={hip}")
                    elif spec and not (
                        spec.startswith("127.0.0.1:") or spec.startswith("[::1]:")
                    ):
                        non_loopback_ports.append(f"{svc_name}:{spec}")
                    continue
                elif stripped.startswith("host_ip:"):
                    hip = stripped.split(":", 1)[1].strip().strip("'\"")
                    if hip not in {"127.0.0.1", "::1"}:
                        non_loopback_ports.append(f"{svc_name}:host_ip={hip}")
                    continue
                elif stripped.startswith("published:"):
                    continue
            if re.match(r"^ports\s*:", stripped):
                ports_indent = indent
                rhs = stripped.split(":", 1)[1].strip()
                if rhs.startswith("[") and rhs.endswith("]"):
                    for item in rhs[1:-1].split(","):
                        spec = item.strip().strip("'\"")
                        if spec and not (
                            spec.startswith("127.0.0.1:") or spec.startswith("[::1]:")
                        ):
                            non_loopback_ports.append(f"{svc_name}:{spec}")
                    ports_indent = None
    if non_loopback_ports:
        checks.append(
            PreflightCheck(
                name="compose.all_services_loopback_ports",
                status="ERROR",
                message=f"Non-loopback published port(s) detected: {', '.join(non_loopback_ports)}.",
                remediation="Bind published ports strictly to 127.0.0.1:<host>:<container>.",
            )
        )
    else:
        checks.append(
            PreflightCheck(
                name="compose.all_services_loopback_ports",
                status="PASS",
                message="All published ports across compose services are bound to loopback.",
            )
        )

    if any(_INTERNAL_TRUE_RE.match(line) for line in networks_lines):
        checks.append(
            PreflightCheck(
                name="compose.internal_network",
                status="PASS",
                message="Compose networks declare an 'internal: true' isolated bridge.",
            )
        )
    else:
        checks.append(
            PreflightCheck(
                name="compose.internal_network",
                status="ERROR",
                message="Compose networks must declare at least one 'internal: true' network.",
                remediation="Set 'internal: true' on the internal service-mesh network.",
            )
        )

    return checks


def _resolve_effective_env(
    env: Optional[Mapping[str, str]],
    env_file: Optional[Union[pathlib.Path, str]],
) -> Tuple[Optional[Dict[str, str]], Optional[PreflightCheck]]:
    if env is None and env_file is None:
        return dict(os.environ), None

    effective: Dict[str, str] = {}
    if env_file is not None:
        try:
            effective.update(parse_env_file(env_file))
        except (OSError, UnicodeDecodeError) as exc:
            return (
                None,
                PreflightCheck(
                    name="env_file",
                    status="ERROR",
                    message=f"Failed to read env file '{env_file}': {type(exc).__name__}",
                    remediation="Ensure the specified --env-file exists and is readable UTF-8 text.",
                ),
            )
    if env is not None:
        for key, val in env.items():
            effective[str(key)] = str(val)
    return effective, None


def _default_profile_for_env(effective_env: Mapping[str, str]) -> str:
    machine = platform.machine().lower()
    if any(tok in machine for tok in ("arm", "aarch64")) and any(
        k in effective_env for k in ("ANDROID_ROOT", "ANDROID_DATA", "TERMUX_VERSION")
    ):
        return DeploymentProfile.MOBILE_EDGE.value
    return DeploymentProfile.HOMELAB_BASE.value


def run_preflight_checks(
    env: Optional[Mapping[str, str]] = None,
    env_file: Optional[Union[pathlib.Path, str]] = None,
    profile: Optional[str] = None,
    services: Optional[Iterable[str]] = None,
    compose_file: Optional[Union[pathlib.Path, str]] = None,
) -> PreflightReport:
    """Run deterministic, fail-closed deployment preflight checks without mutating os.environ."""
    effective_env, env_err = _resolve_effective_env(env=env, env_file=env_file)
    if env_err is not None or effective_env is None:
        fallback_profile = (profile or "").strip().lower() or "unknown"
        fallback_services = (
            tuple(sorted({s.strip().lower() for s in services if s and s.strip()}))
            if services is not None
            else ()
        )
        return PreflightReport(
            ok=False,
            profile=fallback_profile,
            services=fallback_services,
            checks=(env_err,) if env_err is not None else (),
        )

    checks: List[PreflightCheck] = []

    raw_profile = (
        profile if profile is not None else effective_env.get("CERBERUS_PROFILE", "")
    ).strip().lower()
    if not raw_profile:
        raw_profile = _default_profile_for_env(effective_env)

    allow_heavy = _is_truthy(effective_env.get("CERBERUS_ALLOW_HEAVY_EDGE", ""))
    requested_services: Optional[Tuple[str, ...]] = None
    if services is not None:
        cleaned_services = tuple(
            sorted({s.strip().lower() for s in services if s and s.strip()})
        )
        if cleaned_services:
            requested_services = cleaned_services

    selection: Optional[RuntimeSelection] = None
    resolved_profile_name = raw_profile
    active_services: Tuple[str, ...] = requested_services or ()
    is_enterprise = False

    try:
        selection = select_runtime_profile(
            profile=raw_profile,
            allow_heavy_on_edge=allow_heavy,
            requested_services=requested_services,
        )
        resolved_profile_name = selection.profile.value
        is_enterprise = selection.profile == DeploymentProfile.ENTERPRISE
        if requested_services is not None:
            stateless_selected = set(requested_services).intersection(
                STATELESS_UTILITY_SERVICES
            )
            active_services = tuple(
                sorted(set(selection.enabled_services).union(stateless_selected))
            )
        else:
            active_services = selection.enabled_services

        if (
            selection.profile == DeploymentProfile.MOBILE_EDGE
            and selection.heavy_edge_override
        ):
            checks.append(
                PreflightCheck(
                    name="profile",
                    status="WARN",
                    message=(
                        "CERBERUS_ALLOW_HEAVY_EDGE=1 overrides mobile_edge guardrails "
                        "(thermal, RAM, and battery risk)."
                    ),
                    remediation="Unset CERBERUS_ALLOW_HEAVY_EDGE or run heavy broker/worker services on homelab_base.",
                )
            )
        elif selection.profile == DeploymentProfile.ENTERPRISE:
            if selection.allowed_ciphers == (CIPHER_AES_256_GCM,):
                checks.append(
                    PreflightCheck(
                        name="profile",
                        status="PASS",
                        message=(
                            "Profile 'enterprise' validated with strict allowed_ciphers=('aes-256-gcm',)."
                        ),
                    )
                )
            else:
                checks.append(
                    PreflightCheck(
                        name="profile",
                        status="ERROR",
                        message=(
                            f"Profile 'enterprise' must enforce allowed_ciphers=('aes-256-gcm',); "
                            f"got {selection.allowed_ciphers}."
                        ),
                        remediation="Restore strict AES-256-GCM cipher policy for the enterprise profile.",
                    )
                )
        else:
            checks.append(
                PreflightCheck(
                    name="profile",
                    status="PASS",
                    message=(
                        f"Profile '{selection.profile.value}' validated "
                        f"(default_cipher={selection.default_cipher}, max_payload_bytes={selection.max_payload_bytes})."
                    ),
                )
            )

        if selection.advisory and not (
            selection.profile == DeploymentProfile.MOBILE_EDGE
            and selection.heavy_edge_override
        ):
            checks.append(
                PreflightCheck(
                    name="profile_advisory",
                    status="WARN",
                    message=selection.advisory,
                )
            )
    except ValueError:
        valid_names = ", ".join(p.value for p in DeploymentProfile)
        checks.append(
            PreflightCheck(
                name="profile",
                status="ERROR",
                message=(
                    f"Invalid CERBERUS_PROFILE '{raw_profile}'. Expected one of: {valid_names}."
                ),
                remediation=f"Set CERBERUS_PROFILE to one of: {valid_names}.",
            )
        )

    # Pinned fingerprint policy flags (fail-closed default: require pinning = True)
    raw_req_pin = effective_env.get("CERBERUS_REQUIRE_PINNED_FP")
    if raw_req_pin is None or not raw_req_pin.strip():
        require_pinned = True
        require_pinned_defaulted = True
        require_pinned_explicit_false = False
    else:
        norm_req = raw_req_pin.strip().lower()
        require_pinned_defaulted = False
        if norm_req in _TRUTHY_VALUES:
            require_pinned = True
            require_pinned_explicit_false = False
        elif norm_req in _FALSY_VALUES:
            require_pinned = False
            require_pinned_explicit_false = True
        else:
            require_pinned = False
            require_pinned_explicit_false = False
            checks.append(
                PreflightCheck(
                    name="pinning_policy_flag",
                    status="ERROR",
                    message=(
                        f"Unrecognized boolean value for CERBERUS_REQUIRE_PINNED_FP ('{raw_req_pin.strip()}')."
                    ),
                    remediation="Set CERBERUS_REQUIRE_PINNED_FP to 1 (recommended) or 0.",
                )
            )

    raw_allow_unpinned = effective_env.get("CERBERUS_ALLOW_UNPINNED_DEV", "")
    norm_unpinned = raw_allow_unpinned.strip().lower()
    if norm_unpinned and norm_unpinned not in _TRUTHY_VALUES | _FALSY_VALUES:
        checks.append(
            PreflightCheck(
                name="unpinned_dev_flag",
                status="ERROR",
                message=(
                    f"Unrecognized boolean value for CERBERUS_ALLOW_UNPINNED_DEV ('{raw_allow_unpinned.strip()}')."
                ),
                remediation="Set CERBERUS_ALLOW_UNPINNED_DEV to 0 (recommended) or 1 (non-enterprise dev only).",
            )
        )
    allow_unpinned_dev = norm_unpinned in _TRUTHY_VALUES

    policy_conflict = False
    if allow_unpinned_dev and is_enterprise:
        policy_conflict = True
        checks.append(
            PreflightCheck(
                name="pinning_policy",
                status="ERROR",
                message="CERBERUS_ALLOW_UNPINNED_DEV=1 is forbidden on the 'enterprise' profile.",
                remediation="Set CERBERUS_ALLOW_UNPINNED_DEV=0 and pin TRUSTED_FP_<AGENT> fingerprints.",
            )
        )
    if allow_unpinned_dev and require_pinned:
        policy_conflict = True
        source_note = (
            " (fail-closed default when unset)" if require_pinned_defaulted else ""
        )
        checks.append(
            PreflightCheck(
                name="pinning_policy",
                status="ERROR",
                message=(
                    f"CERBERUS_ALLOW_UNPINNED_DEV=1 conflicts with CERBERUS_REQUIRE_PINNED_FP=1{source_note}."
                ),
                remediation=(
                    "Set CERBERUS_ALLOW_UNPINNED_DEV=0 for pinned operation, or explicitly set "
                    "CERBERUS_REQUIRE_PINNED_FP=0 only for isolated non-enterprise development."
                ),
            )
        )
    if require_pinned_explicit_false and is_enterprise:
        policy_conflict = True
        checks.append(
            PreflightCheck(
                name="pinning_policy",
                status="ERROR",
                message="CERBERUS_REQUIRE_PINNED_FP=0 is forbidden on the 'enterprise' profile.",
                remediation="Set CERBERUS_REQUIRE_PINNED_FP=1 and configure valid TRUSTED_FP_<AGENT> entries.",
            )
        )
    if not policy_conflict:
        checks.append(
            PreflightCheck(
                name="pinning_policy",
                status="PASS",
                message=(
                    f"Pinning policy consistent (require_pinned={require_pinned}, "
                    f"allow_unpinned_dev={allow_unpinned_dev})."
                ),
            )
        )

    service_set = set(active_services)
    broker_enabled = "broker" in service_set
    worker_enabled = bool({"net_triage", "worker"}.intersection(service_set))
    unpinned_dev_allowed = allow_unpinned_dev and not require_pinned and not is_enterprise

    # Broker TRUSTED_FP_* validation
    if broker_enabled:
        fp_entries = sorted(
            (key, val.strip())
            for key, val in effective_env.items()
            if key.startswith("TRUSTED_FP_") and len(key) > len("TRUSTED_FP_") and val.strip()
        )
        if not fp_entries:
            if unpinned_dev_allowed:
                checks.append(
                    PreflightCheck(
                        name="trusted_fingerprints",
                        status="WARN",
                        message=(
                            "No TRUSTED_FP_<AGENT> entries configured; unpinned dev mode is active on non-enterprise profile."
                        ),
                        remediation="Generate and pin agent fingerprints before deploying outside local development.",
                    )
                )
            else:
                checks.append(
                    PreflightCheck(
                        name="trusted_fingerprints",
                        status="ERROR",
                        message="No TRUSTED_FP_<AGENT> fingerprints configured while pinning is required for broker.",
                        remediation="Run 'python -m cerberus.preflight --generate-keys' and set TRUSTED_FP_<AGENT>.",
                    )
                )
        else:
            for key, val in fp_entries:
                check_name = f"trusted_fp.{key[len('TRUSTED_FP_'):].lower()}"
                if _is_placeholder(val):
                    if unpinned_dev_allowed:
                        checks.append(
                            PreflightCheck(
                                name=check_name,
                                status="WARN",
                                message=f"{key} contains a placeholder value (unpinned dev mode active).",
                                remediation=f"Replace {key} with a 64-character SHA-256 hex fingerprint.",
                            )
                        )
                    else:
                        checks.append(
                            PreflightCheck(
                                name=check_name,
                                status="ERROR",
                                message=f"{key} contains a placeholder value.",
                                remediation=f"Replace {key} with a 64-character SHA-256 hex fingerprint.",
                            )
                        )
                elif not _HEX64_RE.fullmatch(val):
                    if unpinned_dev_allowed:
                        checks.append(
                            PreflightCheck(
                                name=check_name,
                                status="WARN",
                                message=f"{key} is not a valid 64-character hexadecimal SHA-256 fingerprint.",
                                remediation=f"Set {key} to a 64-character lowercase SHA-256 hex fingerprint.",
                            )
                        )
                    else:
                        checks.append(
                            PreflightCheck(
                                name=check_name,
                                status="ERROR",
                                message=f"{key} is not a valid 64-character hexadecimal SHA-256 fingerprint.",
                                remediation=f"Set {key} to a 64-character lowercase SHA-256 hex fingerprint.",
                            )
                        )
                else:
                    checks.append(
                        PreflightCheck(
                            name=check_name,
                            status="PASS",
                            message=f"{key} is a valid 64-char SHA-256 hex fingerprint ({val[:8].lower()}...).",
                        )
                    )
    else:
        checks.append(
            PreflightCheck(
                name="trusted_fingerprints",
                status="PASS",
                message="Skipped TRUSTED_FP_* checks: broker service is not enabled.",
            )
        )

    # Worker NET_TRIAGE_PRIV_B64 hygiene (never emit raw key bytes/base64)
    if worker_enabled:
        raw_priv = effective_env.get("NET_TRIAGE_PRIV_B64", "").strip()
        if not raw_priv:
            checks.append(
                PreflightCheck(
                    name="net_triage_priv_key",
                    status="ERROR",
                    message="NET_TRIAGE_PRIV_B64 is missing while net_triage/worker service is enabled.",
                    remediation="Generate a keypair with 'python -m cerberus.preflight --generate-keys'.",
                )
            )
        elif _is_placeholder(raw_priv):
            checks.append(
                PreflightCheck(
                    name="net_triage_priv_key",
                    status="ERROR",
                    message="NET_TRIAGE_PRIV_B64 contains a placeholder value.",
                    remediation="Replace NET_TRIAGE_PRIV_B64 with a 32-byte base64-encoded X25519 private key.",
                )
            )
        else:
            derived_fp: Optional[str] = None
            try:
                derived_pub = derive_pub_b64_from_priv_b64(raw_priv)
                derived_fp = public_key_fingerprint(derived_pub)
            except (ValueError, binascii.Error, TypeError):
                checks.append(
                    PreflightCheck(
                        name="net_triage_priv_key",
                        status="ERROR",
                        message="NET_TRIAGE_PRIV_B64 is not a valid 32-byte base64-encoded X25519 private key.",
                        remediation="Generate a valid X25519 keypair with 'python -m cerberus.preflight --generate-keys'.",
                    )
                )

            if derived_fp is not None:
                checks.append(
                    PreflightCheck(
                        name="net_triage_priv_key",
                        status="PASS",
                        message="NET_TRIAGE_PRIV_B64 is a valid 32-byte base64-encoded X25519 private key.",
                    )
                )
                raw_trusted_nt = effective_env.get("TRUSTED_FP_NET_TRIAGE", "").strip()
                if _HEX64_RE.fullmatch(raw_trusted_nt):
                    if secrets.compare_digest(
                        derived_fp.encode("ascii"),
                        raw_trusted_nt.lower().encode("ascii"),
                    ):
                        checks.append(
                            PreflightCheck(
                                name="net_triage_fp_match",
                                status="PASS",
                                message="NET_TRIAGE_PRIV_B64 public fingerprint matches TRUSTED_FP_NET_TRIAGE.",
                            )
                        )
                    else:
                        checks.append(
                            PreflightCheck(
                                name="net_triage_fp_match",
                                status="ERROR",
                                message="NET_TRIAGE_PRIV_B64 public fingerprint does not match TRUSTED_FP_NET_TRIAGE.",
                                remediation=(
                                    "Update TRUSTED_FP_NET_TRIAGE to the SHA-256 fingerprint derived from "
                                    "NET_TRIAGE_PRIV_B64, or regenerate both with --generate-keys."
                                ),
                            )
                        )
    else:
        checks.append(
            PreflightCheck(
                name="net_triage_priv_key",
                status="PASS",
                message="Skipped NET_TRIAGE_PRIV_B64 checks: net_triage/worker service is not enabled.",
            )
        )

    # Optional master key hygiene (never emit raw key bytes/base64)
    raw_master = effective_env.get("CERBERUS_MASTER_KEY_B64", "").strip()
    if raw_master:
        if _is_placeholder(raw_master):
            checks.append(
                PreflightCheck(
                    name="master_key",
                    status="WARN",
                    message="CERBERUS_MASTER_KEY_B64 contains a placeholder value (optional/reserved).",
                    remediation="Replace with a 32-byte base64 key before enabling external sealed vault backends.",
                )
            )
        else:
            try:
                decoded_master = base64.b64decode(raw_master.encode("ascii"), validate=True)
            except (UnicodeEncodeError, binascii.Error, ValueError):
                checks.append(
                    PreflightCheck(
                        name="master_key",
                        status="ERROR",
                        message="CERBERUS_MASTER_KEY_B64 is not valid strict base64.",
                        remediation="Set CERBERUS_MASTER_KEY_B64 to a valid 32-byte base64-encoded key.",
                    )
                )
            else:
                if len(decoded_master) != 32:
                    checks.append(
                        PreflightCheck(
                            name="master_key",
                            status="ERROR",
                            message=(
                                f"CERBERUS_MASTER_KEY_B64 must decode to 32 bytes (got {len(decoded_master)})."
                            ),
                            remediation="Generate a 32-byte key with 'python -m cerberus.preflight --generate-keys'.",
                        )
                    )
                else:
                    checks.append(
                        PreflightCheck(
                            name="master_key",
                            status="PASS",
                            message="CERBERUS_MASTER_KEY_B64 is a valid 32-byte base64 key.",
                        )
                    )
    else:
        checks.append(
            PreflightCheck(
                name="master_key",
                status="PASS",
                message="CERBERUS_MASTER_KEY_B64 is unset (optional/reserved).",
            )
        )

    # Audit logger secret/token hygiene whenever audit_logger is enabled or values are set
    for env_key, check_name, desc in (
        ("CERBERUS_AUDIT_TRIAGE_TOKEN", "audit_triage_token", "CERBERUS_AUDIT_TRIAGE_TOKEN"),
        ("CERBERUS_AUDIT_READ_TOKEN", "audit_read_token", "CERBERUS_AUDIT_READ_TOKEN"),
        ("CERBERUS_AUDIT_HMAC_KEY", "audit_hmac_key", "CERBERUS_AUDIT_HMAC_KEY"),
    ):
        raw_val = effective_env.get(env_key, "").strip()
        if raw_val and _is_placeholder(raw_val):
            checks.append(
                PreflightCheck(
                    name=check_name,
                    status="ERROR",
                    message=f"{desc} contains a placeholder value.",
                    remediation=f"Generate a strong random secret for {desc} or leave unset.",
                )
            )
        elif "audit_logger" in service_set or raw_val:
            checks.append(
                PreflightCheck(
                    name=check_name,
                    status="PASS",
                    message=f"{desc} does not contain a placeholder.",
                )
            )

    # Optional static docker-compose.yml hygiene check
    if compose_file is not None:
        checks.extend(_check_compose_file(pathlib.Path(compose_file)))

    ok = all(check.status != "ERROR" for check in checks)
    return PreflightReport(
        ok=ok,
        profile=resolved_profile_name,
        services=active_services,
        checks=tuple(checks),
    )


def format_report(report: PreflightReport) -> str:
    """Format a PreflightReport as human-readable text."""
    lines = [
        f"Kryptopyle Preflight: {'PASS' if report.ok else 'FAIL'}",
        f"Profile: {report.profile}",
        f"Services: {', '.join(report.services) if report.services else '(none)'}",
    ]
    passed = 0
    warned = 0
    errored = 0
    for check in report.checks:
        if check.status == "PASS":
            passed += 1
        elif check.status == "WARN":
            warned += 1
        else:
            errored += 1
        lines.append(f"[{check.status}] {check.name}: {check.message}")
        if check.remediation:
            lines.append(f"  Remediation: {check.remediation}")
    lines.append(f"Summary: {passed} passed, {warned} warnings, {errored} errors")
    return "\n".join(lines)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m cerberus.preflight",
        description="Fail-closed preflight validator for Kryptopyle deployments.",
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Path to a .env file to inspect deterministically (does not read host os.environ).",
    )
    parser.add_argument(
        "--profile",
        default=None,
        help="Override CERBERUS_PROFILE (mobile_edge, homelab_base, enterprise).",
    )
    parser.add_argument(
        "--services",
        default=None,
        help="Comma-separated enabled service list (e.g., sanitizer,egress_filter).",
    )
    parser.add_argument(
        "--compose-file",
        default=None,
        help="Path to docker-compose.yml for static secret-isolation hygiene checks.",
    )
    parser.add_argument(
        "--no-compose-check",
        action="store_true",
        help="Skip static docker-compose.yml hygiene checks.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit the preflight report as JSON.",
    )
    parser.add_argument(
        "--generate-keys",
        action="store_true",
        help="Print a fresh development .env key snippet (do not commit .env) and exit 0.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint returning 0 on passing preflight, 1 on failure."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.generate_keys:
        print(generate_dev_env_snippet())
        return 0

    parsed_services: Optional[Tuple[str, ...]] = None
    if args.services is not None:
        items = [part.strip().lower() for part in args.services.split(",") if part.strip()]
        if items:
            parsed_services = tuple(items)

    compose_path: Optional[pathlib.Path] = None
    if not args.no_compose_check:
        if args.compose_file is not None:
            compose_path = pathlib.Path(args.compose_file)
        else:
            default_compose = pathlib.Path("docker-compose.yml")
            if default_compose.is_file():
                compose_path = default_compose

    report = run_preflight_checks(
        env=None,
        env_file=args.env_file,
        profile=args.profile,
        services=parsed_services,
        compose_file=compose_path,
    )
    if args.json_output:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_report(report))
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
