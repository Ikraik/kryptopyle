"""Stateless model artifact format verifier & AI-BOM generator (OWASP LLM03)."""

from __future__ import annotations

import hashlib
import io
import json
import math
import pickletools
import secrets
import struct
import time
import zipfile
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

_DANGEROUS_PICKLE_MODULES = frozenset(
    {
        "os",
        "posix",
        "nt",
        "subprocess",
        "sys",
        "builtins",
        "__builtin__",
        "socket",
        "webbrowser",
        "ctypes",
        "importlib",
        "pty",
        "commands",
        "runpy",
        "pickle",
        "marshal",
        "operator",
        "codecs",
    }
)

_DANGEROUS_PICKLE_OPCODES = frozenset(
    {
        "REDUCE",
        "INST",
        "OBJ",
        "NEWOBJ",
        "NEWOBJ_EX",
        "BUILD",
        "EXT1",
        "EXT2",
        "EXT4",
        "PERSID",
        "BINPERSID",
    }
)

_PICKLE_EXTENSIONS = (".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib")

_SAFETENSORS_DTYPE_BYTES: Dict[str, int] = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "F8_E5M2": 1,
    "F8_E4M3": 1,
    "I16": 2,
    "U16": 2,
    "F16": 2,
    "BF16": 2,
    "I32": 4,
    "U32": 4,
    "F32": 4,
    "I64": 8,
    "U64": 8,
    "F64": 8,
}

_HIGH_RISK_PLUGIN_PERMS = frozenset(
    {
        "*",
        "admin",
        "shell:exec",
        "fs:write_all",
        "net:unrestricted_egress",
        "db:drop",
        "db:delete",
        "iam:admin",
    }
)

_HIGH_RISK_PERM_PREFIXES = (
    "shell:",
    "fs:write",
    "iam:",
    "db:drop",
    "db:delete",
    "net:unrestricted",
    "exec:",
    "admin:",
)

_MAX_ZIP_ENTRIES = 256
_MAX_ZIP_UNCOMPRESSED_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class ModelArtifactReport:
    name: str
    detected_format: str
    sha256: str
    approved: bool
    owasp_llm_id: str
    issues: Tuple[str, ...] = ()
    tensor_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "detected_format": self.detected_format,
            "sha256": self.sha256,
            "approved": self.approved,
            "owasp_llm_id": self.owasp_llm_id,
            "issues": list(self.issues),
            "tensor_count": self.tensor_count,
        }


def _has_embedded_zip(raw_bytes: bytes) -> bool:
    return b"PK\x03\x04" in raw_bytes or b"PK\x05\x06" in raw_bytes


def _looks_like_proto0_pickle(raw_bytes: bytes) -> bool:
    if not raw_bytes:
        return False
    first = raw_bytes[0:1]
    if first in (b"c", b"(", b"}", b"S", b"I", b"g", b"p"):
        return raw_bytes.endswith(b".") or b"\n" in raw_bytes[:128]
    return False


class ArtifactFormatScanner:
    """Zero-execution binary header, ZIP checkpoint & static pickle opcode inspector."""

    def __init__(
        self,
        allow_pickle_formats: bool = False,
        max_safetensors_header_bytes: int = 16 * 1024 * 1024,
    ) -> None:
        self.allow_pickle_formats = allow_pickle_formats
        self.max_safetensors_header_bytes = max_safetensors_header_bytes

    @staticmethod
    def scan_pickle_opcodes(raw_bytes: bytes) -> List[str]:
        """Disassemble all concatenated pickle streams via pickletools without execution."""
        findings: List[str] = []
        stream = io.BytesIO(raw_bytes)
        total_len = len(raw_bytes)
        stream_count = 0

        try:
            while stream.tell() < total_len:
                stream_count += 1
                if stream_count > 1:
                    findings.append(
                        f"Concatenated multi-stream pickle detected (stream #{stream_count})"
                    )
                recent_strings: List[str] = []
                saw_stop = False
                for opcode, arg, _pos in pickletools.genops(stream):
                    opname = opcode.name
                    if isinstance(arg, str):
                        recent_strings.append(arg)
                        if len(recent_strings) > 4:
                            recent_strings.pop(0)

                    if opname == "GLOBAL" and isinstance(arg, str):
                        mod_name = arg.split()[0].split(".")[0]
                        if mod_name in _DANGEROUS_PICKLE_MODULES:
                            findings.append(f"Dangerous pickle GLOBAL module '{arg}'")
                        else:
                            findings.append(f"Arbitrary pickle GLOBAL callable '{arg}'")
                    elif opname == "STACK_GLOBAL":
                        target = (
                            ".".join(recent_strings[-2:])
                            if len(recent_strings) >= 2
                            else "<dynamic>"
                        )
                        findings.append(f"Dynamic pickle STACK_GLOBAL callable '{target}'")
                    elif opname in _DANGEROUS_PICKLE_OPCODES:
                        findings.append(
                            f"Executable pickle construction/extension opcode '{opname}'"
                        )
                    elif opname == "STOP":
                        saw_stop = True
                if not saw_stop:
                    findings.append("Unterminated pickle stream missing STOP opcode")
                    break
        except Exception as exc:
            findings.append(f"Malformed pickle stream: {exc}")
        return findings

    def _scan_zip_archive(self, raw_bytes: bytes, issues: List[str]) -> str:
        if not self.allow_pickle_formats:
            issues.append(
                "ZIP-based model archive (PyTorch/pickle container) rejected by default; use Safetensors or GGUF"
            )
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
                infos = zf.infolist()
                if len(infos) > _MAX_ZIP_ENTRIES:
                    issues.append(
                        f"ZIP archive entry count {len(infos)} exceeds limit {_MAX_ZIP_ENTRIES}"
                    )
                    return "zip_archive"
                total_uncompressed = 0
                for info in infos:
                    if info.file_size < 0 or info.file_size > _MAX_ZIP_UNCOMPRESSED_BYTES:
                        issues.append(
                            f"ZIP member '{info.filename}' exceeds uncompressed size limit"
                        )
                        continue
                    total_uncompressed += info.file_size
                    if total_uncompressed > _MAX_ZIP_UNCOMPRESSED_BYTES:
                        issues.append("ZIP archive total uncompressed size exceeds limit (zip-bomb guard)")
                        break
                    if info.filename.lower().endswith((".pkl", ".pickle")):
                        member_bytes = zf.read(info)
                        for f_msg in self.scan_pickle_opcodes(member_bytes):
                            issues.append(f"Archive member '{info.filename}': {f_msg}")
        except zipfile.BadZipFile as exc:
            issues.append(f"Malformed ZIP model archive: {exc}")
        return "pytorch_zip"

    def scan_bytes(
        self,
        name: str,
        raw_bytes: bytes,
        expected_sha256: Optional[str] = None,
    ) -> ModelArtifactReport:
        digest = hashlib.sha256(raw_bytes).hexdigest()
        issues: List[str] = []
        lower_name = name.lower()

        if expected_sha256 is not None and not secrets.compare_digest(
            digest.encode("utf-8"), expected_sha256.strip().lower().encode("utf-8")
        ):
            issues.append(
                f"SHA-256 digest mismatch (expected {expected_sha256.strip().lower()}, got {digest})"
            )

        # 1. ZIP / PyTorch checkpoint detection (including polyglots starting with GGUF/Safetensors magic)
        has_zip_sig = _has_embedded_zip(raw_bytes)
        if raw_bytes[:4] == b"PK\x03\x04" or raw_bytes[:4] == b"PK\x05\x06":
            fmt = self._scan_zip_archive(raw_bytes, issues)
            return ModelArtifactReport(
                name=name,
                detected_format=fmt,
                sha256=digest,
                approved=(len(issues) == 0),
                owasp_llm_id="LLM03:2025" if issues else "NONE",
                issues=tuple(issues),
            )

        # 2. GGUF header inspection (reject polyglots and pickle-extension spoofing)
        if raw_bytes[:4] == b"GGUF" and len(raw_bytes) >= 8:
            if lower_name.endswith(_PICKLE_EXTENSIONS):
                issues.append("Extension mismatch: pickle/checkpoint filename claims GGUF header")
            if has_zip_sig:
                issues.append("Polyglot artifact rejected: embedded ZIP archive inside GGUF payload")
            version = struct.unpack("<I", raw_bytes[4:8])[0]
            if version not in {1, 2, 3}:
                issues.append(f"Unsupported GGUF format version {version}")
            elif version in {2, 3} and len(raw_bytes) < 24:
                issues.append("Truncated GGUF v2/v3 header (expected >= 24 bytes)")
            elif version == 1 and len(raw_bytes) < 16:
                issues.append("Truncated GGUF v1 header (expected >= 16 bytes)")
            return ModelArtifactReport(
                name=name,
                detected_format="gguf",
                sha256=digest,
                approved=(len(issues) == 0),
                owasp_llm_id="LLM03:2025" if issues else "NONE",
                issues=tuple(issues),
            )

        # 3. Raw pickle detection (protocols 0-5, including PROTO 0 \x80\x00 and extension hints)
        is_pickle = (
            (len(raw_bytes) >= 2 and raw_bytes[0] == 0x80 and 0 <= raw_bytes[1] <= 5)
            or lower_name.endswith(_PICKLE_EXTENSIONS)
            or _looks_like_proto0_pickle(raw_bytes)
        )
        if is_pickle:
            if has_zip_sig:
                self._scan_zip_archive(raw_bytes, issues)
            else:
                if not self.allow_pickle_formats:
                    issues.append(
                        "Pickle serialization rejected by default; use Safetensors or GGUF"
                    )
                issues.extend(self.scan_pickle_opcodes(raw_bytes))
            return ModelArtifactReport(
                name=name,
                detected_format="pickle",
                sha256=digest,
                approved=(len(issues) == 0),
                owasp_llm_id="LLM03:2025",
                issues=tuple(issues),
            )

        # 4. Safetensors strict structural inspection
        if len(raw_bytes) >= 10:
            header_len = struct.unpack("<Q", raw_bytes[:8])[0]
            if 2 <= header_len <= min(
                self.max_safetensors_header_bytes, len(raw_bytes) - 8
            ):
                header_slice = raw_bytes[8 : 8 + header_len]
                if header_slice.startswith(b"{"):
                    if has_zip_sig:
                        issues.append(
                            "Polyglot artifact rejected: embedded ZIP archive inside Safetensors payload"
                        )
                    try:
                        parsed = json.loads(header_slice.decode("utf-8"))
                    except RecursionError:
                        issues.append("Safetensors JSON header exceeded recursion depth ceiling")
                        return ModelArtifactReport(
                            name=name,
                            detected_format="safetensors",
                            sha256=digest,
                            approved=False,
                            owasp_llm_id="LLM03:2025",
                            issues=tuple(issues),
                        )
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        parsed = None

                    if isinstance(parsed, dict):
                        payload_len = len(raw_bytes) - 8 - header_len
                        tensors = [k for k in parsed.keys() if k != "__metadata__"]
                        if not tensors:
                            issues.append("Safetensors header contains zero tensors")
                        intervals: List[Tuple[int, int, str]] = []
                        for t_name in tensors:
                            meta = parsed[t_name]
                            if not isinstance(meta, dict):
                                issues.append(f"Invalid Safetensors tensor descriptor '{t_name}'")
                                continue
                            dtype = meta.get("dtype")
                            offsets = meta.get("data_offsets")
                            shape = meta.get("shape")
                            if not isinstance(dtype, str) or dtype not in _SAFETENSORS_DTYPE_BYTES:
                                issues.append(f"Invalid Safetensors dtype '{dtype}' on '{t_name}'")
                                continue
                            if (
                                not isinstance(offsets, list)
                                or len(offsets) != 2
                                or any(isinstance(v, bool) or not isinstance(v, int) for v in offsets)
                            ):
                                issues.append(f"Invalid Safetensors data_offsets on '{t_name}'")
                                continue
                            start_off, end_off = offsets
                            if start_off < 0 or end_off < start_off or end_off > payload_len:
                                issues.append(
                                    f"Out-of-bounds Safetensors data_offsets {offsets} on '{t_name}' (payload={payload_len})"
                                )
                                continue
                            if shape is not None:
                                if (
                                    not isinstance(shape, list)
                                    or any(isinstance(d, bool) or not isinstance(d, int) or d < 0 for d in shape)
                                ):
                                    issues.append(f"Invalid Safetensors shape on '{t_name}'")
                                else:
                                    expected_bytes = math.prod(shape) * _SAFETENSORS_DTYPE_BYTES[dtype]
                                    if (end_off - start_off) != expected_bytes:
                                        issues.append(
                                            f"Safetensors byte length mismatch on '{t_name}' (expected {expected_bytes}, got {end_off - start_off})"
                                        )
                            intervals.append((start_off, end_off, t_name))

                        intervals.sort(key=lambda item: (item[0], item[1]))
                        prev_end = 0
                        for start_off, end_off, t_name in intervals:
                            if start_off < prev_end:
                                issues.append(f"Overlapping Safetensors data_offsets on '{t_name}'")
                            prev_end = max(prev_end, end_off)
                        if intervals and prev_end < payload_len:
                            issues.append(
                                f"Unreferenced trailing bytes after Safetensors tensor data ({payload_len - prev_end} bytes)"
                            )

                        return ModelArtifactReport(
                            name=name,
                            detected_format="safetensors",
                            sha256=digest,
                            approved=(len(issues) == 0),
                            owasp_llm_id="LLM03:2025" if issues else "NONE",
                            issues=tuple(issues),
                            tensor_count=len(tensors),
                        )

        if has_zip_sig:
            issues.append("Unrecognized container with embedded ZIP signature")
        issues.append("Unrecognized model serialization header")
        return ModelArtifactReport(
            name=name,
            detected_format="unknown",
            sha256=digest,
            approved=False,
            owasp_llm_id="LLM03:2025",
            issues=tuple(issues),
        )

    @staticmethod
    def validate_plugin_scopes(
        plugins: Mapping[str, Iterable[str]],
    ) -> Tuple[bool, List[str]]:
        issues: List[str] = []
        for plugin_name, perms in plugins.items():
            for perm in perms:
                norm = perm.strip().lower()
                if (
                    norm in _HIGH_RISK_PLUGIN_PERMS
                    or norm.endswith(":*")
                    or norm.startswith(_HIGH_RISK_PERM_PREFIXES)
                ):
                    issues.append(
                        f"Plugin '{plugin_name}' requests restricted scope '{perm}'"
                    )
        return (len(issues) == 0), issues

    def build_ai_bom(
        self,
        system_name: str,
        artifacts: Sequence[ModelArtifactReport],
        plugins: Optional[Mapping[str, Iterable[str]]] = None,
        license_id: str = "PolyForm-Noncommercial-1.0.0",
    ) -> Dict[str, Any]:
        plugin_map = {k: sorted(v) for k, v in (plugins or {}).items()}
        plugins_ok, plugin_issues = self.validate_plugin_scopes(plugin_map)
        artifacts_ok = len(artifacts) > 0 and all(a.approved for a in artifacts)
        return {
            "bom_format": "Kryptopyle-AI-BOM-v1",
            "generated_at": int(time.time()),
            "system_name": system_name,
            "license": license_id,
            "nist_ai_rmf_functions": ["GOVERN", "MAP"],
            "approved": bool(artifacts_ok and plugins_ok),
            "artifacts": [a.to_dict() for a in artifacts],
            "plugins": plugin_map,
            "plugin_issues": plugin_issues,
        }
