"""Stateless model artifact format verifier & AI-BOM generator (OWASP LLM03)."""

from __future__ import annotations

import hashlib
import io
import json
import pickletools
import re
import secrets
import struct
import time
import zipfile
import zlib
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
        "root",
        "shell",
        "exec",
        "sudo",
        "db:write",
        "shell:exec",
        "fs:write_all",
        "fs:delete",
        "net:unrestricted_egress",
        "db:drop",
        "db:delete",
        "iam:admin",
    }
)

_HIGH_RISK_PERM_PREFIXES = (
    "shell:",
    "fs:write",
    "fs:delete",
    "iam:",
    "db:drop",
    "db:delete",
    "net:unrestricted",
    "exec:",
    "admin:",
    "system:",
    "process:",
    "secrets:",
    "code:",
    "sql:write",
)

_BLOCKED_ZIP_EXTENSIONS = (
    ".py",
    ".pyc",
    ".pyo",
    ".so",
    ".dll",
    ".dylib",
    ".pyd",
    ".sh",
    ".exe",
    ".bat",
    ".ps1",
)

_GGUF_SSTI_RE = re.compile(
    r"(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|__init__|__dict__|__base__|\|\s*attr\b|\\x5f|\{%\s*(?:import|macro|call)\b|_TemplateReference|\bcycler\b|\bjoiner\b|\bnamespace\b|\blipsum\b|os\.popen|\bsubprocess\b)",
    re.IGNORECASE,
)

_MAX_ZIP_ENTRIES = 256
_MAX_ZIP_UNCOMPRESSED_BYTES = 8 * 1024 * 1024
_MAX_SAFETENSORS_ELEMENTS = 10**12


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
                seen_names: set[str] = set()
                total_uncompressed = 0
                zip_bomb_hit = False
                for info in infos:
                    fname = info.filename
                    norm_name = fname.replace("\\", "/")
                    if (
                        norm_name.startswith("/")
                        or ".." in norm_name.split("/")
                        or re.match(r"^[A-Za-z]:", fname)
                    ):
                        issues.append(f"ZIP member '{fname}' uses unsafe path traversal")
                        continue
                    dedup_key = norm_name.lower()
                    if dedup_key in seen_names:
                        issues.append(f"ZIP archive contains duplicate member '{fname}'")
                        continue
                    seen_names.add(dedup_key)
                    lower_member = fname.lower()
                    if lower_member.endswith(_BLOCKED_ZIP_EXTENSIONS):
                        issues.append(f"ZIP archive contains executable/script member '{fname}'")
                    if zip_bomb_hit:
                        continue
                    # Stream-read in 64 KiB chunks and count actual bytes (never trust central-dir file_size)
                    chunks: List[bytes] = []
                    member_bytes_len = 0
                    with zf.open(info, "r") as member_fh:
                        while True:
                            chunk = member_fh.read(65536)
                            if not chunk:
                                break
                            member_bytes_len += len(chunk)
                            total_uncompressed += len(chunk)
                            if total_uncompressed > _MAX_ZIP_UNCOMPRESSED_BYTES:
                                issues.append(
                                    "ZIP archive actual uncompressed size exceeds limit (zip-bomb guard)"
                                )
                                zip_bomb_hit = True
                                break
                            chunks.append(chunk)
                    if zip_bomb_hit:
                        break
                    member_bytes = b"".join(chunks)
                    if _has_embedded_zip(member_bytes):
                        issues.append(f"ZIP member '{fname}' contains nested ZIP signature")
                    looks_pickle = (
                        lower_member.endswith((".pkl", ".pickle"))
                        or (
                            len(member_bytes) >= 2
                            and member_bytes[0] == 0x80
                            and 0 <= member_bytes[1] <= 5
                        )
                        or _looks_like_proto0_pickle(member_bytes)
                        or (self.allow_pickle_formats and member_bytes.endswith(b"."))
                    )
                    if looks_pickle:
                        for f_msg in self.scan_pickle_opcodes(member_bytes):
                            issues.append(f"Archive member '{fname}': {f_msg}")
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error, EOFError, OSError) as exc:
            issues.append(f"Malformed or unsupported ZIP model archive: {exc}")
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

        # 2. GGUF header inspection (reject polyglots, SSTI templates, and pickle-extension spoofing)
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
            else:
                if version in {2, 3}:
                    tensor_cnt, kv_cnt = struct.unpack("<QQ", raw_bytes[8:24])
                    hdr_len = 24
                else:
                    tensor_cnt, kv_cnt = struct.unpack("<II", raw_bytes[8:16])
                    hdr_len = 16
                if tensor_cnt > 10_000_000 or kv_cnt > 10_000_000:
                    issues.append("Suspicious GGUF header tensor/metadata count exceeds ceiling")
                trailing = raw_bytes[hdr_len:]
                if tensor_cnt == 0 and kv_cnt == 0 and any(trailing):
                    issues.append("GGUF declares zero tensors/KV pairs but carries non-zero trailing data")
                elif (tensor_cnt > 0 or kv_cnt > 0) and len(trailing) == 0:
                    issues.append("Truncated GGUF payload: header claims tensors or metadata with zero body bytes")
                if kv_cnt > 0 or any(trailing):
                    text_probe = trailing.decode("utf-8", errors="ignore")
                    if _GGUF_SSTI_RE.search(text_probe):
                        issues.append("Suspicious Jinja2/SSTI template expression detected in GGUF metadata")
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
            if not self.allow_pickle_formats:
                issues.append(
                    "Pickle serialization rejected by default; use Safetensors or GGUF"
                )
            issues.extend(self.scan_pickle_opcodes(raw_bytes))
            if has_zip_sig:
                issues.append("Polyglot artifact rejected: embedded ZIP archive inside pickle payload")
                self._scan_zip_archive(raw_bytes, issues)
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
                        if "__metadata__" in parsed:
                            md = parsed["__metadata__"]
                            if not isinstance(md, dict) or any(
                                not isinstance(k, str) or not isinstance(v, str)
                                for k, v in md.items()
                            ):
                                issues.append("Invalid Safetensors __metadata__ (expected dict[str, str])")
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
                            if (
                                not isinstance(shape, list)
                                or any(isinstance(d, bool) or not isinstance(d, int) or d < 0 for d in shape)
                            ):
                                issues.append(f"Missing or invalid Safetensors shape on '{t_name}'")
                            else:
                                elem_count = 1
                                shape_overflow = False
                                for dim in shape:
                                    elem_count *= dim
                                    if elem_count > _MAX_SAFETENSORS_ELEMENTS:
                                        issues.append(
                                            f"Safetensors shape product exceeds limit on '{t_name}'"
                                        )
                                        shape_overflow = True
                                        break
                                if not shape_overflow:
                                    expected_bytes = elem_count * _SAFETENSORS_DTYPE_BYTES[dtype]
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
                            elif start_off > prev_end:
                                issues.append(
                                    f"Gap in Safetensors data_offsets before '{t_name}' ({start_off - prev_end} bytes)"
                                )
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
