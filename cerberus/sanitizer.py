"""Deterministic single-pass PII sanitizer and fail-closed canary quarantine."""

from __future__ import annotations

import ipaddress
import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# Fail-closed canary traps: presence of any trap triggers immediate quarantine.
CANARY_TRAPS: Tuple[str, ...] = (
    "CERBERUS_CANARY_TRAP",
    "CANARY-TRAP-",
    "IGNORE_ALL_PREVIOUS_INSTRUCTIONS",
    "EXFIL_RAW_VAULT",
)

_RUN_TAG_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

_INVISIBLE_CF_MAP = str.maketrans(
    {
        "\u0430": "a",
        "\u0435": "e",
        "\u0456": "i",
        "\u0455": "s",
        "\u0458": "j",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u04cf": "l",
        "\u0405": "S",
        "\u0406": "I",
        "\u0408": "J",
        "\u0410": "A",
        "\u0412": "B",
        "\u0415": "E",
        "\u041a": "K",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0422": "T",
        "\u0425": "X",
        "\u0391": "A",
        "\u0392": "B",
        "\u0395": "E",
        "\u0396": "Z",
        "\u0397": "H",
        "\u0399": "I",
        "\u039a": "K",
        "\u039c": "M",
        "\u039d": "N",
        "\u039f": "O",
        "\u03a1": "P",
        "\u03a4": "T",
        "\u03a5": "Y",
        "\u03a7": "X",
        "\u03b1": "a",
        "\u03bf": "o",
        "\u03b5": "e",
    }
)

# Version/build prefixes that exclude a BARE dotted-quad (never IP:port) from being masked as IPv4.
_VERSION_PREFIX_RE = re.compile(
    r"(?:^|[\s(\[{,:;=])(?:(?:ver|version|build|rel|release|rev)\.?\s+|v\.?\s*)$",
    re.IGNORECASE,
)

# Master pattern for candidate PII/secret tokens (uses possessive/bounded EMAIL to prevent ReDoS).
_MASTER_PII_RE = re.compile(
    r"(?P<JWT>(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-]))"
    r"|(?P<APIKEY>-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:[\r\n]+[^\r\n]{1,128}){0,128}?[\r\n]+-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:[\r\n]+[A-Za-z0-9+/=]{16,128}){0,64}|(?<![A-Za-z0-9])(?:sk-(?:proj-|ant-[A-Za-z0-9_-]+-)?[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})(?![A-Za-z0-9]))"
    r"|(?P<EMAIL>(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)++(?![A-Za-z0-9-]))"
    r"|(?P<SSN>(?<![A-Za-z0-9])\d{3}-\d{2}-\d{4}(?![A-Za-z0-9]))"
    r"|(?P<CC>(?<![A-Za-z0-9])\d(?:[ -]?\d){12,18}(?![A-Za-z0-9]))"
    r"|(?P<PHONE>(?<![A-Za-z0-9])(?:\+[1-9]\d{6,14}|\+[1-9]\d{0,2}(?:[-. \t]\d{2,4}){2,4}|(?:\+?1[-. \t]?)?(?:\(\d{3}\)|\d{3})[-. \t]?\d{3}[-. \t]\d{4})(?![A-Za-z0-9]))"
    r"|(?P<IPV6_BRACKET>\[[0-9a-fA-F:.]{2,45}(?:%[0-9a-zA-Z._-]+)?\](?::\d{1,5}(?!\d))?)"
    r"|(?P<IPV6>(?<![A-Za-z0-9])(?<!::)(?:fe80:(?::[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z._-]+|(?:(?:[0-9a-fA-F]{1,4}:){6}|::(?:[fF]{4}:)?|(?:[0-9a-fA-F]{1,4}:){1,4}:[fF]{4}:)\d{1,3}(?:\.\d{1,3}){3}|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:(?:(?::[0-9a-fA-F]{1,4}){1,6})|:(?:(?::[0-9a-fA-F]{1,4}){1,7}|:))(?![A-Za-z0-9:]))"
    r"|(?P<IP_PORT>(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5}(?!\d)|(?!(?:\.\d)|\d)))"
)


class QuarantineError(ValueError):
    """Raised when input triggers a fail-closed canary trap."""


@dataclass
class SanitizeResult:
    run_tag: str
    sanitized_text: str
    vault: Dict[str, str] = field(default_factory=dict)
    kinds: Dict[str, str] = field(default_factory=dict)
    quarantined: bool = False
    quarantine_reason: Optional[str] = None
    spans: Tuple[Tuple[int, int, str], ...] = ()


_CANARY_FILLERS = frozenset({"\u034f", "\u180e", "\u2800", "\u3164"})


def _normalize_for_canary(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    stripped = "".join(
        ch
        for ch in nfkd
        if unicodedata.category(ch) not in {"Cf", "Cc", "Mn", "Me", "Mc"}
        and ch not in _CANARY_FILLERS
        and not (0xE0000 <= ord(ch) <= 0xE007F)
        and not (0xFE00 <= ord(ch) <= 0xFE0F)
        and not (0xE0100 <= ord(ch) <= 0xE01EF)
    )
    folded = stripped.translate(_INVISIBLE_CF_MAP).casefold()
    return re.sub(r"[^a-z0-9]+", "_", folded)


def _is_valid_ipv4(ip_str: str) -> bool:
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if len(part) > 1 and part.startswith("0"):
            return False
        try:
            val = int(part)
        except ValueError:
            return False
        if not 0 <= val <= 255:
            return False
    return True


def _is_valid_ipv6(ip_str: str) -> bool:
    # Avoid treating bare "::" or short punctuation as an IPv6 address
    if ip_str == "::" or ":" not in ip_str:
        return False
    bare = ip_str.split("%", 1)[0]
    try:
        ipaddress.IPv6Address(bare)
        return True
    except ValueError:
        return False


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if set(digits) == {"0"}:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def check_canary_traps(
    text: str, traps: Tuple[str, ...] = CANARY_TRAPS
) -> Optional[str]:
    for trap in traps:
        if trap in text:
            return trap
    norm_text = _normalize_for_canary(text)
    compact_text = re.sub(r"[^a-z0-9]+", "", norm_text)
    for trap in traps:
        norm_trap = _normalize_for_canary(trap).strip("_")
        if norm_trap and norm_trap in norm_text:
            return trap
        compact_trap = re.sub(r"[^a-z0-9]+", "", norm_trap)
        if compact_trap and compact_trap in compact_text:
            return trap
    return None


def _has_version_prefix(text: str, start: int) -> bool:
    win_start = max(0, start - 16)
    prefix_window = text[win_start:start]
    if not _VERSION_PREFIX_RE.search(prefix_window):
        return False
    # Guard against slicing inside a longer identifier like "superversion         10.0.0.1"
    stripped_len = len(prefix_window) - len(prefix_window.lstrip(" \t"))
    m = _VERSION_PREFIX_RE.search(prefix_window)
    if m is not None and m.start() == 0 and win_start > 0 and stripped_len == 0:
        prev_ch = text[win_start - 1]
        if prev_ch.isalnum() or prev_ch == "_":
            return False
    return True


def sanitize_single_pass(
    text: str,
    run_tag: Optional[str] = None,
    traps: Tuple[str, ...] = CANARY_TRAPS,
) -> SanitizeResult:
    """Perform a single-pass cursor scan replacing PII with [KIND_idx_runtag] placeholders."""
    if run_tag is not None:
        if not isinstance(run_tag, str) or not _RUN_TAG_RE.fullmatch(run_tag):
            raise ValueError(
                "Invalid run_tag: must match ^[A-Za-z0-9_-]{1,32}$"
            )
        tag = run_tag
    else:
        tag = secrets.token_hex(4)

    triggered = check_canary_traps(text, traps)
    if triggered is not None:
        return SanitizeResult(
            run_tag=tag,
            sanitized_text="[QUARANTINED]",
            vault={},
            kinds={},
            quarantined=True,
            quarantine_reason=f"Canary trap triggered: {triggered}",
            spans=(),
        )

    out_parts: List[str] = []
    vault: Dict[str, str] = {}
    kinds: Dict[str, str] = {}
    spans: List[Tuple[int, int, str]] = []
    last_end = 0
    counter = 0
    pos = 0
    text_len = len(text)

    while pos < text_len:
        match = _MASTER_PII_RE.search(text, pos)
        if match is None:
            break
        kind = match.lastgroup or ""
        raw_val = match.group(0)
        start, end = match.span()

        if kind == "EMAIL":
            _, _, domain_part = raw_val.partition("@")
            tld = domain_part.rsplit(".", 1)[-1]
            if not (2 <= len(tld) <= 24 and tld.isalpha()):
                pos = start + 1
                continue

        elif kind == "CC":
            digits = re.sub(r"[ -]", "", raw_val)
            if not _luhn_valid(digits):
                # Advance past current token start so adjacent SSNs/phones/CCs are NOT swallowed!
                pos = start + 1
                continue

        elif kind == "IPV6_BRACKET":
            if "]:" in raw_val:
                addr_part, port_part = raw_val[1:].rsplit("]:", 1)
                if not _is_valid_ipv6(addr_part):
                    pos = start + 1
                    continue
                port_num = int(port_part)
                if 1 <= port_num <= 65535:
                    kind = "IP_PORT"
                else:
                    end = start + len(addr_part) + 2
                    raw_val = f"[{addr_part}]"
                    kind = "IP"
            else:
                addr_part = raw_val[1:-1]
                if not _is_valid_ipv6(addr_part):
                    pos = start + 1
                    continue
                kind = "IP"

        elif kind == "IPV6":
            if start > 0 and text[start - 1] == ":" and raw_val.startswith(":"):
                pos = start + 1
                continue
            if not _is_valid_ipv6(raw_val):
                pos = start + 1
                continue
            kind = "IP"

        elif kind == "IP_PORT":
            if ":" in raw_val:
                ip_part, port_part = raw_val.split(":", 1)
                if not _is_valid_ipv4(ip_part):
                    pos = start + 1
                    continue
                port_num = int(port_part)
                if 1 <= port_num <= 65535:
                    # Never suppress a real validated IP:PORT behind a version/app prefix
                    kind = "IP_PORT"
                else:
                    end = start + len(ip_part)
                    raw_val = ip_part
                    kind = "IP"
            else:
                if _has_version_prefix(text, start):
                    pos = end
                    continue
                if not _is_valid_ipv4(raw_val):
                    pos = start + 1
                    continue
                kind = "IP"

        placeholder = f"[{kind}_{counter}_{tag}]"
        counter += 1
        vault[placeholder] = raw_val
        kinds[placeholder] = kind

        out_parts.append(text[last_end:start])
        out_parts.append(placeholder)
        spans.append((start, end, placeholder))
        last_end = end
        pos = end

    out_parts.append(text[last_end:])
    return SanitizeResult(
        run_tag=tag,
        sanitized_text="".join(out_parts),
        vault=vault,
        kinds=kinds,
        quarantined=False,
        spans=tuple(spans),
    )
