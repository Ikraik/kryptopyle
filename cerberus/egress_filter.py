"""Stateless post-LLM output sink validator blocking XSS, SQLi, Shelli, and SSRF (OWASP LLM05)."""

from __future__ import annotations

import html
import ipaddress
import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import urlparse

_XSS_RE = re.compile(
    r"(?:<\s*(?:script|iframe|object|embed|base)\b"
    r"|<\s*meta\b[^>]*http-equiv\s*=\s*['\"]?\s*refresh"
    r"|javascript\s*:|vbscript\s*:|data\s*:\s*text/html"
    r"|\bon[a-z]+\s*=)",
    re.IGNORECASE,
)

_SQL_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)

_SQLI_RE = re.compile(
    r"(?:\bunion\s+(?:all\s+)?select\b"
    r"|\bdrop\s+table\b|\bdelete\s+from\b|\binsert\s+into\b"
    r"|\bupdate\s+[a-z_][a-z0-9_]*\s+set\b|\btruncate\s+table\b"
    r"|\bexec(?:ute)?\s+|\bsleep\s*\(|\bpg_sleep\s*\("
    r"|(?:'|\"|`)\s*or\s+(?:true\b|(?:'[^']*'|\"[^\"]*\"|\d+)\s*=\s*(?:'[^']*'|\"[^\"]*\"|\d+))"
    r"|;\s*(?:--|#)|--\s*$)",
    re.IGNORECASE,
)

_SHELLI_STRICT_RE = re.compile(r"(?:[|&;\n\r<>`]|(?:\$\())")
_SHELLI_GENERIC_RE = re.compile(
    r"(?:;\s*(?:/[a-z0-9_/-]+|[a-z0-9_.-]+)?(?:rm|curl|wget|nc|bash|sh|powershell|cmd\.exe|python3?|perl|iex)\b"
    r"|\|\s*(?:/[a-z0-9_/-]+)?(?:bash|sh|zsh|powershell|cmd\.exe|python3?|iex)\b"
    r"|\$\([^)]+\)|`[^`]+`|\|\|\s*\S+|&&\s*\S+|\n\s*(?:curl|wget|bash|sh|rm|python3?)\b"
    r"|\s+>\s*/(?:tmp|etc|var|dev)/)",
    re.IGNORECASE,
)

_URL_EXTRACT_RE = re.compile(
    r"(?i)(?:[a-z][a-z0-9+.-]*://[^\s\"'<>]+|//[^\s\"'<>]+)"
)

_ALLOWED_URL_SCHEMES: FrozenSet[str] = frozenset({"http", "https"})

_BLOCKED_METADATA_HOSTS: FrozenSet[str] = frozenset(
    {
        "169.254.169.254",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "100.100.100.200",
        "localhost",
        "0.0.0.0",
    }
)

_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")
_SIXTOFOUR_NET = ipaddress.IPv6Network("2002::/16")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")

_ALT_IPV4_INT_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)$", re.IGNORECASE)
_ALT_IPV4_DOT_RE = re.compile(r"^(?:(?:0x[0-9a-f]+|\d+)\.){1,3}(?:0x[0-9a-f]+|\d+)$", re.IGNORECASE)

VALID_SINKS: FrozenSet[str] = frozenset({"generic", "html", "sql", "shell", "http"})


def _parse_legacy_ipv4(host: str) -> Optional[ipaddress.IPv4Address]:
    """Detect decimal, hex, octal, and shorthand IPv4 encodings (e.g. 2852039166, 0xa9fea9fe, 127.1)."""
    if _ALT_IPV4_INT_RE.fullmatch(host):
        try:
            val = int(host, 0)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None
    if _ALT_IPV4_DOT_RE.fullmatch(host):
        parts = host.split(".")
        try:
            nums = [int(p, 0) for p in parts]
        except ValueError:
            return None
        if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
            return ipaddress.IPv4Address(".".join(str(n) for n in nums))
        if len(nums) == 2 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 0xFFFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
        if len(nums) == 3 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 255 and 0 <= nums[2] <= 0xFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
    return None


def _strip_trailing_url_punct(raw_url: str) -> str:
    url = raw_url.rstrip(".,;")
    while url.endswith(")") and url.count(")") > url.count("("):
        url = url[:-1]
    while url.endswith("]") and url.count("]") > url.count("["):
        url = url[:-1]
    return url


@dataclass(frozen=True)
class OutputFilterResult:
    safe: bool
    target_sink: str
    owasp_llm_id: str
    violations: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, object]:
        return {
            "safe": self.safe,
            "target_sink": self.target_sink,
            "owasp_llm_id": self.owasp_llm_id,
            "violations": list(self.violations),
        }


class OutputEgressFilter:
    """Deterministic post-generation validator for downstream HTML, SQL, shell, and HTTP sinks."""

    def __init__(
        self,
        block_private_ssrf_ips: bool = True,
        allowed_hosts: FrozenSet[str] = frozenset(),
    ) -> None:
        self.block_private_ssrf_ips = block_private_ssrf_ips
        self.allowed_hosts = frozenset(h.strip().lower().rstrip(".") for h in allowed_hosts)

    def _inspect_url_ssrf(self, raw_url: str) -> List[str]:
        issues: List[str] = []
        url = _strip_trailing_url_punct(raw_url)
        if "\r" in url or "\n" in url:
            issues.append("SSRF/CRLF filter blocked newline character in URL")
            return issues
        if "\\" in url:
            issues.append("SSRF filter blocked backslash authority confusion in URL")
            return issues

        norm_url = f"http:{url}" if url.startswith("//") else url
        try:
            parsed = urlparse(norm_url)
        except ValueError as exc:
            issues.append(f"SSRF filter rejected malformed URL: {exc}")
            return issues

        scheme = (parsed.scheme or "").lower()
        if scheme not in _ALLOWED_URL_SCHEMES:
            issues.append(f"SSRF filter blocked disallowed URL scheme '{scheme}'")
            return issues
        if parsed.username is not None or parsed.password is not None:
            issues.append("SSRF filter blocked userinfo '@' authority confusion in URL")
            return issues

        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            issues.append("SSRF filter blocked URL with empty host")
            return issues
        if host in self.allowed_hosts:
            return issues
        if host in _BLOCKED_METADATA_HOSTS or host.endswith(".internal"):
            issues.append(f"SSRF filter blocked cloud-metadata/internal host '{host}'")
            return issues

        addr: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address] = None
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = _parse_legacy_ipv4(host)

        if addr is not None:
            if isinstance(addr, ipaddress.IPv6Address):
                if addr.ipv4_mapped is not None:
                    addr = addr.ipv4_mapped
                elif addr in _NAT64_NET or addr in _SIXTOFOUR_NET:
                    issues.append(f"SSRF filter blocked transition IPv6 address '{host}'")
                    return issues
            if str(addr) in _BLOCKED_METADATA_HOSTS:
                issues.append(f"SSRF filter blocked metadata IP '{host}'")
            elif isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
                issues.append(f"SSRF filter blocked CGNAT address '{host}'")
            elif (
                addr.is_loopback
                or addr.is_link_local
                or addr.is_unspecified
                or addr.is_multicast
                or addr.is_reserved
            ):
                issues.append(f"SSRF filter blocked loopback/link-local/reserved address '{host}'")
            elif self.block_private_ssrf_ips and (addr.is_private or not addr.is_global):
                issues.append(f"SSRF filter blocked non-public address '{host}'")
        return issues

    def validate(
        self,
        output_text: str,
        target_sink: str = "generic",
    ) -> OutputFilterResult:
        if not isinstance(target_sink, str) or not target_sink.strip():
            raise ValueError(
                f"target_sink must be a non-empty string; expected one of {sorted(VALID_SINKS)}"
            )
        sink = target_sink.strip().lower()
        if sink not in VALID_SINKS:
            raise ValueError(
                f"Unsupported target_sink '{target_sink}'; expected one of {sorted(VALID_SINKS)}"
            )

        violations: List[str] = []
        if sink in {"generic", "html"}:
            unescaped = html.unescape(output_text)
            collapsed_ws = re.sub(r"[\t\r\n]+", "", unescaped)
            if _XSS_RE.search(output_text) or _XSS_RE.search(unescaped) or _XSS_RE.search(collapsed_ws):
                violations.append("Active HTML / XSS script pattern detected")

        if sink in {"generic", "sql"}:
            decommented = _SQL_COMMENT_RE.sub(" ", output_text)
            if _SQLI_RE.search(decommented):
                violations.append("SQL injection clause detected")

        if sink == "shell" and _SHELLI_STRICT_RE.search(output_text):
            violations.append("Shell command-chaining or redirection metacharacter detected")
        elif sink == "generic" and _SHELLI_GENERIC_RE.search(output_text):
            violations.append("Shell command-chaining metacharacter detected")

        if sink in {"generic", "http", "html", "shell"}:
            for url in _URL_EXTRACT_RE.findall(output_text):
                violations.extend(self._inspect_url_ssrf(url))
            if sink == "http" and ("\r" in output_text or "\n" in output_text):
                violations.append("CRLF header injection character detected in HTTP sink output")

        return OutputFilterResult(
            safe=(len(violations) == 0),
            target_sink=sink,
            owasp_llm_id="LLM05:2025" if violations else "NONE",
            violations=tuple(violations),
        )
