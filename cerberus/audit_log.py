"""Zero-PII append-only governance and monitoring audit logger (NIST AI RMF 1.0)."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import math
import os
import pathlib
import re
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from cerberus.sanitizer import sanitize_single_pass

VALID_ACTIONS: frozenset[str] = frozenset(
    {"ALLOW", "BLOCK", "QUARANTINE", "RATE_LIMIT", "UNWRAP", "SCAN_REJECT"}
)
VALID_SEVERITIES: frozenset[str] = frozenset(
    {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
)
VALID_TRIAGE_STATUSES: frozenset[str] = frozenset(
    {"UNREVIEWED", "CONFIRMED_TP", "FALSE_POSITIVE"}
)

DEFAULT_AUDIT_LOG_PATH = "logs/kryptopyle_audit.jsonl"
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
_NEWLINE_RE = re.compile(r"[\r\n]+")
_SAFE_KIND_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
_SCRUB_SCAN_CAP = 4096


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(ts: str) -> Optional[datetime]:
    if not isinstance(ts, str) or not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _scrub_text(val: str, max_len: int = 240) -> str:
    """Scrub PII/traps via the single-pass sanitizer and flatten CR/LF for safe logging."""
    if not val:
        return ""
    limit = max(0, int(max_len))
    single_line = _NEWLINE_RE.sub(" ", str(val)).strip()
    if not single_line or limit == 0:
        return ""
    scan_window = single_line[: max(limit, _SCRUB_SCAN_CAP)]
    res = sanitize_single_pass(scan_window)
    if res.quarantined:
        return "[REDACTED_POLICY_TRAP]"[:limit]
    cleaned = _NEWLINE_RE.sub(" ", res.sanitized_text).strip()
    return cleaned[:limit]


_MAX_SINCE_MINUTES = 5_256_000.0


@contextlib.contextmanager
def _cross_process_lock(lock_path: pathlib.Path) -> Iterator[None]:
    """Acquire an OS-level advisory lock across processes on Windows or POSIX."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = lock_path.open("a+b")
    try:
        fh.seek(0, os.SEEK_END)
        if fh.tell() == 0:
            fh.write(b"0")
            fh.flush()
        if os.name == "nt":
            import msvcrt

            for _ in range(200):
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.01)
            else:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        fh.close()


def hash_principal(principal_id: str, salt: str = "") -> str:
    """Return a 12-char lowercase SHA-256 hex digest of '<salt>:<principal_id>', or ''."""
    if not principal_id or not str(principal_id).strip():
        return ""
    digest = hashlib.sha256(f"{salt}:{principal_id}".encode("utf-8")).hexdigest()
    return digest[:12]


def _safe_float(raw: Any, default: float = 0.0) -> float:
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return default
    return val if math.isfinite(val) else default


def _sanitize_kind_counts(
    counts: Optional[Dict[str, int]],
    *,
    scrub_keys: bool = True,
) -> Dict[str, int]:
    """Keep only validated string category keys and non-negative integer counts."""
    if not counts or not isinstance(counts, dict):
        return {}
    clean: Dict[str, int] = {}
    for raw_key, raw_val in counts.items():
        if not isinstance(raw_key, str):
            continue
        if isinstance(raw_val, bool) or not isinstance(raw_val, int) or raw_val < 0:
            continue
        scrubbed_key = _scrub_text(raw_key, max_len=32) if scrub_keys else raw_key.strip()[:32]
        if not scrubbed_key or not _SAFE_KIND_KEY_RE.fullmatch(scrubbed_key):
            continue
        clean[scrubbed_key] = clean.get(scrubbed_key, 0) + raw_val
    return clean


@dataclass(frozen=True)
class AuditEvent:
    timestamp_utc: str
    event_id: str
    service: str
    action: str
    severity: str
    owasp_llm_id: str
    mitre_atlas_tactic: str
    nist_ai_rmf_function: str
    reason_code: str
    redacted_kind_counts: Dict[str, int]
    principal_hash: str
    run_tag: str
    latency_ms: float
    triage_status: str = "UNREVIEWED"
    analyst_note: str = ""
    triaged_at_utc: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp_utc": self.timestamp_utc,
            "event_id": self.event_id,
            "service": self.service,
            "action": self.action,
            "severity": self.severity,
            "owasp_llm_id": self.owasp_llm_id,
            "mitre_atlas_tactic": self.mitre_atlas_tactic,
            "nist_ai_rmf_function": self.nist_ai_rmf_function,
            "reason_code": self.reason_code,
            "redacted_kind_counts": dict(self.redacted_kind_counts),
            "principal_hash": self.principal_hash,
            "run_tag": self.run_tag,
            "latency_ms": self.latency_ms,
            "triage_status": self.triage_status,
            "analyst_note": self.analyst_note,
            "triaged_at_utc": self.triaged_at_utc,
        }


class AuditLogStore:
    """Thread-safe append-only NDJSON audit log store with immutable triage overlays."""

    def __init__(
        self,
        log_path: str | pathlib.Path,
        max_bytes: int = DEFAULT_MAX_BYTES,
        hash_salt: str = "",
        hmac_key: Optional[bytes] = None,
    ) -> None:
        self.log_path = pathlib.Path(log_path)
        self.backup_path = self.log_path.with_name(self.log_path.name + ".1")
        self.max_bytes = max(1, int(max_bytes))
        self.hash_salt = str(hash_salt)
        self._hmac_key: Optional[bytes] = hmac_key
        self._last_chain_hmac: str = "0" * 64
        self._cache_stat_key: Optional[
            Tuple[Optional[Tuple[int, int, int]], Optional[Tuple[int, int, int]]]
        ] = None
        self._cached_events: Dict[str, Dict[str, Any]] = {}
        self._cached_order: Dict[str, int] = {}
        self._lock = threading.RLock()

    def _compute_record_hmac(self, payload: Dict[str, Any]) -> str:
        assert self._hmac_key is not None
        core = {k: v for k, v in payload.items() if k != "record_hmac"}
        canonical = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        return hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()

    @staticmethod
    def _file_stat_key(path: pathlib.Path) -> Optional[Tuple[int, int, int]]:
        try:
            st = path.stat()
            return (st.st_size, st.st_mtime_ns, st.st_ino)
        except OSError:
            return None

    def _read_tail_hmac_unlocked(self) -> str:
        for candidate in (self.log_path, self.backup_path):
            if not candidate.exists():
                continue
            try:
                with candidate.open("rb") as fh:
                    fh.seek(0, os.SEEK_END)
                    size = fh.tell()
                    if size <= 0:
                        continue
                    read_size = min(size, 65536)
                    fh.seek(size - read_size)
                    tail = fh.read().splitlines()
            except OSError:
                continue
            for raw_line in reversed(tail):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line.decode("utf-8", errors="replace"))
                except (ValueError, TypeError):
                    continue
                if isinstance(obj, dict) and isinstance(obj.get("record_hmac"), str):
                    return obj["record_hmac"]
        return "0" * 64

    def _append_record_unlocked(self, payload: Dict[str, Any]) -> None:
        lock_path = self.log_path.with_name(self.log_path.name + ".lock")
        with _cross_process_lock(lock_path):
            record_obj = dict(payload)
            if self._hmac_key is not None:
                prev_hmac = self._read_tail_hmac_unlocked()
                record_obj["prev_hmac"] = prev_hmac
                rec_hmac = self._compute_record_hmac(record_obj)
                record_obj["record_hmac"] = rec_hmac
                self._last_chain_hmac = rec_hmac
            line_bytes = (
                json.dumps(record_obj, separators=(",", ":"), ensure_ascii=True) + "\n"
            ).encode("utf-8")
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            if self.log_path.exists():
                current_size = self.log_path.stat().st_size
                if current_size > 0 and (current_size + len(line_bytes)) > self.max_bytes:
                    os.replace(self.log_path, self.backup_path)
            with self.log_path.open("ab") as fh:
                fh.write(line_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            self._cache_stat_key = None

    def verify_integrity(self) -> Tuple[bool, str]:
        """Verify HMAC chain integrity when hmac_key is configured."""
        if self._hmac_key is None:
            return False, "Audit store has no hmac_key configured"
        with self._lock:
            prev = "0" * 64
            saw_any = False
            for candidate in (self.backup_path, self.log_path):
                if not candidate.exists():
                    continue
                with candidate.open("r", encoding="utf-8", errors="replace") as fh:
                    for line_no, raw_line in enumerate(fh, start=1):
                        line = raw_line.strip()
                        if not line:
                            continue
                        try:
                            obj = json.loads(line)
                        except (ValueError, TypeError):
                            return False, f"Malformed JSON at {candidate.name}:{line_no}"
                        if not isinstance(obj, dict):
                            return False, f"Non-object line at {candidate.name}:{line_no}"
                        claimed_prev = obj.get("prev_hmac")
                        claimed_hmac = obj.get("record_hmac")
                        if not isinstance(claimed_prev, str) or not isinstance(claimed_hmac, str):
                            return False, f"Missing HMAC chain fields at {candidate.name}:{line_no}"
                        if saw_any and not secrets.compare_digest(
                            claimed_prev.encode("ascii", errors="ignore"),
                            prev.encode("ascii"),
                        ):
                            return False, f"Broken prev_hmac at {candidate.name}:{line_no}"
                        expected = self._compute_record_hmac(obj)
                        if not secrets.compare_digest(
                            expected.encode("ascii"),
                            claimed_hmac.encode("ascii", errors="ignore"),
                        ):
                            return False, f"HMAC mismatch at {candidate.name}:{line_no}"
                        prev = claimed_hmac
                        saw_any = True
            return True, "Audit HMAC chain verified"

    def _replay_events_unlocked(self) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, int]]:
        stat_key = (
            self._file_stat_key(self.backup_path),
            self._file_stat_key(self.log_path),
        )
        if self._cache_stat_key == stat_key:
            return (
                {k: dict(v) for k, v in self._cached_events.items()},
                dict(self._cached_order),
            )
        events: Dict[str, Dict[str, Any]] = {}
        order: Dict[str, int] = {}
        seq = 0
        for candidate in (self.backup_path, self.log_path):
            if not candidate.exists():
                continue
            with candidate.open("r", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(obj, dict):
                        continue
                    rec_type = obj.get("record_type")
                    if rec_type == "event":
                        eid = obj.get("event_id")
                        if not isinstance(eid, str) or not eid:
                            continue
                        raw_counts = obj.get("redacted_kind_counts")
                        kind_counts = (
                            _sanitize_kind_counts(raw_counts, scrub_keys=False)
                            if isinstance(raw_counts, dict)
                            else {}
                        )
                        events[eid] = {
                            "timestamp_utc": str(obj.get("timestamp_utc", "")),
                            "event_id": eid,
                            "service": str(obj.get("service", "")),
                            "action": str(obj.get("action", "")),
                            "severity": str(obj.get("severity", "INFO")),
                            "owasp_llm_id": str(obj.get("owasp_llm_id", "NONE")),
                            "mitre_atlas_tactic": str(
                                obj.get("mitre_atlas_tactic", "NONE")
                            ),
                            "nist_ai_rmf_function": str(
                                obj.get("nist_ai_rmf_function", "MEASURE")
                            ),
                            "reason_code": str(obj.get("reason_code", "OK")),
                            "redacted_kind_counts": kind_counts,
                            "principal_hash": str(obj.get("principal_hash", "")),
                            "run_tag": str(obj.get("run_tag", "")),
                            "latency_ms": _safe_float(obj.get("latency_ms", 0.0)),
                            "triage_status": str(
                                obj.get("triage_status", "UNREVIEWED")
                            ),
                            "analyst_note": str(obj.get("analyst_note", "")),
                            "triaged_at_utc": str(obj.get("triaged_at_utc", "")),
                        }
                        order[eid] = seq
                        seq += 1
                    elif rec_type == "triage":
                        eid = obj.get("event_id")
                        status = obj.get("triage_status")
                        if (
                            isinstance(eid, str)
                            and eid in events
                            and isinstance(status, str)
                            and status in VALID_TRIAGE_STATUSES
                        ):
                            events[eid]["triage_status"] = status
                            events[eid]["analyst_note"] = str(
                                obj.get("analyst_note", "")
                            )
                            events[eid]["triaged_at_utc"] = str(
                                obj.get("triaged_at_utc", "")
                            )
        self._cache_stat_key = stat_key
        self._cached_events = {k: dict(v) for k, v in events.items()}
        self._cached_order = dict(order)
        return events, order

    def record(
        self,
        service: str,
        action: str,
        severity: str = "INFO",
        owasp_llm_id: str = "NONE",
        mitre_atlas_tactic: str = "NONE",
        nist_ai_rmf_function: str = "MEASURE",
        reason_code: str = "OK",
        redacted_kind_counts: Optional[Dict[str, int]] = None,
        principal_id: str = "",
        run_tag: str = "",
        latency_ms: float = 0.0,
        analyst_note: str = "",
    ) -> AuditEvent:
        norm_action = str(action).strip().upper()
        if norm_action not in VALID_ACTIONS:
            raise ValueError(
                f"Invalid action '{action}'. Must be one of: {sorted(VALID_ACTIONS)}"
            )
        norm_severity = str(severity).strip().upper()
        if norm_severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity '{severity}'. Must be one of: {sorted(VALID_SEVERITIES)}"
            )

        clean_latency = round(max(0.0, _safe_float(latency_ms)), 3)
        event = AuditEvent(
            timestamp_utc=_utc_now_iso(),
            event_id=secrets.token_hex(8),
            service=_scrub_text(service, max_len=64) or "unknown",
            action=norm_action,
            severity=norm_severity,
            owasp_llm_id=_scrub_text(owasp_llm_id, max_len=32) or "NONE",
            mitre_atlas_tactic=_scrub_text(mitre_atlas_tactic, max_len=48) or "NONE",
            nist_ai_rmf_function=(
                _scrub_text(nist_ai_rmf_function, max_len=24).upper() or "MEASURE"
            ),
            reason_code=_scrub_text(reason_code, max_len=128) or "OK",
            redacted_kind_counts=_sanitize_kind_counts(redacted_kind_counts),
            principal_hash=hash_principal(principal_id, salt=self.hash_salt),
            run_tag=_scrub_text(run_tag, max_len=32),
            latency_ms=clean_latency,
            triage_status="UNREVIEWED",
            analyst_note=_scrub_text(analyst_note, max_len=240),
            triaged_at_utc="",
        )
        line_obj: Dict[str, Any] = {"record_type": "event", **event.to_dict()}
        with self._lock:
            self._append_record_unlocked(line_obj)
        return event

    def mark_triage(
        self,
        event_id: str,
        status: str,
        analyst_note: str = "",
    ) -> Dict[str, Any]:
        norm_status = str(status).strip().upper()
        if norm_status not in VALID_TRIAGE_STATUSES:
            raise ValueError(
                f"Invalid triage status '{status}'. "
                f"Must be one of: {sorted(VALID_TRIAGE_STATUSES)}"
            )
        clean_note = _scrub_text(analyst_note, max_len=240)
        triaged_at = _utc_now_iso()
        with self._lock:
            events, _ = self._replay_events_unlocked()
            if event_id not in events:
                raise KeyError(f"Audit event '{event_id}' not found")
            triage_obj: Dict[str, Any] = {
                "record_type": "triage",
                "event_id": event_id,
                "triage_status": norm_status,
                "analyst_note": clean_note,
                "triaged_at_utc": triaged_at,
            }
            self._append_record_unlocked(triage_obj)
            merged = dict(events[event_id])
            merged["triage_status"] = norm_status
            merged["analyst_note"] = clean_note
            merged["triaged_at_utc"] = triaged_at
            return merged

    def query(
        self,
        service: Optional[str] = None,
        action: Optional[str] = None,
        severity: Optional[str] = None,
        owasp_llm_id: Optional[str] = None,
        triage_status: Optional[str] = None,
        since_minutes: Optional[float] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        capped_limit = max(1, min(int(limit), 5000))
        service_f = service.strip().lower() if service else None
        action_f = action.strip().lower() if action else None
        severity_f = severity.strip().lower() if severity else None
        owasp_f = owasp_llm_id.strip().lower() if owasp_llm_id else None
        triage_f = triage_status.strip().lower() if triage_status else None
        cutoff: Optional[datetime] = None
        if since_minutes is not None:
            minutes_val = float(since_minutes)
            if not math.isfinite(minutes_val) or minutes_val < 0.0 or minutes_val > _MAX_SINCE_MINUTES:
                raise ValueError(
                    f"since_minutes must be a finite number between 0 and {_MAX_SINCE_MINUTES:.0f}"
                )
            cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes_val)

        with self._lock:
            events, order = self._replay_events_unlocked()

        matched: List[Tuple[float, int, Dict[str, Any]]] = []
        for eid, ev in events.items():
            if service_f and ev["service"].lower() != service_f:
                continue
            if action_f and ev["action"].lower() != action_f:
                continue
            if severity_f and ev["severity"].lower() != severity_f:
                continue
            if owasp_f and owasp_f not in ev["owasp_llm_id"].lower():
                continue
            if triage_f and ev["triage_status"].lower() != triage_f:
                continue
            parsed_ts = _parse_utc_iso(ev["timestamp_utc"])
            if cutoff is not None:
                if parsed_ts is None or parsed_ts < cutoff:
                    continue
            sort_epoch = parsed_ts.timestamp() if parsed_ts is not None else 0.0
            matched.append((sort_epoch, order[eid], ev))

        matched.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return [item[2] for item in matched[:capped_limit]]

    def summarize(self) -> Dict[str, Any]:
        with self._lock:
            events, _ = self._replay_events_unlocked()

        by_service: Dict[str, int] = {}
        by_action: Dict[str, int] = {}
        by_severity: Dict[str, int] = {}
        by_owasp: Dict[str, int] = {}
        by_nist: Dict[str, int] = {}
        by_triage: Dict[str, int] = {}
        rule_stats: Dict[str, Dict[str, Any]] = {}

        for ev in events.values():
            svc = ev["service"]
            act = ev["action"]
            sev = ev["severity"]
            owasp = ev["owasp_llm_id"]
            nist = ev["nist_ai_rmf_function"]
            triage = ev["triage_status"]
            reason = ev["reason_code"]

            by_service[svc] = by_service.get(svc, 0) + 1
            by_action[act] = by_action.get(act, 0) + 1
            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_owasp[owasp] = by_owasp.get(owasp, 0) + 1
            by_nist[nist] = by_nist.get(nist, 0) + 1
            by_triage[triage] = by_triage.get(triage, 0) + 1

            rule_key = f"{svc}:{reason}"
            bucket = rule_stats.setdefault(
                rule_key,
                {"total": 0, "false_positives": 0, "confirmed_tp": 0, "fp_rate": 0.0},
            )
            bucket["total"] += 1
            if triage == "FALSE_POSITIVE":
                bucket["false_positives"] += 1
            elif triage == "CONFIRMED_TP":
                bucket["confirmed_tp"] += 1

        for bucket in rule_stats.values():
            total = bucket["total"]
            bucket["fp_rate"] = (
                round(bucket["false_positives"] / total, 4) if total > 0 else 0.0
            )

        return {
            "total_events": len(events),
            "by_service": dict(sorted(by_service.items())),
            "by_action": dict(sorted(by_action.items())),
            "by_severity": dict(sorted(by_severity.items())),
            "by_owasp_llm_id": dict(sorted(by_owasp.items())),
            "by_nist_ai_rmf_function": dict(sorted(by_nist.items())),
            "by_triage_status": dict(sorted(by_triage.items())),
            "false_positive_by_rule": dict(sorted(rule_stats.items())),
        }


def _clip_cell(value: Any, width: int) -> str:
    text = _NEWLINE_RE.sub(" ", str(value))
    if len(text) <= width:
        return text.ljust(width)
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def format_table(events: Sequence[Dict[str, Any]]) -> str:
    """Format audit events into a clean fixed-width terminal table."""
    if not events:
        return "No audit events found."
    columns: Tuple[Tuple[str, str, int], ...] = (
        ("timestamp_utc", "TIMESTAMP_UTC", 24),
        ("event_id", "EVENT_ID", 16),
        ("service", "SERVICE", 16),
        ("action", "ACTION", 11),
        ("severity", "SEVERITY", 8),
        ("owasp_llm_id", "OWASP", 10),
        ("nist_ai_rmf_function", "NIST", 7),
        ("triage_status", "TRIAGE", 14),
        ("reason_code", "REASON_CODE", 26),
    )
    header = "  ".join(_clip_cell(label, width) for _, label, width in columns)
    divider = "  ".join("-" * width for _, _, width in columns)
    lines = [header, divider]
    for ev in events:
        row = "  ".join(
            _clip_cell(ev.get(key, ""), width) for key, _, width in columns
        )
        lines.append(row)
    return "\n".join(lines)


def format_summary(summary: Dict[str, Any]) -> str:
    """Format an audit summary dictionary into readable governance text."""
    lines: List[str] = [
        "Kryptopyle Audit Summary",
        "========================",
        f"Total events: {summary.get('total_events', 0)}",
    ]
    sections: Tuple[Tuple[str, str], ...] = (
        ("by_service", "By Service"),
        ("by_action", "By Action"),
        ("by_severity", "By Severity"),
        ("by_owasp_llm_id", "By OWASP LLM ID"),
        ("by_nist_ai_rmf_function", "By NIST AI RMF Function"),
        ("by_triage_status", "By Triage Status"),
    )
    for key, title in sections:
        data = summary.get(key, {})
        lines.append("")
        lines.append(f"{title}:")
        if not data:
            lines.append("  (none)")
        else:
            for item_key, count in data.items():
                lines.append(f"  {item_key:<28} {count}")

    rules = summary.get("false_positive_by_rule", {})
    lines.append("")
    lines.append("False Positive Rate by Rule:")
    if not rules:
        lines.append("  (none)")
    else:
        for rule_name, stats in rules.items():
            lines.append(
                f"  {rule_name:<40} "
                f"total={stats.get('total', 0)} "
                f"fp={stats.get('false_positives', 0)} "
                f"tp={stats.get('confirmed_tp', 0)} "
                f"fp_rate={stats.get('fp_rate', 0.0):.2%}"
            )
    return "\n".join(lines)


def populate_demo_events(store: AuditLogStore) -> int:
    """Populate 6 zero-PII sample governance events across Ring 1 services."""
    store.record(
        service="sanitizer",
        action="QUARANTINE",
        severity="HIGH",
        owasp_llm_id="LLM01:2025",
        mitre_atlas_tactic="AML.T0051",
        nist_ai_rmf_function="MANAGE",
        reason_code="POLICY_TRAP_BLOCKED",
        redacted_kind_counts={"CANARY": 1},
        principal_id="demo-user-01",
        run_tag="demo01",
        latency_ms=1.4,
        analyst_note="Inbound prompt injection marker quarantined at ingress.",
    )
    store.record(
        service="broker",
        action="UNWRAP",
        severity="INFO",
        owasp_llm_id="NONE",
        mitre_atlas_tactic="NONE",
        nist_ai_rmf_function="MEASURE",
        reason_code="SESSION_WRAPPED",
        redacted_kind_counts={"EMAIL": 1, "IP_PORT": 1},
        principal_id="net_triage",
        run_tag="demo02",
        latency_ms=2.8,
        analyst_note="Scoped AEAD bundle issued for pinned worker identity.",
    )
    store.record(
        service="artifact_scanner",
        action="SCAN_REJECT",
        severity="CRITICAL",
        owasp_llm_id="LLM03:2025",
        mitre_atlas_tactic="AML.T0010",
        nist_ai_rmf_function="MANAGE",
        reason_code="UNSAFE_PICKLE_OPCODES",
        redacted_kind_counts={},
        principal_id="ci-pipeline",
        run_tag="demo03",
        latency_ms=4.1,
        analyst_note="Rejected unverified serialized model artifact before load.",
    )
    store.record(
        service="rag_guard",
        action="BLOCK",
        severity="HIGH",
        owasp_llm_id="LLM08:2025",
        mitre_atlas_tactic="AML.T0020",
        nist_ai_rmf_function="MAP",
        reason_code="UNTRUSTED_CHUNK_INJECTION",
        redacted_kind_counts={},
        principal_id="rag-ingest-01",
        run_tag="demo04",
        latency_ms=1.9,
        analyst_note="Blocked retrieved chunk containing instruction override cues.",
    )
    store.record(
        service="rate_budget",
        action="RATE_LIMIT",
        severity="MEDIUM",
        owasp_llm_id="LLM10:2025",
        mitre_atlas_tactic="AML.T0029",
        nist_ai_rmf_function="MANAGE",
        reason_code="TOKEN_BUCKET_EXHAUSTED",
        redacted_kind_counts={},
        principal_id="tenant-alpha",
        run_tag="demo05",
        latency_ms=0.6,
        analyst_note="Sliding-window budget cap enforced for burst traffic.",
    )
    lookalike_ev = store.record(
        service="egress_filter",
        action="BLOCK",
        severity="LOW",
        owasp_llm_id="LLM05:2025",
        mitre_atlas_tactic="NONE",
        nist_ai_rmf_function="MEASURE",
        reason_code="VERSION_STRING_LOOKALIKE",
        redacted_kind_counts={},
        principal_id="demo-user-02",
        run_tag="demo06",
        latency_ms=0.9,
        analyst_note="Flagged dotted release label v1.2.3.4 for analyst review.",
    )
    store.mark_triage(
        event_id=lookalike_ev.event_id,
        status="FALSE_POSITIVE",
        analyst_note="Confirmed benign release tag v1.2.3.4, not an egress IP leak.",
    )
    return 6


def get_audit_store_from_env() -> Optional[AuditLogStore]:
    """Return an AuditLogStore when CERBERUS_AUDIT_LOG_PATH is configured, else None."""
    raw_path = os.getenv("CERBERUS_AUDIT_LOG_PATH", "").strip()
    if not raw_path:
        return None
    salt = os.getenv("CERBERUS_AUDIT_HASH_SALT", "")
    raw_hmac = os.getenv("CERBERUS_AUDIT_HMAC_KEY", "").strip()
    hmac_key = raw_hmac.encode("utf-8") if raw_hmac else None
    return AuditLogStore(log_path=raw_path, hash_salt=salt, hmac_key=hmac_key)


def _build_parser() -> argparse.ArgumentParser:
    sub_log_parent = argparse.ArgumentParser(add_help=False)
    sub_log_parent.add_argument(
        "--log-file",
        dest="log_file_sub",
        default=None,
        help="Path to NDJSON audit log file.",
    )

    parser = argparse.ArgumentParser(
        prog="python -m cerberus.audit_log",
        description="Kryptopyle Ring 1 zero-PII governance audit log CLI.",
    )
    parser.add_argument(
        "--log-file",
        dest="log_file_global",
        default=None,
        help=(
            f"Path to NDJSON audit log file "
            f"(default: $CERBERUS_AUDIT_LOG_PATH or {DEFAULT_AUDIT_LOG_PATH})."
        ),
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_tail = subparsers.add_parser(
        "tail", parents=[sub_log_parent], help="Show most recent audit events."
    )
    p_tail.add_argument("--limit", type=int, default=20)
    p_tail.add_argument("--json", action="store_true", dest="as_json")

    p_query = subparsers.add_parser(
        "query", parents=[sub_log_parent], help="Filter audit events."
    )
    p_query.add_argument("--service", default=None)
    p_query.add_argument("--action", default=None)
    p_query.add_argument("--severity", default=None)
    p_query.add_argument("--owasp", default=None)
    p_query.add_argument("--triage-status", default=None, dest="triage_status")
    p_query.add_argument("--since-minutes", type=float, default=None, dest="since_minutes")
    p_query.add_argument("--limit", type=int, default=100)
    p_query.add_argument("--json", action="store_true", dest="as_json")

    p_summary = subparsers.add_parser(
        "summary", parents=[sub_log_parent], help="Show governance summary metrics."
    )
    p_summary.add_argument("--json", action="store_true", dest="as_json")

    p_triage = subparsers.add_parser(
        "triage",
        parents=[sub_log_parent],
        help="Append an immutable analyst triage overlay to an event.",
    )
    p_triage.add_argument("event_id")
    p_triage.add_argument("--status", required=True)
    p_triage.add_argument("--note", default="")

    subparsers.add_parser(
        "demo",
        parents=[sub_log_parent],
        help="Populate 6 zero-PII demo events across Ring 1 services.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    resolved_path = (
        args.log_file_sub
        or args.log_file_global
        or os.getenv("CERBERUS_AUDIT_LOG_PATH", "").strip()
        or DEFAULT_AUDIT_LOG_PATH
    )
    raw_hmac = os.getenv("CERBERUS_AUDIT_HMAC_KEY", "").strip()
    hmac_key = raw_hmac.encode("utf-8") if raw_hmac else None
    store = AuditLogStore(
        log_path=resolved_path,
        hash_salt=os.getenv("CERBERUS_AUDIT_HASH_SALT", ""),
        hmac_key=hmac_key,
    )

    try:
        if args.command == "tail":
            events = store.query(limit=args.limit)
            if args.as_json:
                print(json.dumps(events, indent=2))
            else:
                print(format_table(events))
            return 0

        if args.command == "query":
            events = store.query(
                service=args.service,
                action=args.action,
                severity=args.severity,
                owasp_llm_id=args.owasp,
                triage_status=args.triage_status,
                since_minutes=args.since_minutes,
                limit=args.limit,
            )
            if args.as_json:
                print(json.dumps(events, indent=2))
            else:
                print(format_table(events))
            return 0

        if args.command == "summary":
            summary = store.summarize()
            if args.as_json:
                print(json.dumps(summary, indent=2))
            else:
                print(format_summary(summary))
            return 0

        if args.command == "triage":
            updated = store.mark_triage(
                event_id=args.event_id,
                status=args.status,
                analyst_note=args.note,
            )
            print(json.dumps(updated, indent=2))
            return 0

        if args.command == "demo":
            count = populate_demo_events(store)
            print(
                f"Populated {count} zero-PII demo events in {resolved_path} "
                "(1 marked FALSE_POSITIVE)."
            )
            return 0
    except (KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
