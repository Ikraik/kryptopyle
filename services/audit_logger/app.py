"""Standalone zero-PII governance audit log and viewer microservice."""

from __future__ import annotations

import html
import math
import os
import re
import secrets
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Header, HTTPException, Path, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from cerberus import __version__
from cerberus.audit_log import (
    DEFAULT_AUDIT_LOG_PATH,
    VALID_ACTIONS,
    VALID_SEVERITIES,
    VALID_TRIAGE_STATUSES,
    AuditLogStore,
    get_audit_store_from_env,
)
from cerberus.selector import RuntimeSelection, select_runtime_profile
from services._http_guards import SecurityAndBodyLimitMiddleware

_TEMPLATE_TOKEN_RE = re.compile(r"__([A-Z_]+)__")

_VIEWER_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kryptopyle Governance Audit Viewer</title>
<style nonce="__CSP_NONCE__">
  :root {
    --bg: #0f172a;
    --panel: #1e293b;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --good: #22c55e;
    --warn: #f59e0b;
    --bad: #ef4444;
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #f8fafc;
      --panel: #ffffff;
      --border: #cbd5e1;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --good: #15803d;
      --warn: #b45309;
      --bad: #b91c1c;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 20px;
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
  }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 12px;
    margin-bottom: 18px;
  }
  h1 { margin: 0; font-size: 1.35rem; }
  .subtitle { color: var(--muted); font-size: 0.9rem; }
  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .card .label { font-size: 0.8rem; color: var(--muted); }
  .card .value { font-size: 1.6rem; font-weight: 700; margin-top: 4px; }
  .card.warn .value { color: var(--warn); }
  .card.bad .value { color: var(--bad); }
  .card.good .value { color: var(--good); }
  form.filters {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: flex-end;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    margin-bottom: 16px;
  }
  .field { display: flex; flex-direction: column; gap: 4px; }
  label { font-size: 0.75rem; color: var(--muted); }
  input, select, button {
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 8px;
    font-size: 0.85rem;
  }
  button {
    background: var(--accent);
    color: #ffffff;
    border-color: var(--accent);
    cursor: pointer;
    font-weight: 600;
  }
  button.secondary {
    background: transparent;
    color: var(--text);
    border-color: var(--border);
  }
  #f-limit { width: 76px; }
  .table-wrap {
    overflow-x: auto;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
  th, td {
    text-align: left;
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  th { color: var(--muted); font-weight: 600; white-space: nowrap; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem; }
  .badge {
    display: inline-block;
    padding: 2px 6px;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 600;
    border: 1px solid var(--border);
  }
  .status-line { color: var(--muted); font-size: 0.8rem; margin: 8px 2px 0; }
</style>
</head>
<body>
<header>
  <div>
    <h1>Kryptopyle Governance Audit Viewer</h1>
    <div class="subtitle">Zero-PII Ring 1 audit stream &middot; NIST AI RMF 1.0 &middot; OWASP Top 10 for LLM Applications (2025)</div>
  </div>
  <div class="subtitle">v__VERSION__</div>
</header>

<section class="cards" aria-label="Governance summary">
  <div class="card"><div class="label">Total Events</div><div class="value" id="card-total">__TOTAL_EVENTS__</div></div>
  <div class="card bad"><div class="label">Blocked / Quarantined</div><div class="value" id="card-blocked">__BLOCKED_COUNT__</div></div>
  <div class="card good"><div class="label">False Positives</div><div class="value" id="card-fp">__FP_COUNT__</div></div>
  <div class="card warn"><div class="label">Unreviewed</div><div class="value" id="card-unreviewed">__UNREVIEWED_COUNT__</div></div>
</section>

<form class="filters" id="filter-form" method="get" action="/viewer">
  <div class="field">
    <label for="f-service">Service</label>
    <input id="f-service" name="service" value="__VAL_SERVICE__" placeholder="sanitizer">
  </div>
  <div class="field">
    <label for="f-action">Action</label>
    <select id="f-action" name="action">__ACTION_OPTIONS__</select>
  </div>
  <div class="field">
    <label for="f-severity">Severity</label>
    <select id="f-severity" name="severity">__SEVERITY_OPTIONS__</select>
  </div>
  <div class="field">
    <label for="f-owasp">OWASP ID</label>
    <input id="f-owasp" name="owasp" value="__VAL_OWASP__" placeholder="LLM01">
  </div>
  <div class="field">
    <label for="f-triage">Triage Status</label>
    <select id="f-triage" name="triage_status">__TRIAGE_OPTIONS__</select>
  </div>
  <div class="field">
    <label for="f-limit">Limit</label>
    <input id="f-limit" name="limit" type="number" min="1" max="500" value="__VAL_LIMIT__">
  </div>
  <button type="submit">Apply Filters</button>
  <button type="button" class="secondary" id="refresh-btn">Refresh</button>
</form>

<div class="table-wrap">
  <table>
    <thead>
      <tr>
        <th>Timestamp (UTC)</th>
        <th>Event ID</th>
        <th>Service</th>
        <th>Action</th>
        <th>Severity</th>
        <th>OWASP</th>
        <th>MITRE ATLAS</th>
        <th>NIST RMF</th>
        <th>Reason Code</th>
        <th>Redacted Kinds</th>
        <th>Triage</th>
        <th>Analyst Note</th>
      </tr>
    </thead>
    <tbody id="events-tbody">__INITIAL_ROWS__</tbody>
  </table>
</div>
<div class="status-line" id="status-line">Showing __VISIBLE_COUNT__ event(s).</div>

<script nonce="__CSP_NONCE__">
(function () {
  "use strict";
  function makeCell(text, useCode) {
    var td = document.createElement("td");
    if (useCode) {
      var code = document.createElement("code");
      code.textContent = text;
      td.appendChild(code);
    } else {
      td.textContent = text;
    }
    return td;
  }
  function makeBadgeCell(text) {
    var td = document.createElement("td");
    var span = document.createElement("span");
    span.className = "badge";
    span.textContent = text;
    td.appendChild(span);
    return td;
  }
  function formatKinds(obj) {
    if (!obj || typeof obj !== "object") { return "-"; }
    var keys = Object.keys(obj).sort();
    if (!keys.length) { return "-"; }
    var parts = [];
    for (var i = 0; i < keys.length; i += 1) {
      parts.push(keys[i] + ":" + String(obj[keys[i]]));
    }
    return parts.join(", ");
  }
  function buildQuery() {
    var params = new URLSearchParams();
    var form = document.getElementById("filter-form");
    var fields = ["service", "action", "severity", "owasp", "triage_status", "limit"];
    for (var i = 0; i < fields.length; i += 1) {
      var el = form.elements[fields[i]];
      if (el && el.value && el.value.trim()) {
        params.set(fields[i], el.value.trim());
      }
    }
    return params.toString();
  }
  function renderRows(events) {
    var tbody = document.getElementById("events-tbody");
    var frag = document.createDocumentFragment();
    if (!events.length) {
      var emptyRow = document.createElement("tr");
      var td = document.createElement("td");
      td.colSpan = 12;
      td.textContent = "No audit events matched the current filters.";
      emptyRow.appendChild(td);
      frag.appendChild(emptyRow);
      tbody.replaceChildren(frag);
      return;
    }
    for (var i = 0; i < events.length; i += 1) {
      var ev = events[i];
      var tr = document.createElement("tr");
      tr.appendChild(makeCell(ev.timestamp_utc || "", true));
      tr.appendChild(makeCell(ev.event_id || "", true));
      tr.appendChild(makeCell(ev.service || "", false));
      tr.appendChild(makeBadgeCell(ev.action || ""));
      tr.appendChild(makeBadgeCell(ev.severity || ""));
      tr.appendChild(makeCell(ev.owasp_llm_id || "NONE", true));
      tr.appendChild(makeCell(ev.mitre_atlas_tactic || "NONE", true));
      tr.appendChild(makeCell(ev.nist_ai_rmf_function || "MEASURE", false));
      tr.appendChild(makeCell(ev.reason_code || "", true));
      tr.appendChild(makeCell(formatKinds(ev.redacted_kind_counts), true));
      tr.appendChild(makeBadgeCell(ev.triage_status || "UNREVIEWED"));
      tr.appendChild(makeCell(ev.analyst_note || "", false));
      frag.appendChild(tr);
    }
    tbody.replaceChildren(frag);
  }
  function updateCards(summary) {
    var byAction = summary.by_action || {};
    var byTriage = summary.by_triage_status || {};
    var blocked = (byAction.BLOCK || 0) + (byAction.QUARANTINE || 0) + (byAction.SCAN_REJECT || 0);
    document.getElementById("card-total").textContent = String(summary.total_events || 0);
    document.getElementById("card-blocked").textContent = String(blocked);
    document.getElementById("card-fp").textContent = String(byTriage.FALSE_POSITIVE || 0);
    document.getElementById("card-unreviewed").textContent = String(byTriage.UNREVIEWED || 0);
  }
  async function refreshData() {
    var statusEl = document.getElementById("status-line");
    statusEl.textContent = "Refreshing...";
    try {
      var qs = buildQuery();
      var evUrl = qs ? "/events?" + qs : "/events";
      var responses = await Promise.all([fetch(evUrl), fetch("/summary")]);
      if (!responses[0].ok || !responses[1].ok) {
        statusEl.textContent = "Refresh failed (HTTP error).";
        return;
      }
      var evData = await responses[0].json();
      var sumData = await responses[1].json();
      var list = Array.isArray(evData.events) ? evData.events : [];
      renderRows(list);
      updateCards(sumData);
      statusEl.textContent = "Showing " + String(list.length) + " event(s).";
    } catch (_err) {
      statusEl.textContent = "Refresh failed (network error).";
    }
  }
  document.getElementById("refresh-btn").addEventListener("click", refreshData);
})();
</script>
</body>
</html>
"""


class TriageRequest(BaseModel):
    triage_status: str = Field(..., min_length=1, max_length=32)
    analyst_note: str = Field(default="", max_length=240)


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _render_options(choices: List[str], selected: Optional[str]) -> str:
    norm_sel = (selected or "").strip().upper()
    parts = ['<option value="">All</option>']
    for item in choices:
        attr = " selected" if item == norm_sel else ""
        parts.append(f'<option value="{_esc(item)}"{attr}>{_esc(item)}</option>')
    return "".join(parts)


def _render_kinds(counts: Any) -> str:
    if not isinstance(counts, dict) or not counts:
        return "-"
    return ", ".join(f"{k}:{counts[k]}" for k in sorted(counts))


def _render_viewer_html(
    events: List[Dict[str, Any]],
    summary: Dict[str, Any],
    service: Optional[str],
    action: Optional[str],
    severity: Optional[str],
    owasp: Optional[str],
    triage_status: Optional[str],
    limit: int,
    csp_nonce: str,
) -> str:
    by_action = summary.get("by_action", {})
    by_triage = summary.get("by_triage_status", {})
    blocked = (
        by_action.get("BLOCK", 0)
        + by_action.get("QUARANTINE", 0)
        + by_action.get("SCAN_REJECT", 0)
    )

    if not events:
        rows_html = (
            '<tr><td colspan="12">No audit events matched the current filters.</td></tr>'
        )
    else:
        row_parts: List[str] = []
        for ev in events:
            row_parts.append(
                "<tr>"
                f"<td><code>{_esc(ev.get('timestamp_utc', ''))}</code></td>"
                f"<td><code>{_esc(ev.get('event_id', ''))}</code></td>"
                f"<td>{_esc(ev.get('service', ''))}</td>"
                f"<td><span class=\"badge\">{_esc(ev.get('action', ''))}</span></td>"
                f"<td><span class=\"badge\">{_esc(ev.get('severity', ''))}</span></td>"
                f"<td><code>{_esc(ev.get('owasp_llm_id', 'NONE'))}</code></td>"
                f"<td><code>{_esc(ev.get('mitre_atlas_tactic', 'NONE'))}</code></td>"
                f"<td>{_esc(ev.get('nist_ai_rmf_function', 'MEASURE'))}</td>"
                f"<td><code>{_esc(ev.get('reason_code', ''))}</code></td>"
                f"<td><code>{_esc(_render_kinds(ev.get('redacted_kind_counts')))}</code></td>"
                f"<td><span class=\"badge\">{_esc(ev.get('triage_status', 'UNREVIEWED'))}</span></td>"
                f"<td>{_esc(ev.get('analyst_note', ''))}</td>"
                "</tr>"
            )
        rows_html = "".join(row_parts)

    replacements = {
        "CSP_NONCE": _esc(csp_nonce),
        "VERSION": _esc(__version__),
        "TOTAL_EVENTS": _esc(summary.get("total_events", 0)),
        "BLOCKED_COUNT": _esc(blocked),
        "FP_COUNT": _esc(by_triage.get("FALSE_POSITIVE", 0)),
        "UNREVIEWED_COUNT": _esc(by_triage.get("UNREVIEWED", 0)),
        "VAL_SERVICE": _esc(service or ""),
        "VAL_OWASP": _esc(owasp or ""),
        "VAL_LIMIT": _esc(limit),
        "ACTION_OPTIONS": _render_options(sorted(VALID_ACTIONS), action),
        "SEVERITY_OPTIONS": _render_options(sorted(VALID_SEVERITIES), severity),
        "TRIAGE_OPTIONS": _render_options(sorted(VALID_TRIAGE_STATUSES), triage_status),
        "INITIAL_ROWS": rows_html,
        "VISIBLE_COUNT": _esc(len(events)),
    }
    return _TEMPLATE_TOKEN_RE.sub(
        lambda m: replacements.get(m.group(1), m.group(0)), _VIEWER_HTML_TEMPLATE
    )


def create_audit_logger_app(
    store: Optional[AuditLogStore] = None,
    selection: Optional[RuntimeSelection] = None,
    triage_token: Optional[str] = None,
    read_token: Optional[str] = None,
) -> FastAPI:
    active_sel = selection if selection is not None else select_runtime_profile()
    active_store = (
        store
        if store is not None
        else (get_audit_store_from_env() or AuditLogStore(DEFAULT_AUDIT_LOG_PATH))
    )

    enable_docs = os.getenv("CERBERUS_ENABLE_OPENAPI_DOCS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    service = FastAPI(
        title="Kryptopyle Audit Logger Service",
        version=__version__,
        docs_url="/docs" if enable_docs else None,
        redoc_url="/redoc" if enable_docs else None,
        openapi_url="/openapi.json" if enable_docs else None,
    )
    service.add_middleware(
        SecurityAndBodyLimitMiddleware,
        max_body_bytes=(active_sel.max_payload_bytes * 2) + 4096,
    )
    service.state.selection = active_sel
    service.state.store = active_store

    def _check_read_auth(provided_hdr: Optional[str]) -> None:
        expected = (
            read_token
            if read_token is not None
            else os.getenv("CERBERUS_AUDIT_READ_TOKEN", "")
        ).strip()
        if not expected:
            return
        provided = (provided_hdr or "").strip()
        if not provided or not secrets.compare_digest(
            provided.encode("utf-8"), expected.encode("utf-8")
        ):
            raise HTTPException(
                status_code=403,
                detail="Read token missing or invalid",
            )

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "audit_logger",
            "profile": active_sel.profile.value,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.get("/events")
    def list_events(
        service_name: Optional[str] = Query(default=None, alias="service", max_length=64),
        action: Optional[str] = Query(default=None, max_length=64),
        severity: Optional[str] = Query(default=None, max_length=64),
        owasp: Optional[str] = Query(default=None, max_length=64),
        triage_status: Optional[str] = Query(default=None, max_length=64),
        since_minutes: Optional[float] = Query(default=None, ge=0, le=5256000),
        limit: int = Query(default=100, ge=1, le=500),
        x_cerberus_read_token: Optional[str] = Header(
            default=None, alias="X-Cerberus-Read-Token"
        ),
    ) -> Dict[str, Any]:
        _check_read_auth(x_cerberus_read_token)
        if since_minutes is not None and not math.isfinite(since_minutes):
            raise HTTPException(status_code=400, detail="since_minutes must be finite")
        try:
            events = active_store.query(
                service=service_name,
                action=action,
                severity=severity,
                owasp_llm_id=owasp,
                triage_status=triage_status,
                since_minutes=since_minutes,
                limit=limit,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"count": len(events), "events": events}

    @service.get("/summary")
    def get_summary(
        x_cerberus_read_token: Optional[str] = Header(
            default=None, alias="X-Cerberus-Read-Token"
        ),
    ) -> Dict[str, Any]:
        _check_read_auth(x_cerberus_read_token)
        return active_store.summarize()

    @service.get("/viewer", response_class=HTMLResponse)
    def viewer(
        service_name: Optional[str] = Query(default=None, alias="service", max_length=64),
        action: Optional[str] = Query(default=None, max_length=64),
        severity: Optional[str] = Query(default=None, max_length=64),
        owasp: Optional[str] = Query(default=None, max_length=64),
        triage_status: Optional[str] = Query(default=None, max_length=64),
        since_minutes: Optional[float] = Query(default=None, ge=0, le=5256000),
        limit: int = Query(default=100, ge=1, le=500),
        x_cerberus_read_token: Optional[str] = Header(
            default=None, alias="X-Cerberus-Read-Token"
        ),
    ) -> HTMLResponse:
        _check_read_auth(x_cerberus_read_token)
        if since_minutes is not None and not math.isfinite(since_minutes):
            raise HTTPException(status_code=400, detail="since_minutes must be finite")
        try:
            events = active_store.query(
                service=service_name,
                action=action,
                severity=severity,
                owasp_llm_id=owasp,
                triage_status=triage_status,
                since_minutes=since_minutes,
                limit=limit,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        summary = active_store.summarize()
        csp_nonce = secrets.token_urlsafe(16)
        page_html = _render_viewer_html(
            events=events,
            summary=summary,
            service=service_name,
            action=action,
            severity=severity,
            owasp=owasp,
            triage_status=triage_status,
            limit=limit,
            csp_nonce=csp_nonce,
        )
        csp_header = (
            f"default-src 'self'; style-src 'nonce-{csp_nonce}'; "
            f"script-src 'nonce-{csp_nonce}'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        return HTMLResponse(
            content=page_html,
            headers={"Content-Security-Policy": csp_header},
        )

    @service.post("/events/{event_id}/triage")
    def triage_event(
        req: TriageRequest,
        event_id: str = Path(..., pattern=r"^[0-9a-f]{16}$"),
        x_cerberus_triage_token: Optional[str] = Header(
            default=None, alias="X-Cerberus-Triage-Token"
        ),
    ) -> Dict[str, Any]:
        expected = (
            triage_token
            if triage_token is not None
            else os.getenv("CERBERUS_AUDIT_TRIAGE_TOKEN", "")
        ).strip()
        provided = (x_cerberus_triage_token or "").strip()
        if (
            not expected
            or not provided
            or not secrets.compare_digest(
                provided.encode("utf-8"),
                expected.encode("utf-8"),
            )
        ):
            raise HTTPException(
                status_code=403,
                detail="Triage token missing, invalid, or server triage disabled",
            )
        try:
            return active_store.mark_triage(
                event_id=event_id,
                status=req.triage_status,
                analyst_note=req.analyst_note,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Audit event not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return service


app = create_audit_logger_app()
