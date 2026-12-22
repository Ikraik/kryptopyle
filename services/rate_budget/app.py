"""Standalone sliding-window request & token-budget limiter microservice (OWASP LLM10)."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from cerberus.rate_budget import SlidingWindowRateBudget
from cerberus.selector import RuntimeSelection, select_runtime_profile
from services._http_guards import SecurityAndBodyLimitMiddleware


class CheckBudgetRequest(BaseModel):
    principal_id: str = Field(min_length=1, max_length=128)
    prompt_text: str
    requested_max_tokens: int = Field(default=256, ge=1, le=4096)


def create_rate_budget_app(
    selection: Optional[RuntimeSelection] = None,
    limiter: Optional[SlidingWindowRateBudget] = None,
) -> FastAPI:
    active_sel = selection if selection is not None else select_runtime_profile()
    active_limiter = (
        limiter if limiter is not None else SlidingWindowRateBudget()
    )

    service = FastAPI(title="Kryptopyle Rate & Token Budget Service", version="0.3.1")
    service.add_middleware(
        SecurityAndBodyLimitMiddleware,
        max_body_bytes=(active_sel.max_payload_bytes * 2) + 4096,
    )
    service.state.selection = active_sel
    service.state.limiter = active_limiter

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "rate_budget",
            "profile": active_sel.profile.value,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/check-budget")
    def check_budget(req: CheckBudgetRequest) -> Dict[str, object]:
        if len(req.prompt_text.encode("utf-8")) > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Prompt exceeds {active_sel.profile.value} limit "
                    f"({active_sel.max_payload_bytes} bytes)"
                ),
            )
        try:
            decision = active_limiter.check_and_consume(
                principal_id=req.principal_id,
                prompt_text=req.prompt_text,
                requested_max_tokens=req.requested_max_tokens,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not decision.allowed:
            raise HTTPException(
                status_code=429,
                detail=decision.to_dict(),
                headers={"Retry-After": str(active_limiter.window_seconds)},
            )
        return decision.to_dict()

    return service


app = create_rate_budget_app()
