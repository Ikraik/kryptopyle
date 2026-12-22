"""Thread-safe bounded sliding-window request & token-budget limiter (OWASP LLM10)."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Deque, Dict, Tuple


@dataclass(frozen=True)
class BudgetDecision:
    allowed: bool
    owasp_llm_id: str
    reason: str
    effective_max_tokens: int
    window_tokens_used: int
    window_requests_used: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "allowed": self.allowed,
            "owasp_llm_id": self.owasp_llm_id,
            "reason": self.reason,
            "effective_max_tokens": self.effective_max_tokens,
            "window_tokens_used": self.window_tokens_used,
            "window_requests_used": self.window_requests_used,
        }


class SlidingWindowRateBudget:
    """Enforces per-principal rolling request counts, token budgets, and completion caps."""

    def __init__(
        self,
        window_seconds: int = 60,
        max_requests_per_window: int = 30,
        max_tokens_per_window: int = 12000,
        hard_max_tokens_per_call: int = 512,
        max_principals: int = 4096,
    ) -> None:
        if window_seconds <= 0 or max_requests_per_window <= 0 or max_tokens_per_window <= 0:
            raise ValueError("Window and budget limits must be positive integers")
        if hard_max_tokens_per_call <= 0 or max_principals <= 0:
            raise ValueError("hard_max_tokens_per_call and max_principals must be positive integers")
        self.window_seconds = int(window_seconds)
        self.max_requests_per_window = int(max_requests_per_window)
        self.max_tokens_per_window = int(max_tokens_per_window)
        self.hard_max_tokens_per_call = int(hard_max_tokens_per_call)
        self.max_principals = int(max_principals)
        self._events: OrderedDict[str, Deque[Tuple[float, int]]] = OrderedDict()
        self._lock = threading.RLock()

    @staticmethod
    def estimate_tokens(text: str) -> int:
        if not text:
            return 1
        utf8_bytes = len(text.encode("utf-8"))
        words = len(text.split())
        return max(1, (utf8_bytes + 2) // 3, words)

    def _prune_stale_principals(self, cutoff: float) -> None:
        empty_keys = []
        for pid, dq in self._events.items():
            while dq and dq[0][0] <= cutoff:
                dq.popleft()
            if not dq:
                empty_keys.append(pid)
        for pid in empty_keys:
            self._events.pop(pid, None)

    def check_and_consume(
        self,
        principal_id: str,
        prompt_text: str,
        requested_max_tokens: int = 256,
    ) -> BudgetDecision:
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("principal_id must be a non-empty string")
        if isinstance(requested_max_tokens, bool) or int(requested_max_tokens) <= 0:
            raise ValueError("requested_max_tokens must be a positive integer")
        pid = principal_id.strip()[:128]

        with self._lock:
            now = time.monotonic()
            cutoff = now - self.window_seconds
            history = self._events.get(pid)
            if history is not None:
                while history and history[0][0] <= cutoff:
                    history.popleft()
                if not history:
                    self._events.pop(pid, None)
                    history = None
                else:
                    self._events.move_to_end(pid)

            capped_completion = min(
                int(requested_max_tokens), self.hard_max_tokens_per_call
            )
            est_cost = self.estimate_tokens(prompt_text) + capped_completion
            used_reqs = len(history) if history is not None else 0
            used_tokens = sum(tok for _, tok in history) if history is not None else 0

            if used_reqs >= self.max_requests_per_window:
                return BudgetDecision(
                    allowed=False,
                    owasp_llm_id="LLM10:2025",
                    reason=(
                        f"Request rate limit exceeded for '{pid}' "
                        f"({used_reqs}/{self.max_requests_per_window} requests in {self.window_seconds}s)"
                    ),
                    effective_max_tokens=0,
                    window_tokens_used=used_tokens,
                    window_requests_used=used_reqs,
                )

            if used_tokens + est_cost > self.max_tokens_per_window:
                return BudgetDecision(
                    allowed=False,
                    owasp_llm_id="LLM10:2025",
                    reason=(
                        f"Token budget exceeded for '{pid}' "
                        f"({used_tokens + est_cost}/{self.max_tokens_per_window} tokens in {self.window_seconds}s)"
                    ),
                    effective_max_tokens=0,
                    window_tokens_used=used_tokens,
                    window_requests_used=used_reqs,
                )

            if history is None:
                if len(self._events) >= self.max_principals:
                    self._prune_stale_principals(cutoff)
                while len(self._events) >= self.max_principals:
                    self._events.popitem(last=False)
                history = deque()
                self._events[pid] = history

            history.append((now, est_cost))
            return BudgetDecision(
                allowed=True,
                owasp_llm_id="NONE",
                reason="Within sliding-window rate and token budget",
                effective_max_tokens=capped_completion,
                window_tokens_used=used_tokens + est_cost,
                window_requests_used=used_reqs + 1,
            )
