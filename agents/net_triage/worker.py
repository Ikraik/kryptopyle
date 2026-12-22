"""Compatibility entrypoint forwarding to services.workers.net_triage.worker."""

from __future__ import annotations

import pathlib
import sys

_REPO_ROOT = str(pathlib.Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from services.workers.net_triage.worker import SAMPLE_LOG, fetch_and_unwrap, main  # noqa: E402

__all__ = ["SAMPLE_LOG", "fetch_and_unwrap", "main"]

if __name__ == "__main__":
    main()
