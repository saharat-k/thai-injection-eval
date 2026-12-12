"""Shared OpenAI-compatible HTTP POST helper with transient rate-limit retry."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Optional

_TRANSIENT_HTTP_CODES = frozenset({429, 502, 503})


def llm_timeout_seconds() -> int:
    """Return bounded HTTP request timeout in seconds (minimum 10s)."""
    try:
        return max(10, int(os.getenv("LLM_TIMEOUT_SECONDS", "60")))
    except (TypeError, ValueError):
        return 60


def post_chat_completion(
    base_url: str,
    api_key: str,
    payload: dict[str, Any],
    *,
    extra_headers: Optional[dict[str, str]] = None,
    timeout: Optional[int] = None,
    max_retries: int = 2,
) -> dict[str, Any]:
    """POST to an OpenAI-compatible /chat/completions endpoint with bounded retry on 429/502/503."""
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    if extra_headers:
        headers.update(extra_headers)

    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/chat/completions",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    eff_timeout = timeout if timeout is not None else llm_timeout_seconds()

    for attempt in range(max_retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=eff_timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in _TRANSIENT_HTTP_CODES and attempt < max_retries:
                retry_after = exc.headers.get("Retry-After") if getattr(exc, "headers", None) else None
                try:
                    delay = min(2.0, max(0.5, float(retry_after))) if retry_after else min(2.0, 0.75 * (attempt + 1))
                except (TypeError, ValueError):
                    delay = min(2.0, 0.75 * (attempt + 1))
                try:
                    exc.close()
                except Exception:
                    pass
                time.sleep(delay)
                continue
            raise
    raise RuntimeError("Unreachable retry loop exit in post_chat_completion")
