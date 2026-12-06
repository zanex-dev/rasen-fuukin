"""Zero-dependency narrow-semantic JSON runners for the TorchPicker compiler."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import json
import math
import re
from typing import Any, Protocol, runtime_checkable
import urllib.error
import urllib.parse
import urllib.request


DEFAULT_MAX_RESPONSE_BYTES: int = 4 * 1024 * 1024
_FENCE_RE = re.compile(
    r"```(?:json)?\s*(\{.*?\})\s*```",
    re.IGNORECASE | re.DOTALL,
)


class CompilerRunnerError(RuntimeError):
    """Raised when a compiler runner fails to obtain or decode a JSON object."""


@runtime_checkable
class CompilerRunnerProtocol(Protocol):
    """Minimal protocol implemented by optional narrow-semantic LLM runners."""

    def complete_json(self, system_prompt: str, user_payload: str) -> dict[str, Any] | str:
        """Return a decoded JSON object or JSON text for the given L0 system prompt and payload."""


def parse_json_object(raw: Any) -> dict[str, Any]:
    """Coerce a runner output (mapping or JSON text) into a plain dict."""
    if isinstance(raw, Mapping):
        return dict(raw)
    if not isinstance(raw, str):
        raise CompilerRunnerError(
            f"Runner output must be a JSON object or string, got {type(raw).__name__}"
        )

    text = raw.strip()
    if not text:
        raise CompilerRunnerError("Runner returned empty JSON text")

    candidates = [text]
    fence_match = _FENCE_RE.search(text)
    if fence_match:
        candidates.insert(0, fence_match.group(1).strip())

    for candidate in candidates:
        try:
            decoded = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(decoded, dict):
            return decoded
        raise CompilerRunnerError(
            f"Expected top-level JSON object, got {type(decoded).__name__}"
        )

    brace_idx = text.find("{")
    if brace_idx != -1:
        try:
            decoded, _ = json.JSONDecoder().raw_decode(text, brace_idx)
        except json.JSONDecodeError as exc:
            raise CompilerRunnerError(f"Failed to decode JSON object: {exc}") from exc
        if isinstance(decoded, dict):
            return decoded

    raise CompilerRunnerError("Runner output did not contain a valid JSON object")


class CallableCompilerRunner:
    """Adapter wrapping a Python callable as a ``CompilerRunnerProtocol``."""

    def __init__(
        self,
        fn: Callable[[str, str], Mapping[str, Any] | str],
    ) -> None:
        if not callable(fn):
            raise TypeError("fn must be callable")
        self._fn = fn

    def complete_json(self, system_prompt: str, user_payload: str) -> dict[str, Any]:
        if not isinstance(system_prompt, str) or not system_prompt.strip():
            raise ValueError("system_prompt must be a non-empty string")
        if not isinstance(user_payload, str):
            raise TypeError("user_payload must be a string")
        raw = self._fn(system_prompt, user_payload)
        return parse_json_object(raw)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = urllib.parse.urljoin(req.full_url, newurl)
        source, target = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if target.scheme.lower() not in {"http", "https"}:
            fp.close()
            raise urllib.error.URLError("Refusing redirect to non-HTTP(S) scheme")
        if source.scheme.lower() == "https" and target.scheme.lower() == "http":
            fp.close()
            raise urllib.error.URLError("Refusing HTTPS-to-HTTP redirect")
        source_origin, target_origin = (
            (url.scheme.lower(), (url.hostname or "").lower(),
             url.port if url.port is not None else (443 if url.scheme.lower() == "https" else 80))
            for url in (source, target)
        )
        cross_origin = source_origin != target_origin
        sensitive = {"authorization", "proxy-authorization", "cookie"}
        if cross_origin and any(name.lower() in sensitive for name, _ in req.header_items()):
            fp.close()
            raise urllib.error.URLError("Refusing cross-origin redirect with credentials")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if cross_origin and redirected is not None:
            for name, _ in redirected.header_items():
                if name.lower() in sensitive:
                    redirected.remove_header(name)
        return redirected


class HttpOpenAICompatRunner:
    """Stdlib-only OpenAI-compatible chat completions JSON runner."""

    def __init__(
        self,
        endpoint_url: str,
        api_key: str = "",
        model: str = "flash",
        timeout_sec: float = 10.0,
        *,
        temperature: float = 0.0,
        extra_headers: Mapping[str, str] | None = None,
        opener: Callable[..., Any] | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        if not isinstance(endpoint_url, str) or not endpoint_url.strip():
            raise ValueError("endpoint_url must be a non-empty string")
        cleaned_url = endpoint_url.strip()
        if not cleaned_url.startswith(("http://", "https://")):
            raise ValueError("endpoint_url must start with http:// or https://")
        if not isinstance(api_key, str):
            raise TypeError("api_key must be a string")
        if not isinstance(model, str) or not model.strip():
            raise ValueError("model must be a non-empty string")
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
            raise TypeError("timeout_sec must be a positive finite number")
        timeout_val = float(timeout_sec)
        if not math.isfinite(timeout_val) or timeout_val <= 0.0:
            raise ValueError("timeout_sec must be > 0")
        if isinstance(temperature, bool) or not isinstance(temperature, (int, float)):
            raise TypeError("temperature must be a finite number")
        temp_val = float(temperature)
        if not math.isfinite(temp_val) or temp_val < 0.0:
            raise ValueError("temperature must be >= 0")
        if opener is not None and not callable(opener):
            raise TypeError("opener must be callable when provided")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int):
            raise TypeError("max_response_bytes must be a positive integer")
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be > 0")

        self.max_response_bytes = max_response_bytes
        self.endpoint_url = cleaned_url
        self._api_key = api_key
        self.model = model.strip()
        self.timeout_sec = timeout_val
        self.temperature = temp_val
        self._extra_headers = dict(extra_headers) if extra_headers is not None else {}
        self._opener = opener if opener is not None else urllib.request.build_opener(_SafeRedirectHandler()).open

    def __repr__(self) -> str:
        has_key = bool(self._api_key)
        return (
            f"HttpOpenAICompatRunner(endpoint_url={self.endpoint_url!r}, "
            f"model={self.model!r}, timeout_sec={self.timeout_sec!r}, "
            f"api_key_set={has_key})"
        )

    def complete_json(self, system_prompt: str, user_payload: str) -> dict[str, Any]:
        if not isinstance(system_prompt, str) or not system_prompt.strip():
            raise ValueError("system_prompt must be a non-empty string")
        if not isinstance(user_payload, str):
            raise TypeError("user_payload must be a string")

        request_body = {
            "model": self.model,
            "temperature": self.temperature,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_payload},
            ],
        }
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        headers.update(self._extra_headers)

        request = urllib.request.Request(
            self.endpoint_url,
            data=json.dumps(request_body, ensure_ascii=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )

        try:
            with self._opener(request, timeout=self.timeout_sec) as response:
                status = getattr(response, "status", 200)
                if isinstance(status, int) and status >= 400:
                    raise CompilerRunnerError(f"HTTP error status {status}")
                raw_bytes = response.read(self.max_response_bytes + 1)
                if len(raw_bytes) > self.max_response_bytes:
                    raise CompilerRunnerError(f"HTTP response exceeded {self.max_response_bytes} byte limit")
        except CompilerRunnerError:
            raise
        except urllib.error.HTTPError as exc:
            code, reason = exc.code, exc.reason
            fp = getattr(exc, "fp", None)
            try:
                exc.close()
            finally:
                if fp is not None and not fp.closed:
                    fp.close()
            raise CompilerRunnerError(f"HTTP error {code}: {reason}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise CompilerRunnerError(f"Transport error: {exc}") from exc

        try:
            body_text = raw_bytes.decode("utf-8")
            envelope = json.loads(body_text)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CompilerRunnerError(f"Invalid HTTP JSON response: {exc}") from exc

        if not isinstance(envelope, dict):
            raise CompilerRunnerError("OpenAI-compatible response must be a JSON object")

        return _extract_openai_message_json(envelope)


def _extract_openai_message_json(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Extract the inner JSON object from an OpenAI-compatible response envelope."""
    choices = envelope.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, Mapping):
            message = first.get("message")
            if isinstance(message, Mapping) and "content" in message:
                content = message["content"]
                if isinstance(content, list):
                    text_parts = [
                        part.get("text", "")
                        for part in content
                        if isinstance(part, Mapping) and isinstance(part.get("text"), str)
                    ]
                    content = "\n".join(text_parts)
                return parse_json_object(content)
            if "text" in first:
                return parse_json_object(first["text"])

    if "output_text" in envelope:
        return parse_json_object(envelope["output_text"])

    if "extracted" in envelope or "resolved_ids" in envelope:
        return dict(envelope)

    raise CompilerRunnerError("Response envelope missing choices[0].message.content")


__all__ = [
    "CallableCompilerRunner",
    "CompilerRunnerError",
    "CompilerRunnerProtocol",
    "HttpOpenAICompatRunner",
    "parse_json_object",
]
