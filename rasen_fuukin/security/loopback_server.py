"""Exclusive loopback HTTP event delivery gateway with anti-rebinding and anti-replay guards.

Standard-library only implementation:
- Strict loopback-only bind (``127.0.0.1`` or ``::1``; any other host raises ``ValueError``)
- Disables ``SO_REUSEADDR`` and enables Win32 ``SO_EXCLUSIVEADDRUSE``
- Anti-DNS-rebinding & CSRF checks (``Host``, ``Origin``, ``Sec-Fetch-Site``)
- Constant-time ``X-Rasen-Admin-Token`` authentication
- Bounded thread-safe ``ReplayGuard`` enforcing ``X-Rasen-Request-Id`` uniqueness
- Injects ``X-Content-Type-Options: nosniff`` and ``Cache-Control: no-store`` on every response
- Built-in routes: ``GET /v1/health``, ``POST /v1/cue``, ``POST /v1/tick``, ``GET/POST /v1/approvals``
"""

from __future__ import annotations

import hmac
import json
import math
import re
import secrets
import select
import socket
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, urlsplit

from rasen_fuukin.security.action_gate import ActionProposalGate, STATUS_EXPIRED, STATUS_REJECTED_L2

ADMIN_TOKEN_HEADER: str = "X-Rasen-Admin-Token"
REQUEST_ID_HEADER: str = "X-Rasen-Request-Id"
DEFAULT_REPLAY_CACHE_SIZE: int = 4096
MAX_REQUEST_BODY_BYTES: int = 65536
DEFAULT_REQUEST_TIMEOUT_SEC: float = 10.0
DEFAULT_MAX_CONCURRENT_REQUESTS: int = 32

ALLOWED_BIND_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1"})

_ALLOWED_HOST_RE: re.Pattern[str] = re.compile(
    r"^(?:127\.0\.0\.1|localhost|\[::1\]|::1)(?::\d{1,5})?$",
    re.IGNORECASE,
)
_ALLOWED_ORIGIN_RE: re.Pattern[str] = re.compile(
    r"^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$",
    re.IGNORECASE,
)
_ALLOWED_SEC_FETCH_SITES: frozenset[str] = frozenset(
    {"none", "same-origin", "same-site"}
)

DispatchFn = Callable[[str, dict[str, Any]], Mapping[str, Any] | None]

__all__ = [
    "ADMIN_TOKEN_HEADER",
    "REQUEST_ID_HEADER",
    "DEFAULT_REPLAY_CACHE_SIZE",
    "MAX_REQUEST_BODY_BYTES",
    "ALLOWED_BIND_HOSTS",
    "ReplayGuard",
    "is_allowed_host",
    "is_allowed_origin",
    "is_allowed_sec_fetch_site",
    "verify_admin_token",
    "validate_loopback_request",
    "RasenLoopbackServer",
]


class ReplayGuard:
    """Thread-safe bounded request-ID anti-replay filter (deque + set)."""

    def __init__(self, max_size: int = DEFAULT_REPLAY_CACHE_SIZE) -> None:
        if not isinstance(max_size, int) or max_size < 1:
            raise ValueError("max_size must be a positive integer")
        self._lock = threading.Lock()
        self._queue: deque[str] = deque()
        self._seen: set[str] = set()
        self._max_size = max_size

    @property
    def max_size(self) -> int:
        return self._max_size

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)

    def check_and_record(self, req_id: str) -> bool:
        """Accept a fresh request ID once (length 8..64, printable) and reject replays."""
        if not isinstance(req_id, str) or len(req_id) < 8 or len(req_id) > 64:
            return False
        if any(ch.isspace() or ord(ch) < 32 for ch in req_id):
            return False
        with self._lock:
            if req_id in self._seen:
                return False
            if len(self._queue) >= self._max_size:
                oldest = self._queue.popleft()
                self._seen.discard(oldest)
            self._queue.append(req_id)
            self._seen.add(req_id)
            return True


def _get_header_values(headers: Mapping[str, str] | Any, name: str) -> list[str]:
    if headers is None:
        return []
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        raw = get_all(name)
        if raw is None:
            return []
        return [str(v) for v in raw]
    target_lower = name.lower()
    items = getattr(headers, "items", None)
    if callable(items):
        matches = [
            str(value)
            for key, value in items()
            if str(key).lower() == target_lower and value is not None
        ]
        if matches:
            return matches
    getter = getattr(headers, "get", None)
    if callable(getter):
        direct = getter(name)
        if direct is not None:
            return [str(direct)]
    return []


def _get_header(headers: Mapping[str, str] | Any, name: str) -> str | None:
    if headers is None:
        return None
    getter = getattr(headers, "get", None)
    if callable(getter):
        direct = getter(name)
        if direct is not None:
            return str(direct)
        target_lower = name.lower()
        items = getattr(headers, "items", None)
        if callable(items):
            for key, value in items():
                if str(key).lower() == target_lower:
                    return str(value)
    return None


def is_allowed_host(host: str | None) -> bool:
    """Validate ``Host`` header to mitigate DNS rebinding attacks."""
    if not isinstance(host, str):
        return False
    candidate = host.strip()
    if not candidate:
        return False
    return _ALLOWED_HOST_RE.fullmatch(candidate) is not None


def is_allowed_origin(origin: str | None) -> bool:
    """Allow absent ``Origin`` (non-browser) or strict loopback HTTP(S) origins."""
    if origin is None:
        return True
    if not isinstance(origin, str):
        return False
    candidate = origin.strip()
    if not candidate:
        return True
    return _ALLOWED_ORIGIN_RE.fullmatch(candidate) is not None


def is_allowed_sec_fetch_site(sec_fetch_site: str | None) -> bool:
    """Allow absent ``Sec-Fetch-Site`` or non-cross-site browser fetch metadata."""
    if sec_fetch_site is None:
        return True
    if not isinstance(sec_fetch_site, str):
        return False
    candidate = sec_fetch_site.strip().lower()
    if not candidate:
        return True
    return candidate in _ALLOWED_SEC_FETCH_SITES


def verify_admin_token(provided: str | None, expected: str | None) -> bool:
    """Constant-time verification of ``X-Rasen-Admin-Token``."""
    if not isinstance(provided, str) or not isinstance(expected, str):
        return False
    p_clean = provided.strip()
    e_clean = expected.strip()
    if not p_clean or not e_clean:
        return False
    return hmac.compare_digest(p_clean.encode("utf-8"), e_clean.encode("utf-8"))


def validate_loopback_request(
    headers: Mapping[str, str] | Any,
    *,
    admin_token: str | None = None,
    require_admin_token: bool = True,
    replay_guard: ReplayGuard | None = None,
    require_request_id: bool = False,
) -> tuple[bool, int, str]:
    """Run zero-trust loopback header, token, and anti-replay checks.

    Returns ``(ok, http_status, reason)``.
    """
    host_values = _get_header_values(headers, "Host")
    if len(host_values) > 1:
        return False, 403, "duplicate host header"
    host = host_values[0] if host_values else None
    if not is_allowed_host(host):
        return False, 403, "forbidden host"

    origin_values = _get_header_values(headers, "Origin")
    if len(origin_values) > 1:
        return False, 403, "duplicate origin header"
    origin = origin_values[0] if origin_values else None
    if not is_allowed_origin(origin):
        return False, 403, "forbidden origin"

    sfs_values = _get_header_values(headers, "Sec-Fetch-Site")
    if len(sfs_values) > 1:
        return False, 403, "duplicate sec-fetch-site header"
    sec_fetch_site = sfs_values[0] if sfs_values else None
    if not is_allowed_sec_fetch_site(sec_fetch_site):
        return False, 403, "forbidden sec-fetch-site"

    if require_admin_token:
        provided_token = _get_header(headers, ADMIN_TOKEN_HEADER)
        if not verify_admin_token(provided_token, admin_token):
            return False, 401, "unauthorized admin token"

    if replay_guard is not None:
        req_id = _get_header(headers, REQUEST_ID_HEADER)
        if req_id is None or not req_id.strip():
            if require_request_id:
                return False, 400, "missing request id"
        elif not replay_guard.check_and_record(req_id.strip()):
            return False, 409, "replayed or invalid request id"

    return True, 200, "ok"


class _RasenRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler enforcing loopback security checks and routing ``/v1/*``."""

    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        self.request.settimeout(self.server.request_timeout)
        super().setup()

    def end_headers(self) -> None:
        has_nosniff = False
        has_cache_control = False
        buffer = getattr(self, "_headers_buffer", None)
        if isinstance(buffer, list):
            for entry in buffer:
                if not isinstance(entry, bytes):
                    continue
                low = entry.lower()
                if low.startswith(b"x-content-type-options:"):
                    has_nosniff = True
                elif low.startswith(b"cache-control:"):
                    has_cache_control = True
        if not has_nosniff:
            self.send_header("X-Content-Type-Options", "nosniff")
        if not has_cache_control:
            self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if getattr(self.server, "quiet", True):
            return
        super().log_message(format, *args)

    def _send_json(self, status_code: int, payload: Mapping[str, Any]) -> None:
        body = json.dumps(dict(payload), ensure_ascii=False).encode("utf-8")
        self.send_response(int(status_code))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if getattr(self, "close_connection", False):
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self, *, allow_empty: bool = False) -> tuple[dict[str, Any] | None, int, str]:
        te_headers = (
            self.headers.get_all("Transfer-Encoding")
            if hasattr(self.headers, "get_all")
            else (
                [self.headers.get("Transfer-Encoding")]
                if self.headers.get("Transfer-Encoding") is not None
                else None
            )
        )
        if te_headers:
            self.close_connection = True
            return None, 400, "transfer-encoding not supported"

        cl_values = _get_header_values(self.headers, "Content-Length")
        if len(cl_values) > 1:
            self.close_connection = True
            return None, 400, "duplicate content-length"
        raw_len = cl_values[0] if cl_values else None
        if raw_len is None or not raw_len.strip():
            if allow_empty:
                return {}, 200, "ok"
            self.close_connection = True
            return None, 400, "missing content-length"
        if "," in raw_len:
            self.close_connection = True
            return None, 400, "duplicate content-length"
        try:
            length = int(raw_len.strip())
        except ValueError:
            self.close_connection = True
            return None, 400, "invalid content-length"
        if length < 0:
            self.close_connection = True
            return None, 400, "invalid content-length"
        if length > MAX_REQUEST_BODY_BYTES:
            self.close_connection = True
            return None, 413, "payload too large"
        if length == 0:
            if allow_empty:
                return {}, 200, "ok"
            return None, 400, "empty json body"

        try:
            raw_body = self.rfile.read(length)
        except (TimeoutError, socket.timeout):
            self.close_connection = True
            return None, 408, "request body timed out"
        if len(raw_body) < length:
            self.close_connection = True
            return None, 400, "incomplete request body"
        try:
            decoded = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, 400, "invalid json payload"
        if not isinstance(decoded, dict):
            return None, 400, "json payload must be an object"
        return decoded, 200, "ok"

    def _enforce_guard(self, *, require_request_id: bool) -> bool:
        srv = self.server
        ok, status_code, reason = validate_loopback_request(
            self.headers,
            admin_token=getattr(srv, "admin_token", None),
            require_admin_token=bool(getattr(srv, "require_admin_token", True)),
            replay_guard=getattr(srv, "replay_guard", None),
            require_request_id=require_request_id,
        )
        if not ok:
            self.close_connection = True
            self._send_json(status_code, {"ok": False, "error": reason})
            return False
        return True

    def _invoke_dispatch(self, route: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        dispatch_fn: DispatchFn | None = getattr(self.server, "dispatch_fn", None)
        if dispatch_fn is None:
            return 200, {"ok": True, "route": route, "accepted": True, "payload": payload}
        try:
            res = dispatch_fn(route, payload)
        except ValueError as exc:
            return 400, {"ok": False, "error": str(exc)}
        except KeyError as exc:
            return 404, {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return 500, {"ok": False, "error": f"dispatch error: {type(exc).__name__}"}

        if res is None:
            return 200, {"ok": True, "route": route}
        out = dict(res)
        out.setdefault("ok", True)
        return 200, out

    def do_GET(self) -> None:  # noqa: N802
        if not self._enforce_guard(require_request_id=False):
            return

        parsed = urlsplit(self.path)
        path = parsed.path
        if path == "/v1/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "status": "ok",
                    "host": self.server.server_address[0],
                    "port": self.server.server_address[1],
                    "exclusive_addr": bool(getattr(self.server, "exclusive_addr_enabled", False)),
                },
            )
            return

        if path == "/v1/approvals":
            qs = parse_qs(parsed.query)
            raw_status = qs.get("status", ["pending"])[0]
            filter_status: str | None = None if raw_status in {"all", "*", ""} else raw_status
            gate: ActionProposalGate | None = getattr(self.server, "approval_gate", None)
            if gate is not None:
                proposals = gate.list_proposals(status=filter_status)
                self._send_json(200, {"ok": True, "proposals": proposals})
                return
            if getattr(self.server, "dispatch_fn", None) is not None:
                code, out = self._invoke_dispatch("approvals.list", {"status": filter_status})
                self._send_json(code, out)
                return
            self._send_json(200, {"ok": True, "proposals": []})
            return

        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._enforce_guard(require_request_id=True):
            return

        parsed = urlsplit(self.path)
        path = parsed.path

        if path == "/v1/cue":
            payload, err_code, err_msg = self._read_json_body(allow_empty=False)
            if payload is None:
                self._send_json(err_code, {"ok": False, "error": err_msg})
                return
            code, out = self._invoke_dispatch("cue", payload)
            self._send_json(code, out)
            return

        if path == "/v1/tick":
            payload, err_code, err_msg = self._read_json_body(allow_empty=True)
            if payload is None:
                self._send_json(err_code, {"ok": False, "error": err_msg})
                return
            code, out = self._invoke_dispatch("tick", payload)
            self._send_json(code, out)
            return

        if path == "/v1/approvals":
            payload, err_code, err_msg = self._read_json_body(allow_empty=False)
            if payload is None:
                self._send_json(err_code, {"ok": False, "error": err_msg})
                return
            self._handle_post_approvals(payload)
            return

        self.close_connection = True
        self._send_json(404, {"ok": False, "error": "not found"})

    def _handle_post_approvals(self, payload: dict[str, Any]) -> None:
        gate: ActionProposalGate | None = getattr(self.server, "approval_gate", None)
        action = str(payload.get("action") or "").strip().lower()

        is_decide = action == "decide" or ("proposal_id" in payload and "approve" in payload)
        is_propose = action == "propose" or ("intent_id" in payload and "command" in payload)

        if gate is not None:
            if is_decide:
                proposal_id = payload.get("proposal_id")
                approve = payload.get("approve")
                actor = str(payload.get("actor") or "user")
                if not isinstance(proposal_id, str) or not proposal_id.strip():
                    self._send_json(400, {"ok": False, "error": "proposal_id must be a non-empty string"})
                    return
                if not isinstance(approve, bool):
                    self._send_json(400, {"ok": False, "error": "approve must be a boolean"})
                    return
                try:
                    result = gate.decide(
                        proposal_id,
                        approve=approve,
                        actor=actor,
                        now_epoch=None,
                    )
                except KeyError:
                    self._send_json(404, {"ok": False, "error": "proposal not found"})
                    return
                except (TypeError, ValueError) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if result.get("status") == STATUS_EXPIRED or not result.get("changed", False):
                    self._send_json(409, {"ok": False, "error": "proposal is not pending", "proposal": result})
                    return
                self._send_json(200, {"ok": True, "proposal": result})
                return

            if is_propose:
                intent_id = payload.get("intent_id")
                command = payload.get("command")
                summary = str(payload.get("summary") or "")
                try:
                    result = gate.propose(
                        str(intent_id or ""),
                        command,  # type: ignore[arg-type]
                        summary=summary,
                        now_epoch=None,
                    )
                except (TypeError, ValueError) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if result.get("status") == STATUS_REJECTED_L2:
                    self._send_json(403, {"ok": False, "error": result.get("reason", "forbidden"), "proposal": result})
                    return
                self._send_json(201, {"ok": True, "proposal": result})
                return

            self._send_json(400, {"ok": False, "error": "invalid approvals payload"})
            return

        if getattr(self.server, "dispatch_fn", None) is not None:
            route = "approvals.decide" if is_decide else ("approvals.propose" if is_propose else "approvals")
            code, out = self._invoke_dispatch(route, payload)
            self._send_json(code, out)
            return

        self._send_json(400, {"ok": False, "error": "no approval_gate or dispatch_fn configured"})


class _ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    """Internal ThreadingHTTPServer enforcing loopback binding and Win32 SO_EXCLUSIVEADDRUSE."""

    allow_reuse_address = False
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        admin_token: str | None,
        require_admin_token: bool,
        replay_guard: ReplayGuard,
        dispatch_fn: DispatchFn | None,
        approval_gate: ActionProposalGate | None,
        quiet: bool,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT_SEC,
        max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS,
    ) -> None:
        if isinstance(request_timeout, bool) or not isinstance(request_timeout, (int, float)):
            raise TypeError("request_timeout must be a positive finite number")
        if not math.isfinite(request_timeout) or request_timeout <= 0:
            raise ValueError("request_timeout must be > 0 and finite")
        if isinstance(max_concurrent_requests, bool) or not isinstance(max_concurrent_requests, int):
            raise TypeError("max_concurrent_requests must be a positive integer")
        if max_concurrent_requests <= 0:
            raise ValueError("max_concurrent_requests must be > 0")
        self.request_timeout = float(request_timeout)
        self._request_slots = threading.BoundedSemaphore(max_concurrent_requests)
        host = server_address[0]
        if host not in ALLOWED_BIND_HOSTS:
            raise ValueError(
                f"RasenLoopbackServer only allows binding to {sorted(ALLOWED_BIND_HOSTS)}, got {host!r}"
            )
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.admin_token: str | None = admin_token
        self.require_admin_token: bool = require_admin_token
        self.replay_guard: ReplayGuard = replay_guard
        self.dispatch_fn: DispatchFn | None = dispatch_fn
        self.approval_gate: ActionProposalGate | None = approval_gate
        self.quiet: bool = quiet
        self.exclusive_addr_enabled: bool = False
        self._linger_lock = threading.Lock()
        self._lingering: deque[tuple[socket.socket, float]] = deque()
        self._linger_thread: threading.Thread | None = None
        self._linger_closing = False
        super().__init__(server_address, _RasenRequestHandler, bind_and_activate=True)

    @staticmethod
    def _drain_pending_bytes(sock: socket.socket, *, initial_wait: float) -> None:
        wait = max(0.0, initial_wait)
        while True:
            ready, _, _ = select.select([sock], [], [], wait)
            if not ready:
                return
            chunk = sock.recv(65536)
            if not chunk:
                return
            wait = 0.0

    def _enqueue_linger(self, request: socket.socket) -> bool:
        evicted: socket.socket | None = None
        with self._linger_lock:
            if self._linger_closing:
                return False
            if len(self._lingering) >= 64:
                evicted, _ = self._lingering.popleft()
            self._lingering.append((request, time.monotonic() + 0.2))
            if self._linger_thread is None or not self._linger_thread.is_alive():
                thread = threading.Thread(
                    target=self._run_linger_reaper,
                    name="rasen-loopback-linger",
                    daemon=True,
                )
                try:
                    thread.start()
                except RuntimeError:
                    self._lingering.pop()
                    return False
                self._linger_thread = thread
        if evicted is not None:
            self.close_request(evicted)
        return True

    def _run_linger_reaper(self) -> None:
        while True:
            with self._linger_lock:
                if self._linger_closing or not self._lingering:
                    self._linger_thread = None
                    return
                now = time.monotonic()
                expired: list[socket.socket] = []
                while self._lingering and self._lingering[0][1] <= now:
                    expired.append(self._lingering.popleft()[0])
                batch = list(self._lingering)
            for sock in expired:
                self.close_request(sock)
            if not batch:
                continue
            socks = [sock for sock, _ in batch]
            try:
                readable, _, _ = select.select(socks, [], [], 0.01)
            except (OSError, ValueError):
                readable = list(socks)
            closed_socks: set[socket.socket] = set()
            for sock in readable:
                try:
                    while True:
                        ready, _, _ = select.select([sock], [], [], 0.0)
                        if not ready:
                            break
                        if not sock.recv(65536):
                            closed_socks.add(sock)
                            break
                except (OSError, ValueError):
                    closed_socks.add(sock)
            if closed_socks:
                with self._linger_lock:
                    self._lingering = deque(
                        item for item in self._lingering if item[0] not in closed_socks
                    )
                for sock in closed_socks:
                    self.close_request(sock)

    def process_request(self, request: socket.socket, client_address: Any) -> None:
        if not self._request_slots.acquire(blocking=False):
            handed_off = False
            try:
                is_sock = isinstance(request, socket.socket)
                request.settimeout(0.05)
                if is_sock:
                    self._drain_pending_bytes(request, initial_wait=0.0)
                body = b'{"ok":false,"error":"busy"}'
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n"
                    b"Connection: close\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
                )
                if is_sock:
                    try:
                        request.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    handed_off = self._enqueue_linger(request)
            except OSError:
                return
            finally:
                if not handed_off:
                    self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._request_slots.release()
            raise

    def process_request_thread(self, request: socket.socket, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()

    def server_bind(self) -> None:
        host = self.server_address[0]
        if host not in ALLOWED_BIND_HOSTS:
            raise ValueError(
                f"RasenLoopbackServer only allows binding to {sorted(ALLOWED_BIND_HOSTS)}, got {host!r}"
            )
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                self.exclusive_addr_enabled = True
            except OSError:
                self.exclusive_addr_enabled = False
        # Skip HTTPServer.server_bind's implicit socket.getfqdn() DNS lookup, which stalls on macOS loopback binds.
        TCPServer.server_bind(self)
        bound_host, bound_port = self.server_address[:2]
        self.server_name = str(bound_host)
        self.server_port = int(bound_port)

    def server_close(self) -> None:
        with self._linger_lock:
            self._linger_closing = True
            linger_thread = self._linger_thread
        if (
            linger_thread is not None
            and linger_thread.is_alive()
            and linger_thread is not threading.current_thread()
        ):
            linger_thread.join(timeout=1.0)
        with self._linger_lock:
            remaining = list(self._lingering)
            self._lingering.clear()
            self._linger_thread = None
        for sock, _ in remaining:
            self.close_request(sock)
        super().server_close()


class RasenLoopbackServer:
    """Exclusive loopback-only HTTP gateway for local event delivery and approval control.

    Rejects any bind host other than ``127.0.0.1`` or ``::1`` immediately with ``ValueError``.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        admin_token: str | None = None,
        dispatch_fn: DispatchFn | None = None,
        approval_gate: ActionProposalGate | None = None,
        replay_guard: ReplayGuard | None = None,
        require_admin_token: bool = True,
        quiet: bool = True,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT_SEC,
        max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS,
    ) -> None:
        if not isinstance(host, str) or host not in ALLOWED_BIND_HOSTS:
            raise ValueError(
                f"RasenLoopbackServer only allows binding to '127.0.0.1' or '::1', got {host!r}"
            )
        if not isinstance(port, int) or port < 0 or port > 65535:
            raise ValueError(f"port must be an integer in 0..65535, got {port!r}")

        if require_admin_token:
            if admin_token is None:
                resolved_token: str | None = secrets.token_urlsafe(32)
            elif isinstance(admin_token, str) and admin_token.strip():
                resolved_token = admin_token.strip()
            else:
                raise ValueError("admin_token must be a non-empty string when required")
        else:
            resolved_token = (
                admin_token.strip()
                if isinstance(admin_token, str) and admin_token.strip()
                else None
            )

        self._host = host
        self._replay_guard = replay_guard if replay_guard is not None else ReplayGuard()
        self._httpd = _ExclusiveThreadingHTTPServer(
            (host, port),
            admin_token=resolved_token,
            require_admin_token=bool(require_admin_token),
            replay_guard=self._replay_guard,
            dispatch_fn=dispatch_fn,
            approval_gate=approval_gate,
            quiet=bool(quiet),
            request_timeout=request_timeout,
            max_concurrent_requests=max_concurrent_requests,
        )
        self._thread: threading.Thread | None = None
        self._state_lock = threading.Lock()
        self._closed = False
        self._serving: bool = False
        self._serve_thread_id: int | None = None

    @property
    def host(self) -> str:
        return str(self._httpd.server_address[0])

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def server_address(self) -> tuple[str, int]:
        addr = self._httpd.server_address
        return (str(addr[0]), int(addr[1]))

    @property
    def base_url(self) -> str:
        host = self.host
        host_fmt = f"[{host}]" if ":" in host else host
        return f"http://{host_fmt}:{self.port}"

    @property
    def admin_token(self) -> str | None:
        return self._httpd.admin_token

    @property
    def replay_guard(self) -> ReplayGuard:
        return self._replay_guard

    @property
    def exclusive_addr_enabled(self) -> bool:
        return bool(self._httpd.exclusive_addr_enabled)

    @property
    def allow_reuse_address(self) -> bool:
        return bool(self._httpd.allow_reuse_address)

    def start(self) -> "RasenLoopbackServer":
        """Start serving in a background daemon thread (idempotent)."""
        with self._state_lock:
            if self._closed:
                raise RuntimeError("RasenLoopbackServer has already been closed")
            if self._serving or (self._thread is not None and self._thread.is_alive()):
                return self
            self._thread = threading.Thread(
                target=self._run_serve_forever,
                kwargs={"poll_interval": 0.05},
                name="rasen-loopback-server",
                daemon=True,
            )
            self._thread.start()
        return self

    def serve_forever(self, poll_interval: float = 0.05) -> None:
        """Serve synchronously until ``stop()`` / ``shutdown()`` is called."""
        self._run_serve_forever(poll_interval)

    def _run_serve_forever(self, poll_interval: float = 0.05) -> None:
        with self._state_lock:
            if self._closed:
                return
            if self._serving:
                raise RuntimeError("RasenLoopbackServer is already serving")
            self._serving = True
            self._serve_thread_id = threading.get_ident()
        try:
            self._httpd.serve_forever(poll_interval=poll_interval)
        finally:
            with self._state_lock:
                self._serving = False
                self._serve_thread_id = None

    def stop(self) -> None:
        """Stop serving and close the listening socket cleanly (idempotent)."""
        thread_to_join: threading.Thread | None = None
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            thread_to_join = self._thread
            self._thread = None
            serving = self._serving
            serve_thread_id = self._serve_thread_id
        try:
            if serving:
                if serve_thread_id == threading.get_ident():
                    # BaseServer.shutdown() waits on this very loop; only request its exit.
                    self._httpd._BaseServer__shutdown_request = True
                else:
                    self._httpd.shutdown()
        finally:
            self._httpd.server_close()
        if thread_to_join is not None and thread_to_join.ident != threading.get_ident():
            thread_to_join.join(timeout=3.0)

    def close(self) -> None:
        self.stop()

    def __enter__(self) -> "RasenLoopbackServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()
