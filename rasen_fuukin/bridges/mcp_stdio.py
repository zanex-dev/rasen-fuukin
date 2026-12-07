"""Zero-dependency Stdio MCP server supporting NDJSON and Content-Length framing."""

from __future__ import annotations

from collections.abc import Mapping
import io
import json
import sys
from typing import Any, BinaryIO

from rasen_fuukin.bridges.shinobu import build_rasen_tool_specs
from rasen_fuukin.engine import RasenEngine

MCP_PROTOCOL_VERSION: str = "2024-11-05"
SERVER_NAME: str = "rasen-fuukin"
SERVER_VERSION: str = "0.7.0"
VALID_FRAMINGS: frozenset[str] = frozenset({"auto", "ndjson", "content-length"})


MAX_MESSAGE_BYTES: int = 16 * 1024 * 1024
MAX_HEADER_LINE_BYTES: int = 64 * 1024
MAX_HEADER_COUNT: int = 64


class _FramedParseError(ValueError):
    """Parse error carrying the framing style already detected on the wire."""

    def __init__(self, message: str, *, detected_framing: str, fatal: bool = False) -> None:
        super().__init__(message)
        self.detected_framing = detected_framing
        self.fatal = fatal


def _read_framed_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read one JSON-RPC message in either Content-Length or NDJSON framing."""
    while True:
        first_line = stream.readline(MAX_MESSAGE_BYTES + 1)
        if not first_line:
            return None, "ndjson"
        decoded = first_line.decode("utf-8", errors="replace")
        stripped = decoded.strip()
        framing = "content-length" if stripped.lower().startswith("content-length:") else "ndjson"
        if len(first_line) > MAX_MESSAGE_BYTES or (len(first_line) == MAX_MESSAGE_BYTES and not first_line.endswith(b"\n")):
            raise _FramedParseError(
                f"MCP first line exceeds maximum allowed size ({MAX_MESSAGE_BYTES} bytes)",
                detected_framing=framing,
                fatal=True,
            )
        if not stripped:
            continue

        if framing == "content-length":
            headers: dict[str, str] = {}
            key, _, val = stripped.partition(":")
            headers[key.strip().lower()] = val.strip()
            header_count = 1
            while True:
                header_line = stream.readline(MAX_HEADER_LINE_BYTES + 1)
                if not header_line or header_line in (b"\r\n", b"\n"):
                    break
                header_count += 1
                if header_count > MAX_HEADER_COUNT or len(header_line) > MAX_HEADER_LINE_BYTES or (len(header_line) == MAX_HEADER_LINE_BYTES and not header_line.endswith(b"\n")):
                    raise _FramedParseError(
                        "MCP header line or count exceeds maximum allowed size",
                        detected_framing="content-length",
                        fatal=True,
                    )
                h_str = header_line.decode("utf-8", errors="replace").strip()
                if ":" in h_str:
                    h_key, _, h_val = h_str.partition(":")
                    headers[h_key.strip().lower()] = h_val.strip()

            length_raw = headers.get("content-length", "")
            try:
                content_length = int(length_raw)
            except ValueError as exc:
                raise _FramedParseError(
                    f"Invalid Content-Length header: {length_raw!r}",
                    detected_framing="content-length",
                ) from exc
            if content_length < 0:
                raise _FramedParseError(
                    "Negative Content-Length header",
                    detected_framing="content-length",
                )
            if content_length > MAX_MESSAGE_BYTES:
                raise _FramedParseError(
                    f"Content-Length exceeds maximum allowed size ({MAX_MESSAGE_BYTES} bytes)",
                    detected_framing="content-length",
                    fatal=True,
                )

            body = stream.read(content_length)
            if len(body) < content_length:
                raise EOFError("Truncated Content-Length MCP frame")
            try:
                body_text = body.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise _FramedParseError(
                    f"Invalid UTF-8 in Content-Length frame: {exc}",
                    detected_framing="content-length",
                ) from exc
            try:
                payload = json.loads(body_text)
            except json.JSONDecodeError as exc:
                setattr(exc, "detected_framing", "content-length")
                raise
            if not isinstance(payload, dict):
                raise _FramedParseError(
                    "JSON-RPC payload must be an object",
                    detected_framing="content-length",
                )
            return payload, "content-length"

        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            setattr(exc, "detected_framing", "ndjson")
            raise
        if not isinstance(payload, dict):
            raise _FramedParseError(
                "JSON-RPC payload must be an object",
                detected_framing="ndjson",
            )
        return payload, "ndjson"


def _write_framed_message(
    stream: BinaryIO,
    message: Mapping[str, Any],
    *,
    framing: str,
) -> None:
    encoded = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header)
        stream.write(encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


class RasenMCPServer:
    """Minimal JSON-RPC 2.0 MCP server exposing the five Rasen-Fuukin tools."""

    def __init__(
        self,
        engine: RasenEngine,
        *,
        framing: str = "auto",
        include_v2_tools: bool = False,
    ) -> None:
        if framing not in VALID_FRAMINGS:
            raise ValueError(f"Invalid framing {framing!r}; expected one of: {', '.join(sorted(VALID_FRAMINGS))}")
        self.engine: RasenEngine = engine
        self.framing: str = framing
        self._tool_specs: list[dict[str, Any]] = build_rasen_tool_specs(
            engine,
            include_v2=include_v2_tools,
        )
        all_specs = build_rasen_tool_specs(engine, include_v2=True)
        self._tool_map: dict[str, dict[str, Any]] = {
            spec["name"]: spec for spec in all_specs
        }

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": spec["name"],
                "description": spec["description"],
                "inputSchema": spec["parameters"],
            }
            for spec in self._tool_specs
        ]

    def handle_request(self, request: Mapping[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params")

        if not isinstance(method, str) or not method:
            return self._error(req_id, -32600, "Invalid Request: missing method")

        # Notifications carry no id and expect no reply.
        if "id" not in request or (req_id is None and method.startswith("notifications/")):
            return None

        if method == "initialize":
            return self._result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                },
            )

        if method == "ping":
            return self._result(req_id, {})

        if method == "tools/list":
            return self._result(req_id, {"tools": self.list_tools()})

        if method == "tools/call":
            if not isinstance(params, Mapping):
                return self._error(req_id, -32602, "Invalid params: expected object")
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if not isinstance(tool_name, str) or tool_name not in self._tool_map:
                return self._error(req_id, -32602, f"Unknown tool: {tool_name!r}")
            if arguments is None:
                kwargs: dict[str, Any] = {}
            elif isinstance(arguments, Mapping):
                kwargs = dict(arguments)
            else:
                return self._error(req_id, -32602, "Tool arguments must be an object")

            handler = self._tool_map[tool_name]["handler"]
            try:
                result_obj = handler(**kwargs)
                text = json.dumps(result_obj, ensure_ascii=False)
                return self._result(
                    req_id,
                    {
                        "content": [{"type": "text", "text": text}],
                        "isError": False,
                    },
                )
            except Exception as exc:  # noqa: BLE001 — tool boundary
                err_text = json.dumps(
                    {"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                    ensure_ascii=False,
                )
                return self._result(
                    req_id,
                    {
                        "content": [{"type": "text", "text": err_text}],
                        "isError": True,
                    },
                )

        return self._error(req_id, -32601, f"Method not found: {method}")

    def serve(
        self,
        in_stream: BinaryIO | None = None,
        out_stream: BinaryIO | None = None,
    ) -> int:
        """Serve JSON-RPC requests until EOF on the input stream."""
        reader: BinaryIO = in_stream if in_stream is not None else sys.stdin.buffer
        writer: BinaryIO = out_stream if out_stream is not None else sys.stdout.buffer

        detected_style: str | None = None
        while True:
            try:
                message, detected_framing = _read_framed_message(reader)
                detected_style = detected_framing
            except EOFError:
                break
            except (ValueError, json.JSONDecodeError) as exc:
                exc_framing = getattr(exc, "detected_framing", None)
                if isinstance(exc_framing, str):
                    detected_style = exc_framing
                err_framing = (
                    (detected_style or "ndjson")
                    if self.framing == "auto"
                    else self.framing
                )
                _write_framed_message(
                    writer,
                    self._error(None, -32700, f"Parse error: {exc}"),
                    framing=err_framing,
                )
                if getattr(exc, "fatal", False):
                    break
                continue

            if message is None:
                break

            response = self.handle_request(message)
            if response is not None:
                out_framing = detected_framing if self.framing == "auto" else self.framing
                _write_framed_message(writer, response, framing=out_framing)

        return 0

    @staticmethod
    def _result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }


def run_mcp_stdio(
    *,
    engine: RasenEngine | None = None,
    home: str | None = None,
    db_path: str | None = None,
    framing: str = "auto",
    include_v2_tools: bool = False,
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
) -> int:
    """Convenience entry point starting RasenMCPServer over stdio."""
    owns_engine = engine is None
    active_engine = engine if engine is not None else RasenEngine(home=home, db_path=db_path)
    try:
        server = RasenMCPServer(active_engine, framing=framing, include_v2_tools=include_v2_tools)
        return server.serve(in_stream=in_stream, out_stream=out_stream)
    finally:
        if owns_engine:
            active_engine.close()


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "RasenMCPServer",
    "SERVER_NAME",
    "SERVER_VERSION",
    "VALID_FRAMINGS",
    "run_mcp_stdio",
]
