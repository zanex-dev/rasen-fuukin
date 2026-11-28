"""Non-destructive MCP companion config renderer and installer plugin."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Mapping

from rasen_fuukin.core.kernel import RasenKernel

DEFAULT_SERVER_NAME: str = "rasen-fuukin"
VALID_MCP_FRAMINGS: frozenset[str] = frozenset({"auto", "ndjson", "content-length"})


def render_mcp_server_config(
    python_executable: str | None = None,
    *,
    server_name: str = DEFAULT_SERVER_NAME,
    home: str | Path | None = None,
    db_path: str | Path | None = None,
    framing: str = "auto",
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Render a standard ``mcpServers`` snippet pointing to ``rasen_fuukin.cli mcp``."""
    if not isinstance(server_name, str) or not server_name.strip():
        raise ValueError("server_name must be a non-empty string")
    if framing not in VALID_MCP_FRAMINGS:
        choices = ", ".join(sorted(VALID_MCP_FRAMINGS))
        raise ValueError(f"Invalid framing {framing!r}; expected one of: {choices}")

    exe = (
        python_executable.strip()
        if isinstance(python_executable, str) and python_executable.strip()
        else sys.executable
    )
    args: list[str] = ["-m", "rasen_fuukin.cli"]
    if home is not None and str(home).strip():
        args.extend(["--home", str(home)])
    if db_path is not None and str(db_path).strip():
        args.extend(["--db", str(db_path)])
    args.extend(["mcp", "--framing", framing])

    env_map: dict[str, str] = {}
    if extra_env is not None:
        if not isinstance(extra_env, Mapping):
            raise TypeError("extra_env must be a mapping of string keys/values")
        for key, val in extra_env.items():
            if not isinstance(key, str) or not isinstance(val, str):
                raise TypeError("extra_env keys and values must be strings")
            env_map[key] = val

    return {
        "mcpServers": {
            server_name.strip(): {
                "command": exe,
                "args": args,
                "env": env_map,
            }
        }
    }


def _next_backup_path(config_path: Path, tag: str = "corrupt_backup") -> Path:
    suffix = config_path.suffix or ".json"
    stem = config_path.stem if config_path.suffix else config_path.name
    version = 1
    while True:
        candidate = config_path.with_name(f"{stem}.{tag}_v{version}{suffix}")
        if not candidate.exists():
            return candidate
        version += 1


def _atomic_write_json(target_path: Path, payload: Mapping[str, Any]) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target_path.parent),
        prefix=f".{target_path.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class CompanionInstaller:
    """Non-destructive installer/uninstaller for MCP client JSON config files."""

    def __init__(
        self,
        config_path: str | Path,
        *,
        server_name: str = DEFAULT_SERVER_NAME,
    ) -> None:
        if not isinstance(server_name, str) or not server_name.strip():
            raise ValueError("server_name must be a non-empty string")
        self.config_path: Path = Path(config_path).expanduser().resolve()
        self.server_name: str = server_name.strip()

    def _read_config(self) -> tuple[dict[str, Any] | None, str | None, bytes | None]:
        """Return (parsed_dict_or_none, error_message_or_none, raw_bytes_or_none)."""
        if not self.config_path.exists():
            return {}, None, None
        raw_bytes = self.config_path.read_bytes()
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        if not raw_text.strip():
            return {}, None, raw_bytes
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return None, f"JSONDecodeError: {exc}", raw_bytes
        if not isinstance(parsed, dict):
            return (
                None,
                f"Expected top-level JSON object, got {type(parsed).__name__}",
                raw_bytes,
            )
        return parsed, None, raw_bytes

    def _backup_raw(self, raw_bytes: bytes, *, tag: str = "corrupt_backup") -> Path:
        backup_path = _next_backup_path(self.config_path, tag=tag)
        backup_path.parent.mkdir(parents=True, exist_ok=True)
        backup_path.write_bytes(raw_bytes)
        return backup_path

    def status(self) -> dict[str, Any]:
        """Inspect installation state without modifying the target config file."""
        exists = self.config_path.exists()
        if not exists:
            return {
                "exists": False,
                "valid_json": True,
                "installed": False,
                "config_path": str(self.config_path),
                "server_name": self.server_name,
                "server_config": None,
                "other_servers": [],
                "error": None,
            }

        parsed, err, _ = self._read_config()
        if parsed is None:
            return {
                "exists": True,
                "valid_json": False,
                "installed": False,
                "config_path": str(self.config_path),
                "server_name": self.server_name,
                "server_config": None,
                "other_servers": [],
                "error": err,
            }

        servers = parsed.get("mcpServers")
        if not isinstance(servers, Mapping):
            servers = {}
        entry = servers.get(self.server_name)
        other_servers = sorted(
            str(k) for k in servers.keys() if str(k) != self.server_name
        )
        return {
            "exists": True,
            "valid_json": True,
            "installed": self.server_name in servers,
            "config_path": str(self.config_path),
            "server_name": self.server_name,
            "server_config": copy.deepcopy(dict(entry)) if isinstance(entry, Mapping) else entry,
            "other_servers": other_servers,
            "error": None,
        }

    def install(
        self,
        *,
        python_executable: str | None = None,
        home: str | Path | None = None,
        db_path: str | Path | None = None,
        framing: str = "auto",
        extra_env: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Merge the Rasen-Fuukin MCP server entry non-destructively (auto-backing up bad JSON)."""
        snippet = render_mcp_server_config(
            python_executable=python_executable,
            server_name=self.server_name,
            home=home,
            db_path=db_path,
            framing=framing,
            extra_env=extra_env,
        )
        server_entry = snippet["mcpServers"][self.server_name]

        parsed, err, raw_bytes = self._read_config()
        backup_path: Path | None = None
        corrupt_recovered = False

        if parsed is None:
            assert raw_bytes is not None
            backup_path = self._backup_raw(raw_bytes, tag="corrupt_backup")
            corrupt_recovered = True
            data: dict[str, Any] = {}
        else:
            data = copy.deepcopy(parsed)

        servers = data.get("mcpServers")
        if not isinstance(servers, dict):
            if servers is not None and raw_bytes is not None and backup_path is None:
                backup_path = self._backup_raw(raw_bytes, tag="corrupt_backup")
                corrupt_recovered = True
            servers = {}
            data["mcpServers"] = servers

        servers[self.server_name] = copy.deepcopy(server_entry)
        _atomic_write_json(self.config_path, data)

        other_servers = sorted(
            str(k) for k in servers.keys() if str(k) != self.server_name
        )
        return {
            "status": "installed",
            "config_path": str(self.config_path),
            "server_name": self.server_name,
            "server_config": copy.deepcopy(server_entry),
            "backup_path": str(backup_path) if backup_path is not None else None,
            "corrupt_recovered": corrupt_recovered,
            "corrupt_error": err,
            "other_servers": other_servers,
        }

    def uninstall(self) -> dict[str, Any]:
        """Remove only this MCP server entry while preserving all sibling entries."""
        if not self.config_path.exists():
            return {
                "status": "not_found",
                "removed": False,
                "config_path": str(self.config_path),
                "server_name": self.server_name,
                "backup_path": None,
                "corrupt_recovered": False,
                "other_servers": [],
            }

        parsed, err, raw_bytes = self._read_config()
        if parsed is None:
            assert raw_bytes is not None
            backup_path = self._backup_raw(raw_bytes, tag="corrupt_backup")
            return {
                "status": "corrupt_backed_up",
                "removed": False,
                "config_path": str(self.config_path),
                "server_name": self.server_name,
                "backup_path": str(backup_path),
                "corrupt_recovered": True,
                "corrupt_error": err,
                "other_servers": [],
            }

        data = copy.deepcopy(parsed)
        servers = data.get("mcpServers")
        if not isinstance(servers, dict) or self.server_name not in servers:
            other_servers = (
                sorted(str(k) for k in servers.keys())
                if isinstance(servers, Mapping)
                else []
            )
            return {
                "status": "not_installed",
                "removed": False,
                "config_path": str(self.config_path),
                "server_name": self.server_name,
                "backup_path": None,
                "corrupt_recovered": False,
                "other_servers": other_servers,
            }

        del servers[self.server_name]
        _atomic_write_json(self.config_path, data)
        other_servers = sorted(str(k) for k in servers.keys())
        return {
            "status": "uninstalled",
            "removed": True,
            "config_path": str(self.config_path),
            "server_name": self.server_name,
            "backup_path": None,
            "corrupt_recovered": False,
            "other_servers": other_servers,
        }


class CompanionPlugin:
    """Official built-in plugin exposing MCP companion config rendering/installation."""

    name: str = "companion"

    def register_cli(self, kernel: RasenKernel) -> None:
        kernel.register_cli(
            "companion",
            self._handle_cli,
            help_text="Render or manage non-destructive MCP companion configuration.",
            plugin_name=self.name,
            replace=True,
        )

    def _handle_cli(
        self,
        *_args: Any,
        python_executable: str | None = None,
        config_path: str | Path | None = None,
        action: str = "render",
        **_kwargs: Any,
    ) -> dict[str, Any]:
        if config_path is None or action == "render":
            return render_mcp_server_config(python_executable=python_executable)
        installer = CompanionInstaller(config_path)
        if action == "install":
            return installer.install(python_executable=python_executable)
        if action == "uninstall":
            return installer.uninstall()
        if action == "status":
            return installer.status()
        raise ValueError(f"Unsupported companion action: {action!r}")


def create_plugin() -> CompanionPlugin:
    """Factory returning a fresh ``CompanionPlugin`` instance."""
    return CompanionPlugin()


__all__ = [
    "DEFAULT_SERVER_NAME",
    "VALID_MCP_FRAMINGS",
    "CompanionInstaller",
    "CompanionPlugin",
    "create_plugin",
    "render_mcp_server_config",
]
