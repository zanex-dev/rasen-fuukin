"""Three-tier command safety gate (L0/L1/L2) and SQLite approval state machine.

Standard-library only, clean-room implementation for proactive action gating:
- ``L0``: strict read-only allowlist -> ``auto_approved``
- ``L1``: mutable / shell / unknown commands -> ``pending`` until explicitly decided
- ``L2``: privilege escalation, root deletion, registry/account mutation, or
  protected privacy/auth control tampering -> ``rejected_l2`` unconditionally
"""

from __future__ import annotations

import math
import re
import shlex
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Sequence

ACTION_TIERS: tuple[str, ...] = ("L0", "L1", "L2")

STATUS_AUTO_APPROVED = "auto_approved"
STATUS_PENDING = "pending"
STATUS_APPROVED = "approved"
STATUS_REJECTED = "rejected"
STATUS_REJECTED_L2 = "rejected_l2"
STATUS_EXPIRED = "expired"

VALID_PROPOSAL_STATUSES: frozenset[str] = frozenset(
    {
        STATUS_AUTO_APPROVED,
        STATUS_PENDING,
        STATUS_APPROVED,
        STATUS_REJECTED,
        STATUS_REJECTED_L2,
        STATUS_EXPIRED,
    }
)

__all__ = [
    "ACTION_TIERS",
    "STATUS_AUTO_APPROVED",
    "STATUS_PENDING",
    "STATUS_APPROVED",
    "STATUS_REJECTED",
    "STATUS_REJECTED_L2",
    "STATUS_EXPIRED",
    "VALID_PROPOSAL_STATUSES",
    "classify_action_command",
    "ActionProposalGate",
]

_L0_DIRECT_COMMANDS: frozenset[str] = frozenset(
    {
        "ls",
        "dir",
        "pwd",
        "whoami",
        "uptime",
        "df",
        "free",
        "ps",
        "cat",
        "head",
        "tail",
    }
)

_L0_GIT_SUBCOMMANDS: frozenset[str] = frozenset({"status", "log", "diff"})

_L2_FORBIDDEN_COMMANDS: frozenset[str] = frozenset(
    {
        "sudo",
        "su",
        "doas",
        "runas",
        "pkexec",
        "gsudo",
        "mkfs",
        "dd",
        "fdisk",
        "parted",
        "wipefs",
        "diskpart",
        "format",
        "shutdown",
        "reboot",
        "poweroff",
        "halt",
        "reg",
        "regedit",
        "visudo",
        "passwd",
        "useradd",
        "userdel",
        "usermod",
        "icacls",
        "takeown",
    }
)

_SHELL_WRAPPERS: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "ash", "ksh", "cmd", "powershell", "pwsh"}
)

_PRIVACY_AND_AUTH_MARKERS: tuple[str, ...] = (
    ".allow_media",
    ".privacy_guard",
    ".media_policy",
    "privacy_control",
    "media_grant",
    "/etc/shadow",
    "/etc/sudoers",
    "sudoers.d",
)

_SHELL_WRITE_OR_CHAIN_RE = re.compile(r"(?:>>?|[<>]\(|<|\|\||&&?|\||;|`|\$\(|\^[&|<>]|\r|\n)")
_SHELL_ENV_EXPANSION_RE = re.compile(r"(?:%\w+%|!\w+!)")

_CRITICAL_DELETE_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/*",
        "\\*",
        "\\",
        "~",
        "~/",
        "$home",
        "${home}",
        "%userprofile%",
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/boot",
        "/lib",
        "/lib64",
        "/var",
        "/root",
        "/home",
        "/sys",
        "/proc",
        "/dev",
    }
)

_DRIVE_ROOT_RE = re.compile(r"^[a-z]:[\\/]*\*?$")
_SYSTEM_WIN_PATH_RE = re.compile(r"^[a-z]:[\\/]windows(?:[\\/]system32)?[\\/]*$")
_REGISTRY_HIVE_RE = re.compile(r"(?:^|[\s'\"])(?:hklm|hkcu|hkcr|hku|hkcc|registry::)[\\:]")

_L2_INLINE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:^|[\s;|&`'\"(])sudo(?:\s|$)"), "privilege escalation via sudo is forbidden"),
    (re.compile(r"(?:^|[\s;|&`'\"(])(?:runas|pkexec|doas|gsudo)(?:\s|$)"), "privilege escalation command is forbidden"),
    (re.compile(r"(?:^|[\s;|&`'\"(])mkfs(?:\.\w+)?(?:\s|$)"), "filesystem formatting via mkfs is forbidden"),
    (re.compile(r"(?:^|[\s;|&`'\"(])dd\s+"), "raw block device write via dd is forbidden"),
    (re.compile(r"(?:^|[\s;|&`'\"(])(?:shutdown|reboot|poweroff|halt)(?:\s|$)"), "power control command is forbidden"),
    (re.compile(r"(?:^|[\s;|&`'\"(])reg(?:\.exe)?\s+"), "registry modification via reg is forbidden"),
    (re.compile(r"(?:^|[\s;|&`'\"(])regedit(?:\.exe)?(?:\s|$)"), "registry editor invocation is forbidden"),
    (re.compile(r"(?:^|[\s;|&`'\"(])net1?(?:\.exe)?\s+(?:user|localgroup|accounts)(?:\s|$)"), "account management via net is forbidden"),
    (
        re.compile(
            r"(?:^|[\s;|&`'\"(])rm"
            r"(?=[^\n;|&]*\s(?:-[a-z]*r[a-z]*|--recursive)(?:\s|['\";|&`()]|$))"
            r"(?=[^\n;|&]*\s(?:-[a-z]*f[a-z]*|--force)(?:\s|['\";|&`()]|$))"
            r"[^\n;|&]*\s['\"]?"
            r"(?:/(?:(?:etc|usr|var|boot|bin|sbin|lib|lib64|root|home|sys|proc|dev)(?:/\*?)?|\*)?"
            r"|[a-z]:[\\/]windows(?:[\\/]system32)?(?:[\\/]\*?)?)"
            r"['\"]?(?:\s|[;|&`'\")]|$)"
        ),
        "destructive root deletion is forbidden",
    ),
    (re.compile(r"(?:^|[\s;|&`'\"(])(?:rd|rmdir|del|erase)\s+[^\n]*/s\b[^\n]*\s+[a-z]:[\\/](?:windows(?:[\\/]system32)?|\*)?(?:\s|['\"]|$)"), "destructive Windows root or system deletion is forbidden"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;"), "fork bomb pattern is forbidden"),
    (re.compile(r">\s*/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|hd[a-z])"), "raw block device overwrite is forbidden"),
)

_POWERSHELL_REG_MUTATORS: frozenset[str] = frozenset(
    {
        "set-itemproperty",
        "new-itemproperty",
        "remove-itemproperty",
        "clear-itemproperty",
        "new-item",
        "remove-item",
    }
)


def _strip_matching_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {"'", '"'}:
        return token[1:-1]
    return token


def _tokenize_command(command: str) -> tuple[list[str], bool]:
    """Tokenize a shell command while preserving Windows backslashes.

    Returns ``(tokens, parse_warning)``.
    """
    try:
        raw_tokens = shlex.split(command, posix=False)
        tokens = [_strip_matching_quotes(part.strip()) for part in raw_tokens if part.strip()]
        return [t for t in tokens if t], False
    except ValueError:
        fallback = [_strip_matching_quotes(part.strip()) for part in command.strip().split() if part.strip()]
        return [t for t in fallback if t], True


def _normalize_program_name(raw: str) -> str:
    cleaned = raw.strip().strip('"').strip("'").replace("\\", "/")
    base = cleaned.rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1", ".com"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base


def _is_critical_delete_target(arg: str) -> bool:
    norm = arg.strip().strip('"').strip("'").lower()
    if not norm:
        return False
    if norm in _CRITICAL_DELETE_PATHS:
        return True
    if _DRIVE_ROOT_RE.match(norm):
        return True
    if _SYSTEM_WIN_PATH_RE.match(norm):
        return True
    trimmed = norm.rstrip("/\\")
    if trimmed and trimmed in _CRITICAL_DELETE_PATHS:
        return True
    return False


def _is_rm_destructive(args: Sequence[str]) -> bool:
    recursive = False
    targets: list[str] = []
    after_double_dash = False
    for tok in args:
        low = tok.lower()
        if not after_double_dash and low == "--":
            after_double_dash = True
            continue
        if not after_double_dash and low == "--no-preserve-root":
            return True
        if not after_double_dash and low.startswith("--"):
            if low == "--recursive":
                recursive = True
            continue
        if not after_double_dash and low.startswith("-") and len(low) > 1:
            if "r" in low[1:]:
                recursive = True
            continue
        targets.append(tok)
    if not recursive:
        return False
    return any(_is_critical_delete_target(target) for target in targets)


def _is_windows_switch_token(arg: str) -> bool:
    if arg.startswith("-"):
        return True
    if arg.startswith("/") and len(arg) > 1:
        parts = arg.split("/")[1:]
        if parts and all(len(part) == 1 and part.isalpha() for part in parts):
            return True
    return False


def _has_windows_recursive_switch(low_arg: str) -> bool:
    if low_arg in {"/s", "-s"}:
        return True
    if low_arg.startswith("/") and len(low_arg) > 1:
        parts = low_arg.split("/")[1:]
        if parts and all(len(part) == 1 and part.isalpha() for part in parts) and "s" in parts:
            return True
    return False


def _is_windows_destructive_delete(prog: str, args: Sequence[str]) -> bool:
    low_args = [a.lower() for a in args]
    recursive = False
    if prog in {"rd", "rmdir", "del", "erase"}:
        recursive = any(_has_windows_recursive_switch(a) for a in low_args)
    elif prog in {"remove-item", "ri", "rm"}:
        recursive = any(a in {"-recurse", "-r"} for a in low_args)
    if not recursive:
        return False
    return any(
        (a in {"/", "\\", "/*", "\\*"} or _is_critical_delete_target(a))
        for a in args
        if not _is_windows_switch_token(a)
    )


def _has_unsafe_git_tail_option(tail_args: Sequence[str]) -> bool:
    for arg in tail_args:
        if arg == "--":
            break
        if arg in {"--output", "--ext-diff", "--textconv", "--no-index", "-O", "--exec"}:
            return True
        if arg.startswith(("--output=", "-O", "--exec=")):
            return True
    return False


def _extract_git_subcommand(args: Sequence[str]) -> tuple[str | None, bool]:
    """Return ``(subcommand, has_unsafe_option)`` for a git argument tail."""
    idx = 0
    n = len(args)
    while idx < n:
        tok = args[idx]
        if tok == "--":
            return None, True
        if tok in {"-c", "--config-env", "--exec-path", "--git-dir", "--work-tree"}:
            return None, True
        if tok.startswith(("-c", "--exec-path=", "--git-dir=", "--work-tree=", "--config-env=")):
            return None, True
        if tok == "-C":
            if idx + 1 >= n:
                return None, True
            idx += 2
            continue
        if tok in {"--no-pager", "-P", "--paginate", "-p"}:
            idx += 1
            continue
        if tok.startswith("-"):
            return None, True
        subcmd = tok.lower()
        if _has_unsafe_git_tail_option(args[idx + 1 :]):
            return subcmd, True
        return subcmd, False
    return None, False


def classify_action_command(command: str) -> tuple[str, str]:
    """Classify a command string into ``("L0" | "L1" | "L2", reason)``."""
    if not isinstance(command, str):
        raise TypeError("command must be a string")
    raw = command.strip()
    if not raw:
        return "L2", "empty command is forbidden"

    tokens, parse_warning = _tokenize_command(raw)
    if not tokens:
        return "L2", "empty command is forbidden"

    prog = _normalize_program_name(tokens[0])
    args = tokens[1:]
    raw_lower = raw.lower()
    joined_lower = " ".join(tokens).lower()

    # 1. Privacy control / privilege auth file tampering -> L2
    for marker in _PRIVACY_AND_AUTH_MARKERS:
        if marker in raw_lower or marker in joined_lower:
            return (
                "L2",
                f"accessing or modifying protected privacy/auth path ({marker}) is forbidden",
            )

    # 2. Unconditionally forbidden binaries -> L2
    if prog in _L2_FORBIDDEN_COMMANDS or prog.startswith("mkfs."):
        return "L2", f"command '{prog}' is unconditionally forbidden (L2)"

    # 3. Account / privilege management subcommands -> L2
    if prog in {"net", "net1"} and args and args[0].lower() in {"user", "localgroup", "accounts"}:
        return "L2", f"account management command '{prog} {args[0].lower()}' is forbidden (L2)"

    # 4. PowerShell registry mutation -> L2
    if prog in _POWERSHELL_REG_MUTATORS and _REGISTRY_HIVE_RE.search(raw_lower):
        return "L2", f"registry mutation via '{prog}' is forbidden (L2)"

    # 5. Permission mutation on critical system paths -> L2
    if prog in {"chmod", "chown"} and any(_is_critical_delete_target(a) for a in args):
        return "L2", f"permission mutation on critical system path via '{prog}' is forbidden (L2)"

    # 6. Catastrophic recursive deletion -> L2
    if prog == "rm" and _is_rm_destructive(args):
        return "L2", "destructive recursive deletion targeting root or system path is forbidden (L2)"
    if prog in {"rd", "rmdir", "del", "erase", "remove-item", "ri"} and _is_windows_destructive_delete(prog, args):
        return "L2", "destructive recursive deletion targeting drive root or system path is forbidden (L2)"

    # 7. Inline L2 payload inspection (covers shell wrappers and chained payloads)
    for pattern, reason in _L2_INLINE_PATTERNS:
        if pattern.search(raw_lower) or pattern.search(joined_lower):
            return "L2", reason

    # 8. Malformed quoting or shell wrappers -> L1
    if parse_warning:
        return "L1", "command contains unclosed quotes and requires explicit approval (L1)"

    if prog in _SHELL_WRAPPERS:
        return "L1", f"shell wrapper '{prog}' requires explicit approval (L1)"

    # 9. Redirection / chaining / subshell metacharacters & variable expansion -> L1
    if _SHELL_WRITE_OR_CHAIN_RE.search(raw):
        return "L1", "command contains redirection or shell chaining operators and requires approval (L1)"
    if _SHELL_ENV_EXPANSION_RE.search(raw):
        return "L1", "command contains shell variable expansion and requires approval (L1)"

    if re.match(r"""^(?:"[^"]*"|'[^']*')[^ \t\r\n]""", raw):
        return "L1", "quoted executable target concatenation requires explicit approval (L1)"

    raw_target = tokens[0].strip().strip('"').strip("'")
    if any(char in raw_target for char in "/\\:") or raw_target.lower() != prog or "." in raw_target:
        return "L1", "explicit path or scripted executable target requires explicit approval (L1)"

    # 10. Strict L0 read-only allowlist
    if prog in _L0_DIRECT_COMMANDS:
        return "L0", f"readonly allowlisted command '{prog}'"

    if prog == "git":
        subcmd, unsafe = _extract_git_subcommand(args)
        if not unsafe and subcmd in _L0_GIT_SUBCOMMANDS:
            return "L0", f"readonly allowlisted command 'git {subcmd}'"
        return "L1", f"git command '{subcmd or 'unknown'}' requires explicit approval (L1)"

    # 11. Everything else defaults to L1 approval
    return "L1", f"command '{prog}' is not in readonly allowlist and requires approval (L1)"


class _ActionConnContext:
    def __init__(self, gate: "ActionProposalGate", *, write: bool) -> None:
        self._gate = gate
        self._write = write
        self._hub_cm: Any = None
        self._conn: sqlite3.Connection | None = None

    def __enter__(self) -> sqlite3.Connection:
        if self._gate._hub is not None:
            self._hub_cm = (
                self._gate._hub.transaction()
                if self._write
                else self._gate._hub.locked()
            )
            return self._hub_cm.__enter__()
        self._conn = self._gate._connect()
        return self._conn

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        if self._hub_cm is not None:
            return self._hub_cm.__exit__(exc_type, exc, tb)
        assert self._conn is not None
        try:
            if self._write:
                if exc_type is None:
                    self._conn.commit()
                else:
                    self._conn.rollback()
            return False
        finally:
            self._gate._close_if_transient(self._conn)


class ActionProposalGate:
    """SQLite-backed approval state machine for ``L0``/``L1``/``L2`` actions.

    Creates only the ``action_approvals`` table inside ``db_path``.
    """

    def __init__(
        self,
        db_path: Path | str,
        *,
        default_ttl_sec: float = 300.0,
        hub: "RasenSQLiteHub | None" = None,
    ) -> None:
        if not isinstance(default_ttl_sec, (int, float)) or float(default_ttl_sec) <= 0.0:
            raise ValueError("default_ttl_sec must be a positive number")
        self._default_ttl_sec: float = float(default_ttl_sec)
        self._hub = hub
        self._mem_conn: sqlite3.Connection | None = None

        if self._hub is not None:
            self._lock: Any = self._hub.lock
            self._is_memory = bool(getattr(self._hub, "is_memory", False))
            self._db_path = Path(str(self._hub.db_path))
        else:
            self._lock = threading.Lock()
            self._is_memory = str(db_path) == ":memory:"
            self._db_path = Path(db_path) if not self._is_memory else Path(":memory:")
            if not self._is_memory:
                self._db_path.parent.mkdir(parents=True, exist_ok=True)
            else:
                self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
                self._mem_conn.row_factory = sqlite3.Row

        self._init_schema()

    def close(self) -> None:
        """Close persistent in-memory connection; safe no-op when using an external hub."""
        if self._hub is not None:
            return
        with self._lock:
            if self._mem_conn is not None:
                self._mem_conn.close()
                self._mem_conn = None

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def default_ttl_sec(self) -> float:
        return self._default_ttl_sec

    def _connect(self) -> sqlite3.Connection:
        if self._mem_conn is not None:
            return self._mem_conn
        conn = sqlite3.connect(str(self._db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _close_if_transient(self, conn: sqlite3.Connection) -> None:
        if self._mem_conn is None:
            conn.close()

    def _acquire(self, *, write: bool = False) -> _ActionConnContext:
        return _ActionConnContext(self, write=write)

    def _init_schema(self) -> None:
        with self._lock:
            with self._acquire(write=True) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS action_approvals (
                        proposal_id TEXT PRIMARY KEY,
                        intent_id TEXT NOT NULL,
                        command TEXT NOT NULL,
                        summary TEXT NOT NULL DEFAULT '',
                        tier TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        status TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        expires_at REAL NOT NULL,
                        decided_at REAL,
                        decided_by TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_action_approvals_status_expires
                    ON action_approvals(status, expires_at)
                    """
                )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "proposal_id": str(row["proposal_id"]),
            "intent_id": str(row["intent_id"]),
            "command": str(row["command"]),
            "summary": str(row["summary"]),
            "tier": str(row["tier"]),
            "reason": str(row["reason"]),
            "status": str(row["status"]),
            "created_at": float(row["created_at"]),
            "expires_at": float(row["expires_at"]),
            "decided_at": None if row["decided_at"] is None else float(row["decided_at"]),
            "decided_by": str(row["decided_by"]),
        }

    def propose(
        self,
        intent_id: str,
        command: str,
        *,
        summary: str = "",
        now_epoch: float | None = None,
        ttl_sec: float | None = None,
    ) -> dict[str, Any]:
        """Classify ``command`` and persist an approval record.

        - ``L0`` -> ``auto_approved``
        - ``L1`` -> ``pending``
        - ``L2`` -> ``rejected_l2``
        """
        if not isinstance(intent_id, str) or not intent_id.strip():
            raise ValueError("intent_id must be a non-empty string")
        if not isinstance(command, str):
            raise TypeError("command must be a string")

        if ttl_sec is None:
            effective_ttl = self._default_ttl_sec
        else:
            if isinstance(ttl_sec, bool):
                raise ValueError("ttl_sec must be a finite positive number")
            effective_ttl = float(ttl_sec)
        if not math.isfinite(effective_ttl) or effective_ttl <= 0.0:
            raise ValueError("ttl_sec must be a finite positive number")

        if now_epoch is None:
            now = float(time.time())
        else:
            if isinstance(now_epoch, bool):
                raise ValueError("now_epoch must be a finite number")
            now = float(now_epoch)
        if not math.isfinite(now):
            raise ValueError("now_epoch must be a finite number")
        tier, reason = classify_action_command(command)

        if tier == "L0":
            status = STATUS_AUTO_APPROVED
            decided_at: float | None = now
            decided_by = "policy:L0"
        elif tier == "L1":
            status = STATUS_PENDING
            decided_at = None
            decided_by = ""
        else:
            status = STATUS_REJECTED_L2
            decided_at = now
            decided_by = "policy:L2"

        proposal_id = f"prop-{uuid.uuid4().hex[:16]}"
        expires_at = now + effective_ttl
        clean_intent = intent_id.strip()
        clean_summary = str(summary or "")

        with self._lock:
            with self._acquire(write=True) as conn:
                conn.execute(
                    """
                    INSERT INTO action_approvals (
                        proposal_id, intent_id, command, summary,
                        tier, reason, status,
                        created_at, expires_at, decided_at, decided_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        proposal_id,
                        clean_intent,
                        command,
                        clean_summary,
                        tier,
                        reason,
                        status,
                        now,
                        expires_at,
                        decided_at,
                        decided_by,
                    ),
                )

        return {
            "proposal_id": proposal_id,
            "intent_id": clean_intent,
            "command": command,
            "summary": clean_summary,
            "tier": tier,
            "reason": reason,
            "status": status,
            "created_at": now,
            "expires_at": expires_at,
            "decided_at": decided_at,
            "decided_by": decided_by,
        }

    def decide(
        self,
        proposal_id: str,
        *,
        approve: bool,
        actor: str = "user",
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        """Apply an approval decision to a pending proposal.

        If the proposal has expired at ``now_epoch``, marks it ``expired`` first
        and refuses to approve it. Non-pending proposals remain immutable.
        """
        if not isinstance(proposal_id, str) or not proposal_id.strip():
            raise ValueError("proposal_id must be a non-empty string")
        pid = proposal_id.strip()
        if now_epoch is None:
            now = float(time.time())
        else:
            if isinstance(now_epoch, bool):
                raise ValueError("now_epoch must be a finite number")
            now = float(now_epoch)
        if not math.isfinite(now):
            raise ValueError("now_epoch must be a finite number")
        clean_actor = str(actor or "user").strip() or "user"

        with self._lock:
            with self._acquire(write=True) as conn:
                row = conn.execute(
                    "SELECT * FROM action_approvals WHERE proposal_id = ?",
                    (pid,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"unknown proposal_id: {pid}")

                record = self._row_to_dict(row)
                if record["status"] != STATUS_PENDING:
                    record["changed"] = False
                    return record

                if now < float(record["created_at"]):
                    raise ValueError("now_epoch cannot be earlier than proposal created_at")

                if now >= record["expires_at"]:
                    conn.execute(
                        """
                        UPDATE action_approvals
                        SET status = ?, decided_at = ?, decided_by = ?
                        WHERE proposal_id = ? AND status = ?
                        """,
                        (STATUS_EXPIRED, now, "policy:ttl", pid, STATUS_PENDING),
                    )
                    record["status"] = STATUS_EXPIRED
                    record["decided_at"] = now
                    record["decided_by"] = "policy:ttl"
                    record["changed"] = False
                    return record

                next_status = STATUS_APPROVED if bool(approve) else STATUS_REJECTED
                conn.execute(
                    """
                    UPDATE action_approvals
                    SET status = ?, decided_at = ?, decided_by = ?
                    WHERE proposal_id = ? AND status = ?
                    """,
                    (next_status, now, clean_actor, pid, STATUS_PENDING),
                )
                record["status"] = next_status
                record["decided_at"] = now
                record["decided_by"] = clean_actor
                record["changed"] = True
                return record

    def expire_stale(self, *, now_epoch: float | None = None) -> int:
        """Mark all overdue pending proposals as ``expired`` and return count."""
        now = float(time.time() if now_epoch is None else now_epoch)
        with self._lock:
            with self._acquire(write=True) as conn:
                cur = conn.execute(
                    """
                    UPDATE action_approvals
                    SET status = ?, decided_at = ?, decided_by = ?
                    WHERE status = ? AND expires_at <= ?
                    """,
                    (STATUS_EXPIRED, now, "policy:ttl", STATUS_PENDING, now),
                )
                return int(cur.rowcount)

    def get_proposal(self, proposal_id: str) -> dict[str, Any] | None:
        """Fetch a single proposal by ID, or ``None`` if absent."""
        if not isinstance(proposal_id, str) or not proposal_id.strip():
            return None
        with self._lock:
            with self._acquire(write=False) as conn:
                row = conn.execute(
                    "SELECT * FROM action_approvals WHERE proposal_id = ?",
                    (proposal_id.strip(),),
                ).fetchone()
                return None if row is None else self._row_to_dict(row)

    def list_proposals(self, *, status: str | None = STATUS_PENDING) -> list[dict[str, Any]]:
        """List proposals filtered by ``status`` (or all proposals if ``None``)."""
        with self._lock:
            with self._acquire(write=False) as conn:
                if status is None:
                    rows = conn.execute(
                        "SELECT * FROM action_approvals ORDER BY created_at DESC, proposal_id ASC"
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT * FROM action_approvals
                        WHERE status = ?
                        ORDER BY created_at DESC, proposal_id ASC
                        """,
                        (str(status),),
                    ).fetchall()
                return [self._row_to_dict(r) for r in rows]
