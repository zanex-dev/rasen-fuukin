"""Pure-stdlib security vault, intention HMAC seals, and anti-bomb bundles.

Provides:
- ``SecretVault``: At-rest local credential store using Windows DPAPI via
  ``ctypes`` on win32 and atomic ``0600`` storage on POSIX, with strict
  corruption refusal on read/update paths.
- Domain-separated ``PBKDF2-HMAC-SHA256`` key derivation and canonical JSON
  ``HMAC-SHA256`` signing/verification (``AAD_INTENTION``, ``AAD_BUNDLE``).
- ``IntentionSealStore``: Row-level HMAC-SHA256 tamper-detection seal table
  ``intention_seals(intent_id PRIMARY KEY, hmac_hex, sealed_at)``.
- ``export_safe_bundle`` / ``import_safe_bundle``: Consistent SQLite backup
  packaged into a ``ZIP_STORED`` (zero-compression) archive with HMAC-signed
  manifest, anti-decompression-bomb streaming limits, path-traversal guards,
  and SHA-256 idempotent materialization.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from contextlib import closing, contextmanager, nullcontext
from datetime import UTC, datetime
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
from typing import Any
import zipfile

from rasen_fuukin.core.contracts import TypedIntention

AAD_INTENTION: bytes = b"rasen-intention-v1"
AAD_BUNDLE: bytes = b"rasen-bundle-v1"

DEFAULT_VAULT_FILENAME: str = ".rasen_vault.json"
DEFAULT_MAX_BUNDLE_BYTES: int = 64 * 1024 * 1024
_MAX_MANIFEST_BYTES: int = 1024 * 1024
_STREAM_CHUNK_BYTES: int = 1024 * 1024
_DPAPI_ENTROPY: bytes = b"rasen-fuukin-vault-dpapi-v1"
_BUNDLE_FORMAT: str = "rasen-safe-bundle-v1"
_DB_MEMBER_NAME: str = "intentions.sqlite3"
_MANIFEST_MEMBER_NAME: str = "manifest.json"
_SQLITE_MAGIC: bytes = b"SQLite format 3\x00"
_MASTER_KEY_FIELD: str = "_master_key_hex"
_SECRETS_FIELD: str = "secrets"
_SAFE_INNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_PATH_LOCKS: dict[str, Any] = {}
_PATH_LOCKS_LOCK = threading.Lock()
_THREAD_LOCK_DEPTH = threading.local()

__all__ = [
    "AAD_INTENTION",
    "AAD_BUNDLE",
    "DEFAULT_MAX_BUNDLE_BYTES",
    "DEFAULT_VAULT_FILENAME",
    "SecretVault",
    "IntentionSealStore",
    "canonical_json_bytes",
    "derive_domain_key",
    "sign_canonical",
    "verify_canonical",
    "export_safe_bundle",
    "import_safe_bundle",
]


# ==================== Windows DPAPI Helpers (stdlib ctypes) ====================
if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _CRYPTPROTECT_UI_FORBIDDEN = 0x01

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    _kernel32.LocalFree.restype = wintypes.HLOCAL

    def _make_blob(raw: bytes) -> tuple[_DATA_BLOB, Any]:
        buf = ctypes.create_string_buffer(raw, len(raw))
        blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        return blob, buf

    def _dpapi_seal(raw: bytes) -> bytes:
        in_blob, _in_ref = _make_blob(raw)
        ent_blob, _ent_ref = _make_blob(_DPAPI_ENTROPY)
        out_blob = _DATA_BLOB()
        if not _crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "rasen-fuukin-vault",
            ctypes.byref(ent_blob),
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        ):
            raise OSError(f"DPAPI CryptProtectData failed: {ctypes.get_last_error()}")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                _kernel32.LocalFree(out_blob.pbData)

    def _dpapi_open(enc: bytes) -> bytes:
        in_blob, _in_ref = _make_blob(enc)
        ent_blob, _ent_ref = _make_blob(_DPAPI_ENTROPY)
        out_blob = _DATA_BLOB()
        if not _crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        ):
            raise OSError(f"DPAPI CryptUnprotectData failed: {ctypes.get_last_error()}")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                _kernel32.LocalFree(out_blob.pbData)

else:

    def _dpapi_seal(raw: bytes) -> bytes:  # pragma: no cover - non-Windows fallback
        raise OSError("Windows DPAPI is unavailable on this platform")

    def _dpapi_open(enc: bytes) -> bytes:  # pragma: no cover - non-Windows fallback
        raise OSError("Windows DPAPI is unavailable on this platform")


# ==================== Domain-Separated PBKDF2 / HMAC-SHA256 ====================
def _validate_domain_tag(domain_tag: bytes) -> bytes:
    if not isinstance(domain_tag, (bytes, bytearray)) or not domain_tag:
        raise ValueError("domain_tag must be non-empty bytes")
    tag = bytes(domain_tag)
    if b"\x00" in tag:
        raise ValueError("domain_tag must not contain NUL bytes")
    return tag


def _validate_key(key: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ValueError("master_key must be non-empty bytes")
    return bytes(key)


def _validate_secret_name(key: str) -> str:
    if not isinstance(key, str) or not key.strip():
        raise ValueError("secret key must be a non-empty string")
    return key


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize a mapping to deterministic UTF-8 canonical JSON bytes."""
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be a Mapping")
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def derive_domain_key(
    secret: bytes | str,
    salt: bytes,
    *,
    domain_tag: bytes = AAD_INTENTION,
    iterations: int = 200_000,
    dklen: int = 32,
) -> bytes:
    """Derive a domain-separated key using stdlib PBKDF2-HMAC-SHA256."""
    tag = _validate_domain_tag(domain_tag)
    if isinstance(secret, str):
        secret_bytes = secret.encode("utf-8")
    elif isinstance(secret, (bytes, bytearray)):
        secret_bytes = bytes(secret)
    else:
        raise TypeError("secret must be bytes or str")
    if not secret_bytes:
        raise ValueError("secret must not be empty")
    if not isinstance(salt, (bytes, bytearray)) or not salt:
        raise ValueError("salt must be non-empty bytes")
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    if dklen < 16:
        raise ValueError("dklen must be >= 16")
    return hashlib.pbkdf2_hmac(
        "sha256",
        secret_bytes,
        tag + b"\x00" + bytes(salt),
        iterations,
        dklen=dklen,
    )


def sign_canonical(
    payload: Mapping[str, Any],
    key: bytes,
    *,
    domain_tag: bytes = AAD_INTENTION,
) -> str:
    """Compute domain-separated HMAC-SHA256 over canonical JSON payload."""
    key_bytes = _validate_key(key)
    tag = _validate_domain_tag(domain_tag)
    body = canonical_json_bytes(payload)
    return hmac.new(key_bytes, tag + b"\x00" + body, hashlib.sha256).hexdigest()


def verify_canonical(
    payload: Mapping[str, Any],
    signature_hex: str,
    key: bytes,
    *,
    domain_tag: bytes = AAD_INTENTION,
) -> bool:
    """Constant-time verification of a domain-separated canonical JSON HMAC."""
    if not isinstance(signature_hex, str):
        return False
    candidate = signature_hex.strip().lower()
    if not _HEX_64_RE.fullmatch(candidate):
        return False
    try:
        expected = sign_canonical(payload, key, domain_tag=domain_tag)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, candidate)


# ==================== At-Rest Credential Vault ====================
class SecretVault:
    """Local credential vault with Win32 DPAPI / POSIX 0600 atomic writes.

    Refuses to overwrite corrupted vault files on update/key-creation paths.
    """

    def __init__(self, vault_path: Path | str | None = None) -> None:
        if vault_path is None:
            self.vault_path = Path.home() / DEFAULT_VAULT_FILENAME
        else:
            self.vault_path = Path(vault_path)

    @contextmanager
    def _exclusive(self):
        path = self.vault_path.resolve()
        norm_path = os.path.normcase(str(path))
        with _PATH_LOCKS_LOCK:
            lock = _PATH_LOCKS.setdefault(norm_path, threading.RLock())
        with lock:
            if not hasattr(_THREAD_LOCK_DEPTH, "paths"):
                _THREAD_LOCK_DEPTH.paths = {}
            depths = _THREAD_LOCK_DEPTH.paths
            if depths.get(norm_path, 0) > 0:
                depths[norm_path] += 1
                try:
                    yield
                finally:
                    depths[norm_path] -= 1
                return
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                lock_file = open(str(path) + ".lock", "a+b")
            except (PermissionError, FileNotFoundError):
                if path.exists():
                    raise
                # In-memory substitutes may have no writable backing directory.
                yield
                return
            with lock_file:
                if os.name == "nt":
                    import msvcrt

                    lock_file.seek(0)
                    while True:
                        try:
                            msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                            break
                        except OSError as exc:
                            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                                raise
                            time.sleep(0.005)
                else:
                    import fcntl

                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                depths[norm_path] = 1
                try:
                    yield
                finally:
                    del depths[norm_path]
                    if os.name == "nt":
                        lock_file.seek(0)
                        msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _read_strict(self) -> tuple[dict[str, Any], bool]:
        """Strictly read and decode the vault; raises ValueError on corruption.

        Returns ``(data, was_legacy_plaintext)``.
        """
        try:
            raw_text = self.vault_path.read_text(encoding="utf-8")
            obj = json.loads(raw_text)
        except Exception as exc:
            raise ValueError(f"Corrupted vault JSON in {self.vault_path}") from exc

        if not isinstance(obj, dict):
            raise ValueError(f"Corrupted vault root structure in {self.vault_path}")

        vault_kind = obj.get("_vault")
        if vault_kind == "dpapi_v2":
            if sys.platform != "win32":
                raise ValueError(
                    "Cannot decrypt Windows DPAPI vault on a non-Windows platform"
                )
            blob = obj.get("blob")
            if not isinstance(blob, str) or not blob:
                raise ValueError(f"Missing DPAPI blob in {self.vault_path}")
            try:
                decrypted = _dpapi_open(bytes.fromhex(blob)).decode("utf-8")
                dec_obj = json.loads(decrypted)
            except Exception as exc:
                raise ValueError(
                    f"Failed to decrypt DPAPI vault payload in {self.vault_path}"
                ) from exc
            if not isinstance(dec_obj, dict):
                raise ValueError(
                    f"Corrupted decrypted DPAPI vault payload in {self.vault_path}"
                )
            return dec_obj, False

        if vault_kind == "posix_0600_v2":
            blob = obj.get("blob")
            if not isinstance(blob, str) or not blob:
                raise ValueError(f"Missing POSIX vault blob in {self.vault_path}")
            try:
                decoded = base64.b64decode(blob.encode("ascii"), validate=True).decode(
                    "utf-8"
                )
                dec_obj = json.loads(decoded)
            except Exception as exc:
                raise ValueError(
                    f"Failed to decode POSIX vault payload in {self.vault_path}"
                ) from exc
            if not isinstance(dec_obj, dict):
                raise ValueError(
                    f"Corrupted decoded POSIX vault payload in {self.vault_path}"
                )
            return dec_obj, False

        if vault_kind is not None:
            raise ValueError(
                f"Unsupported vault format {vault_kind!r} in {self.vault_path}"
            )

        return dict(obj), True

    def load(
        self, *, strict: bool = False, for_update: bool = False
    ) -> dict[str, Any]:
        """Load vault payload from disk.

        When ``strict=True`` or ``for_update=True``, any corruption or
        decryption error raises ``ValueError`` so callers never silently
        clobber an existing vault.
        """
        require_strict = bool(strict or for_update)
        with nullcontext() if require_strict else self._exclusive():
            if not self.vault_path.exists():
                return {}
            try:
                data, was_legacy = self._read_strict()
            except ValueError:
                if require_strict:
                    raise
                return {}
            if was_legacy and not require_strict:
                try:
                    self.save(data)
                except OSError:
                    pass
            return data

    def save(self, data: Mapping[str, Any]) -> None:
        """Atomically persist vault payload using Win32 DPAPI or POSIX 0600."""
        if not isinstance(data, Mapping):
            raise TypeError("vault data must be a Mapping")

        parent = self.vault_path.resolve().parent
        parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(
            dict(data),
            ensure_ascii=False,
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")

        if sys.platform == "win32":
            envelope = {"_vault": "dpapi_v2", "blob": _dpapi_seal(raw).hex()}
        else:
            envelope = {
                "_vault": "posix_0600_v2",
                "blob": base64.b64encode(raw).decode("ascii"),
            }

        fd, tmp_path = tempfile.mkstemp(
            dir=str(parent), prefix=".rasen_vault_", suffix=".tmp"
        )
        try:
            if sys.platform != "win32":
                os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(envelope, fh, ensure_ascii=False, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            for attempt in range(8):
                try:
                    os.replace(tmp_path, str(self.vault_path))
                    break
                except PermissionError:
                    if sys.platform != "win32" or attempt == 7:
                        raise
                    time.sleep(0.005 * (attempt + 1))
            if sys.platform != "win32":
                os.chmod(str(self.vault_path), 0o600)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

    def _extract_secrets_map(self, data: dict[str, Any]) -> dict[str, str]:
        raw_secrets = data.get(_SECRETS_FIELD)
        if raw_secrets is None:
            return {}
        if not isinstance(raw_secrets, dict):
            raise ValueError(f"Corrupted secrets section in {self.vault_path}")
        cleaned: dict[str, str] = {}
        for k, v in raw_secrets.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ValueError(f"Corrupted secret entry in {self.vault_path}")
            cleaned[k] = v
        return cleaned

    def get_or_create_master_key(self) -> bytes:
        """Return the persistent 32-byte master key, creating if absent.

        Uses strict loading so a corrupted vault raises ``ValueError`` instead
        of being silently overwritten with a fresh key.
        """
        with self._exclusive():
            data = self.load(for_update=True)
            existing = data.get(_MASTER_KEY_FIELD)
            if existing is not None:
                if not isinstance(existing, str) or not _HEX_64_RE.fullmatch(existing):
                    raise ValueError(
                        f"Corrupted master key entry in {self.vault_path}"
                    )
                return bytes.fromhex(existing)

            key_bytes = secrets.token_bytes(32)
            data[_MASTER_KEY_FIELD] = key_bytes.hex()
            self.save(data)
            return key_bytes

    def set_secret(self, k: str, v: str) -> None:
        """Store or update a string secret under key ``k`` (refuses bad files)."""
        key_name = _validate_secret_name(k)
        if not isinstance(v, str):
            raise TypeError("secret value must be a string")
        with self._exclusive():
            data = self.load(for_update=True)
            sec_map = self._extract_secrets_map(data)
            sec_map[key_name] = v
            data[_SECRETS_FIELD] = sec_map
            self.save(data)

    def get_secret(
        self, k: str, default: str | None = None, *, strict: bool = True
    ) -> str | None:
        """Retrieve a secret by key ``k``, or ``default`` when absent."""
        key_name = _validate_secret_name(k)
        data = self.load(strict=strict)
        sec_map = self._extract_secrets_map(data)
        return sec_map.get(key_name, default)

    def delete_secret(self, k: str) -> bool:
        """Delete secret ``k`` if present (refuses corrupted vault files)."""
        key_name = _validate_secret_name(k)
        with self._exclusive():
            if not self.vault_path.exists():
                return False
            data = self.load(for_update=True)
            sec_map = self._extract_secrets_map(data)
            if key_name not in sec_map:
                return False
            del sec_map[key_name]
            data[_SECRETS_FIELD] = sec_map
            self.save(data)
            return True

    def list_keys(self, *, strict: bool = True) -> list[str]:
        """Return sorted secret keys stored in the vault."""
        if not self.vault_path.exists():
            return []
        data = self.load(strict=strict)
        sec_map = self._extract_secrets_map(data)
        return sorted(sec_map.keys())


# ==================== Row-Level Intention HMAC Seal Store ====================
class _SealConnContext:
    def __init__(self, store: "IntentionSealStore", *, write: bool) -> None:
        self._store = store
        self._write = write
        self._hub_cm: Any = None
        self._conn: sqlite3.Connection | None = None

    def __enter__(self) -> sqlite3.Connection:
        if self._store._hub is not None:
            self._hub_cm = (
                self._store._hub.transaction()
                if self._write
                else self._store._hub.locked()
            )
            return self._hub_cm.__enter__()
        self._conn = self._store._connect()
        return self._conn

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        if self._hub_cm is not None:
            return self._hub_cm.__exit__(exc_type, exc, tb)
        assert self._conn is not None
        try:
            if self._write and exc_type is None:
                self._conn.commit()
            return False
        finally:
            self._conn.close()


class IntentionSealStore:
    """SQLite-backed row-level HMAC-SHA256 seal store for TypedIntention.

    Manages only ``intention_seals(intent_id PRIMARY KEY, hmac_hex, sealed_at)``
    so it can safely coexist in the same SQLite database as intention rows.
    """

    def __init__(
        self,
        db_path: Path | str,
        master_key: bytes,
        *,
        hub: "RasenSQLiteHub | None" = None,
    ) -> None:
        self._hub = hub
        self._master_key = _validate_key(master_key)
        if self._hub is not None:
            self.db_path = Path(str(self._hub.db_path))
        else:
            self.db_path = Path(db_path)
            if str(self.db_path) != ":memory:":
                self.db_path.resolve().parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def close(self) -> None:
        """No-op close hook; external shared hubs are never closed by stores."""
        return None

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.db_path))

    def _acquire(self, *, write: bool = False) -> _SealConnContext:
        return _SealConnContext(self, write=write)

    def _init_schema(self) -> None:
        with self._acquire(write=True) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS intention_seals (
                    intent_id TEXT PRIMARY KEY,
                    hmac_hex TEXT NOT NULL,
                    sealed_at TEXT NOT NULL
                )
                """
            )

    def seal(self, intent: TypedIntention, *, now_iso: str = "") -> str:
        """Compute and persist an AAD_INTENTION HMAC-SHA256 seal for ``intent``."""
        if not isinstance(intent, TypedIntention):
            raise TypeError("intent must be a TypedIntention instance")
        if not isinstance(now_iso, str):
            raise TypeError("now_iso must be a string")
        sealed_at = now_iso or datetime.now(UTC).isoformat(timespec="seconds")
        hmac_hex = sign_canonical(
            intent.to_dict(),
            self._master_key,
            domain_tag=AAD_INTENTION,
        )
        with self._acquire(write=True) as conn:
            conn.execute(
                """
                INSERT INTO intention_seals (intent_id, hmac_hex, sealed_at)
                VALUES (?, ?, ?)
                ON CONFLICT(intent_id) DO UPDATE SET
                    hmac_hex = excluded.hmac_hex,
                    sealed_at = excluded.sealed_at
                """,
                (intent.intent_id, hmac_hex, sealed_at),
            )
        return hmac_hex

    def verify(self, intent: TypedIntention) -> bool:
        """Verify ``intent`` against its stored row-level HMAC-SHA256 seal."""
        if not isinstance(intent, TypedIntention):
            raise TypeError("intent must be a TypedIntention instance")
        with self._acquire(write=False) as conn:
            row = conn.execute(
                "SELECT hmac_hex FROM intention_seals WHERE intent_id = ?",
                (intent.intent_id,),
            ).fetchone()
        if row is None or not isinstance(row[0], str):
            return False
        return verify_canonical(
            intent.to_dict(),
            row[0],
            self._master_key,
            domain_tag=AAD_INTENTION,
        )

    def verify_all(self, intentions: Sequence[TypedIntention]) -> dict[str, Any]:
        """Batch-verify a sequence of intentions against stored seals."""
        if isinstance(intentions, (str, bytes)) or not isinstance(intentions, Sequence):
            raise TypeError("intentions must be a Sequence of TypedIntention")
        items = list(intentions)
        for intent in items:
            if not isinstance(intent, TypedIntention):
                raise TypeError("all items in intentions must be TypedIntention")

        if not items:
            return {"ok": True, "checked": 0, "tampered_ids": []}

        with self._acquire(write=False) as conn:
            rows = conn.execute(
                "SELECT intent_id, hmac_hex FROM intention_seals"
            ).fetchall()
        seals_by_id = {
            intent_id: hmac_hex
            for intent_id, hmac_hex in rows
            if isinstance(intent_id, str) and isinstance(hmac_hex, str)
        }

        tampered_ids: list[str] = []
        for intent in items:
            stored_hex = seals_by_id.get(intent.intent_id)
            if stored_hex is None or not verify_canonical(
                intent.to_dict(),
                stored_hex,
                self._master_key,
                domain_tag=AAD_INTENTION,
            ):
                tampered_ids.append(intent.intent_id)

        return {
            "ok": len(tampered_ids) == 0,
            "checked": len(items),
            "tampered_ids": tampered_ids,
        }


# ==================== Anti-Bomb Portable Safe Bundle ====================
def _file_sha256_hex(path: Path) -> tuple[str, int]:
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
    return hasher.hexdigest(), total


def _validate_member_name(name: str) -> None:
    if not isinstance(name, str) or not name:
        raise ValueError("Empty archive member name rejected")
    if (
        "/" in name
        or "\\" in name
        or ":" in name
        or ".." in name
        or "\x00" in name
        or name.startswith(".")
        or not _SAFE_INNER_RE.fullmatch(name)
    ):
        raise ValueError(f"Unsafe archive member path rejected: {name!r}")


def _sync_audit_anchor_sidecar(db_file: Path, master_key: bytes) -> None:
    """Synchronize ``<db_file>.audit_anchor`` from a verified imported SQLite database."""
    sidecar_path = Path(f"{db_file}.audit_anchor")
    with closing(sqlite3.connect(str(db_file))) as conn:
        has_anchor_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'security_audit_anchor'"
        ).fetchone()
        has_chain_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'security_audit_chain'"
        ).fetchone()
        anchor_row = (
            conn.execute(
                "SELECT head_seq, head_hash, mac FROM security_audit_anchor WHERE id = 1"
            ).fetchone()
            if has_anchor_tbl is not None
            else None
        )
        chain_row = (
            conn.execute(
                "SELECT seq, entry_hash FROM security_audit_chain ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if has_chain_tbl is not None
            else None
        )

    if anchor_row is None or chain_row is None:
        if chain_row is None:
            try:
                sidecar_path.unlink(missing_ok=True)
            except OSError:
                pass
        return

    head_seq = int(anchor_row[0])
    head_hash = str(anchor_row[1])
    stored_mac = str(anchor_row[2])
    if head_seq != int(chain_row[0]) or not hmac.compare_digest(head_hash, str(chain_row[1])):
        return

    anchor_key = hmac.new(bytes(master_key), b"rasen-audit-anchor", hashlib.sha256).digest()
    expected_mac = hmac.new(
        anchor_key, f"{head_seq}|{head_hash}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not stored_mac or not hmac.compare_digest(stored_mac, expected_mac):
        return

    sidecar_bytes = (
        json.dumps(
            {"head_seq": head_seq, "head_hash": head_hash, "mac": stored_mac},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        + "\n"
    ).encode("utf-8")
    fd, tmp_sc = tempfile.mkstemp(
        prefix=f".{sidecar_path.name}.",
        suffix=".tmp",
        dir=str(sidecar_path.parent),
    )
    tmp_sc_path = Path(tmp_sc)
    try:
        try:
            os.chmod(tmp_sc_path, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as handle:
            handle.write(sidecar_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_sc_path, sidecar_path)
        try:
            os.chmod(sidecar_path, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            tmp_sc_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _backup_sqlite_consistent(src_db: Path, dst_db: Path) -> None:
    with closing(sqlite3.connect(str(src_db))) as src_conn:
        with closing(sqlite3.connect(str(dst_db))) as dst_conn:
            src_conn.backup(dst_conn)
            dst_conn.commit()


def export_safe_bundle(
    db_path: Path | str,
    bundle_path: Path | str,
    *,
    master_key: bytes,
) -> dict[str, Any]:
    """Export a consistent SQLite snapshot into a ZIP_STORED signed bundle."""
    key_bytes = _validate_key(master_key)
    src_path = Path(db_path)
    out_path = Path(bundle_path)

    if not src_path.is_file():
        raise FileNotFoundError(f"Source SQLite database not found: {src_path}")

    out_parent = out_path.resolve().parent
    out_parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=".rasen_snap_") as snap_dir:
        snapshot_path = Path(snap_dir) / _DB_MEMBER_NAME
        _backup_sqlite_consistent(src_path, snapshot_path)
        db_sha256, db_size = _file_sha256_hex(snapshot_path)

        manifest_payload: dict[str, Any] = {
            "format": _BUNDLE_FORMAT,
            "compression": "ZIP_STORED",
            "created_at": int(time.time()),
            "db_member": _DB_MEMBER_NAME,
            "db_sha256": db_sha256,
            "db_size": db_size,
            "files": [
                {
                    "inner": _DB_MEMBER_NAME,
                    "sha256": db_sha256,
                    "size": db_size,
                }
            ],
        }
        signature = sign_canonical(
            manifest_payload, key_bytes, domain_tag=AAD_BUNDLE
        )
        manifest_doc = {
            **manifest_payload,
            "signature": signature,
            "signature_domain": AAD_BUNDLE.decode("ascii"),
        }
        manifest_bytes = json.dumps(
            manifest_doc,
            ensure_ascii=False,
            sort_keys=True,
            indent=2,
            allow_nan=False,
        ).encode("utf-8")

        fd, tmp_bundle = tempfile.mkstemp(
            dir=str(out_parent), prefix=".rasen_bundle_", suffix=".tmp"
        )
        os.close(fd)
        try:
            with zipfile.ZipFile(
                tmp_bundle, mode="w", compression=zipfile.ZIP_STORED
            ) as zf:
                zf.writestr(
                    _MANIFEST_MEMBER_NAME,
                    manifest_bytes,
                    compress_type=zipfile.ZIP_STORED,
                )
                zf.write(
                    snapshot_path,
                    arcname=_DB_MEMBER_NAME,
                    compress_type=zipfile.ZIP_STORED,
                )
            os.replace(tmp_bundle, str(out_path))
        except Exception:
            if os.path.exists(tmp_bundle):
                try:
                    os.remove(tmp_bundle)
                except OSError:
                    pass
            raise

    return {
        "bundle_path": str(out_path),
        "db_member": _DB_MEMBER_NAME,
        "db_sha256": db_sha256,
        "db_size": db_size,
        "signature": signature,
        "manifest": manifest_doc,
    }


def import_safe_bundle(
    bundle_path: Path | str,
    dest_db_path: Path | str,
    *,
    master_key: bytes,
    max_bytes: int = DEFAULT_MAX_BUNDLE_BYTES,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Verify and safely materialize a ZIP_STORED signed intention bundle.

    Security invariants:
    - Rejects any non-ZIP_STORED entry (anti-decompression-bomb policy).
    - Rejects duplicate member names and any path-traversal member names.
    - Enforces streaming byte cap ``max_bytes`` before and during read.
    - Verifies ``AAD_BUNDLE`` HMAC signature over canonical manifest JSON and
      exact payload SHA-256 / byte length / SQLite magic header.
    - Performs SHA-256 idempotent materialization: identical existing target is
      reused without touching it; modified existing target raises
      ``FileExistsError`` unless ``overwrite=True``.
    """
    key_bytes = _validate_key(master_key)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")

    src_bundle = Path(bundle_path)
    if not src_bundle.is_file():
        raise FileNotFoundError(f"Bundle archive not found: {src_bundle}")

    dst_path = Path(dest_db_path)
    dst_parent = dst_path.resolve().parent
    dst_parent.mkdir(parents=True, exist_ok=True)
    real_dst_dir = os.path.realpath(str(dst_parent))
    real_dst_file = os.path.realpath(str(dst_path))
    if (
        os.path.commonpath([real_dst_dir, real_dst_file]) != real_dst_dir
        or real_dst_file == real_dst_dir
    ):
        raise ValueError("Destination database path escapes target directory")

    total_streamed = 0

    with zipfile.ZipFile(src_bundle, mode="r") as zf:
        infos = zf.infolist()
        if not infos:
            raise ValueError("Empty archive rejected")

        seen_names: set[str] = set()
        declared_total = 0
        for info in infos:
            _validate_member_name(info.filename)
            if info.filename in seen_names:
                raise ValueError(
                    f"Duplicate archive member rejected: {info.filename!r}"
                )
            seen_names.add(info.filename)

            if info.compress_type != zipfile.ZIP_STORED:
                raise ValueError(
                    "Compressed ZIP entries are forbidden (anti-decompression-bomb policy)"
                )
            if info.file_size < 0 or info.compress_size < 0:
                raise ValueError("Invalid negative archive entry size")
            if info.compress_size != info.file_size:
                raise ValueError(
                    "ZIP_STORED entry size mismatch (possible header tampering)"
                )
            if info.file_size > max_bytes:
                raise ValueError("Archive entry exceeds maximum allowed size")
            declared_total += info.file_size
            if declared_total > max_bytes:
                raise ValueError("Total archive size exceeds safety limit")

        if _MANIFEST_MEMBER_NAME not in seen_names:
            raise ValueError("Bundle is missing manifest.json")

        m_info = zf.getinfo(_MANIFEST_MEMBER_NAME)
        if m_info.file_size > _MAX_MANIFEST_BYTES:
            raise ValueError("Manifest exceeds 1 MiB limit")

        manifest_chunks: list[bytes] = []
        with zf.open(m_info, "r") as mf:
            while True:
                chunk = mf.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                total_streamed += len(chunk)
                if total_streamed > max_bytes or total_streamed > _MAX_MANIFEST_BYTES:
                    raise ValueError("Manifest streamed bytes exceeded safety limit")
                manifest_chunks.append(chunk)

        try:
            manifest_doc = json.loads(b"".join(manifest_chunks).decode("utf-8"))
        except Exception as exc:
            raise ValueError("Invalid manifest.json encoding or JSON syntax") from exc

        if not isinstance(manifest_doc, dict):
            raise ValueError("Invalid manifest root structure")

        signature = manifest_doc.get("signature")
        sig_domain = manifest_doc.get("signature_domain")
        if sig_domain is not None and sig_domain != AAD_BUNDLE.decode("ascii"):
            raise ValueError(f"Unexpected manifest signature domain: {sig_domain!r}")

        manifest_payload = {
            k: v
            for k, v in manifest_doc.items()
            if k not in {"signature", "signature_domain"}
        }
        if not isinstance(signature, str) or not verify_canonical(
            manifest_payload, signature, key_bytes, domain_tag=AAD_BUNDLE
        ):
            raise ValueError("Bundle manifest HMAC verification failed")

        if manifest_payload.get("format") != _BUNDLE_FORMAT:
            raise ValueError(
                f"Unsupported bundle format: {manifest_payload.get('format')!r}"
            )
        if manifest_payload.get("compression") != "ZIP_STORED":
            raise ValueError("Manifest declares non-ZIP_STORED compression")

        db_member = manifest_payload.get("db_member")
        if not isinstance(db_member, str):
            raise ValueError("Manifest missing valid db_member")
        _validate_member_name(db_member)
        if db_member == _MANIFEST_MEMBER_NAME or db_member not in seen_names:
            raise ValueError(f"Declared db_member not found in bundle: {db_member!r}")

        allowed_members = {_MANIFEST_MEMBER_NAME, db_member}
        unexpected = seen_names - allowed_members
        if unexpected:
            raise ValueError(
                f"Unexpected extra archive members rejected: {sorted(unexpected)!r}"
            )

        expected_sha256 = manifest_payload.get("db_sha256")
        expected_size = manifest_payload.get("db_size")
        if not isinstance(expected_sha256, str) or not _HEX_64_RE.fullmatch(
            expected_sha256
        ):
            raise ValueError("Manifest contains invalid db_sha256")
        if (
            isinstance(expected_size, bool)
            or not isinstance(expected_size, int)
            or expected_size < 0
        ):
            raise ValueError("Manifest contains invalid db_size")

        db_info = zf.getinfo(db_member)
        if db_info.file_size != expected_size:
            raise ValueError("Archive member size does not match signed manifest")

        fd, tmp_path = tempfile.mkstemp(
            dir=real_dst_dir, prefix=".rasen_import_", suffix=".tmp"
        )
        hasher = hashlib.sha256()
        entry_written = 0
        header_sample = bytearray()
        try:
            with os.fdopen(fd, "wb") as dst_f:
                with zf.open(db_info, "r") as src_f:
                    while True:
                        chunk = src_f.read(_STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        total_streamed += len(chunk)
                        entry_written += len(chunk)
                        if total_streamed > max_bytes:
                            raise ValueError("Streamed bytes exceeded safety limit")
                        if len(header_sample) < len(_SQLITE_MAGIC):
                            need = len(_SQLITE_MAGIC) - len(header_sample)
                            header_sample.extend(chunk[:need])
                        hasher.update(chunk)
                        dst_f.write(chunk)
                    dst_f.flush()
                    os.fsync(dst_f.fileno())

            actual_sha256 = hasher.hexdigest()
            if entry_written != expected_size or not hmac.compare_digest(
                actual_sha256, expected_sha256.lower()
            ):
                raise ValueError("Bundle database payload SHA-256 verification failed")

            if entry_written > 0 and bytes(header_sample) != _SQLITE_MAGIC:
                raise ValueError("Bundle database payload is not a valid SQLite file")

            if os.path.exists(real_dst_file):
                existing_sha256, _ = _file_sha256_hex(Path(real_dst_file))
                if hmac.compare_digest(existing_sha256, actual_sha256):
                    os.remove(tmp_path)
                    return {
                        "status": "idempotent_reused",
                        "reused": True,
                        "dest_db_path": str(dst_path),
                        "db_sha256": actual_sha256,
                        "db_size": entry_written,
                        "manifest": manifest_doc,
                    }
                if not overwrite:
                    os.remove(tmp_path)
                    raise FileExistsError(
                        f"Refusing to overwrite modified local database: {dst_path}"
                    )
                for sidecar_suffix in ("-shm", "-wal"):
                    sidecar_path = real_dst_file + sidecar_suffix
                    try:
                        os.remove(sidecar_path)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        raise OSError(
                            f"Refusing to replace database while SQLite sidecar is busy: {sidecar_path}"
                        ) from exc
                os.replace(tmp_path, real_dst_file)
                _sync_audit_anchor_sidecar(Path(real_dst_file), key_bytes)
                return {
                    "status": "overwritten",
                    "reused": False,
                    "dest_db_path": str(dst_path),
                    "db_sha256": actual_sha256,
                    "db_size": entry_written,
                    "manifest": manifest_doc,
                }

            for sidecar_suffix in ("-shm", "-wal"):
                sidecar_path = real_dst_file + sidecar_suffix
                try:
                    os.remove(sidecar_path)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    raise OSError(
                        f"Refusing to replace database while SQLite sidecar is busy: {sidecar_path}"
                    ) from exc
            os.replace(tmp_path, real_dst_file)
            _sync_audit_anchor_sidecar(Path(real_dst_file), key_bytes)
            return {
                "status": "imported",
                "reused": False,
                "dest_db_path": str(dst_path),
                "db_sha256": actual_sha256,
                "db_size": entry_written,
                "manifest": manifest_doc,
            }
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise
