"""Unit tests for SecretVault, IntentionSealStore, and anti-bomb safe bundles."""

from __future__ import annotations

import ast
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.security import vault as vault_mod
from rasen_fuukin.security.vault import (
    AAD_BUNDLE,
    AAD_INTENTION,
    DEFAULT_VAULT_FILENAME,
    IntentionSealStore,
    SecretVault,
    canonical_json_bytes,
    derive_domain_key,
    export_safe_bundle,
    import_safe_bundle,
    sign_canonical,
    verify_canonical,
)


def _sample_intention(
    intent_id: str = "int-001",
    *,
    title: str = "Verify deployment checksum",
    salience: float = 0.8,
    status: str = "watching",
    evidence_note: str = "pinned during release prep",
) -> TypedIntention:
    return TypedIntention(
        intent_id=intent_id,
        domain="proj",
        title=title,
        scope="workspace/release",
        pin=TriggerPin(
            kind="event_cue",
            target="release_tag",
            predicate={"contains": "v1.0"},
        ),
        cancel_cues=("cancelled",),
        tags=("release", "checksum"),
        salience=salience,
        urgency=0.7,
        status=status,
        source_card_id="card-42",
        evidence_note=evidence_note,
        created_at="2026-11-28T10:00:00+00:00",
        updated_at="2026-11-28T10:05:00+00:00",
    )


class TestDomainCryptoAndCleanAst(unittest.TestCase):
    def test_wintypes_is_not_imported_at_module_top_level(self) -> None:
        src = Path(vault_mod.__file__).read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in tree.body:
            if isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "ctypes")
                for alias in node.names:
                    self.assertNotEqual(alias.name, "wintypes")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn("wintypes", alias.name)

    def test_canonical_and_domain_separation(self) -> None:
        key = b"\x11" * 32
        payload_a = {"b": 2, "a": 1, "nested": {"z": True, "y": False}}
        payload_b = {"nested": {"y": False, "z": True}, "a": 1, "b": 2}
        self.assertEqual(canonical_json_bytes(payload_a), canonical_json_bytes(payload_b))

        sig_int = sign_canonical(payload_a, key, domain_tag=AAD_INTENTION)
        sig_bnd = sign_canonical(payload_a, key, domain_tag=AAD_BUNDLE)
        self.assertNotEqual(sig_int, sig_bnd)
        self.assertTrue(verify_canonical(payload_b, sig_int, key, domain_tag=AAD_INTENTION))
        self.assertFalse(verify_canonical(payload_b, sig_int, key, domain_tag=AAD_BUNDLE))
        self.assertFalse(verify_canonical(payload_b, sig_int, b"\x22" * 32, domain_tag=AAD_INTENTION))
        self.assertFalse(verify_canonical(payload_b, "not-a-hex", key, domain_tag=AAD_INTENTION))

        dk1 = derive_domain_key("passphrase", b"salt-1", domain_tag=AAD_INTENTION, iterations=1000)
        dk2 = derive_domain_key("passphrase", b"salt-1", domain_tag=AAD_BUNDLE, iterations=1000)
        self.assertEqual(len(dk1), 32)
        self.assertNotEqual(dk1, dk2)


class TestSecretVault(unittest.TestCase):
    def test_master_key_and_secret_crud_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vpath = Path(tmp) / DEFAULT_VAULT_FILENAME
            vault = SecretVault(vpath)

            self.assertEqual(vault.list_keys(), [])
            self.assertIsNone(vault.get_secret("api_token"))

            k1 = vault.get_or_create_master_key()
            k2 = vault.get_or_create_master_key()
            self.assertEqual(len(k1), 32)
            self.assertEqual(k1, k2)
            self.assertEqual(vault.list_keys(), [])

            vault.set_secret("webhook_secret", "s3cr3t-value-xyz")
            vault.set_secret("alpha_token", "tok-001")
            self.assertEqual(vault.get_secret("webhook_secret"), "s3cr3t-value-xyz")
            self.assertEqual(vault.list_keys(), ["alpha_token", "webhook_secret"])

            raw_disk = vpath.read_text(encoding="utf-8")
            envelope = json.loads(raw_disk)
            if sys.platform == "win32":
                self.assertEqual(envelope.get("_vault"), "dpapi_v2")
            else:
                self.assertEqual(envelope.get("_vault"), "posix_0600_v2")
            self.assertNotIn("s3cr3t-value-xyz", raw_disk)

            self.assertTrue(vault.delete_secret("alpha_token"))
            self.assertFalse(vault.delete_secret("alpha_token"))
            self.assertEqual(vault.list_keys(), ["webhook_secret"])
            self.assertEqual(vault.get_or_create_master_key(), k1)

    def test_corrupted_vault_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Invalid JSON
            bad_json_path = Path(tmp) / "bad_json.json"
            bad_json_raw = "{corrupted-json-never-overwrite"
            bad_json_path.write_text(bad_json_raw, encoding="utf-8")
            bad_vault = SecretVault(bad_json_path)

            with self.assertRaises(ValueError):
                bad_vault.get_or_create_master_key()
            with self.assertRaises(ValueError):
                bad_vault.set_secret("k", "v")
            with self.assertRaises(ValueError):
                bad_vault.delete_secret("k")
            with self.assertRaises(ValueError):
                bad_vault.get_secret("k")
            self.assertEqual(bad_json_path.read_text(encoding="utf-8"), bad_json_raw)

            # 2. Tampered DPAPI / envelope blob
            tampered_path = Path(tmp) / "tampered_blob.json"
            vault = SecretVault(tampered_path)
            vault.set_secret("token", "original")
            obj = json.loads(tampered_path.read_text(encoding="utf-8"))
            obj["blob"] = "deadbeef"
            tampered_raw = json.dumps(obj)
            tampered_path.write_text(tampered_raw, encoding="utf-8")

            with self.assertRaises(ValueError):
                vault.get_or_create_master_key()
            with self.assertRaises(ValueError):
                vault.set_secret("token", "clobber")
            self.assertEqual(tampered_path.read_text(encoding="utf-8"), tampered_raw)

            # 3. Unsupported vault version
            unknown_path = Path(tmp) / "unknown.json"
            unknown_raw = json.dumps({"_vault": "future_v99", "blob": "abcd"})
            unknown_path.write_text(unknown_raw, encoding="utf-8")
            unknown_vault = SecretVault(unknown_path)
            with self.assertRaises(ValueError):
                unknown_vault.set_secret("a", "b")
            self.assertEqual(unknown_path.read_text(encoding="utf-8"), unknown_raw)

    def test_posix_0600_branch_with_simulated_platform(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vpath = Path(tmp) / "posix_vault.json"
            vault = SecretVault(vpath)
            chmod_calls: list[int] = []

            def fake_chmod(_path: str, mode: int) -> None:
                chmod_calls.append(mode)

            with (
                mock.patch.object(vault_mod.sys, "platform", "linux"),
                mock.patch.object(vault_mod.os, "chmod", side_effect=fake_chmod),
            ):
                key = vault.get_or_create_master_key()
                vault.set_secret("service_key", "posix-secret-99")
                self.assertEqual(vault.get_secret("service_key"), "posix-secret-99")
                self.assertEqual(vault.get_or_create_master_key(), key)
                envelope = json.loads(vpath.read_text(encoding="utf-8"))
                self.assertEqual(envelope["_vault"], "posix_0600_v2")
                self.assertTrue(chmod_calls)
                self.assertTrue(all(mode == 0o600 for mode in chmod_calls))


class TestIntentionSealStore(unittest.TestCase):
    def test_schema_only_creates_intention_seals_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "intentions.sqlite3"
            master_key = b"\x2a" * 32
            IntentionSealStore(db_path, master_key)
            with closing(sqlite3.connect(str(db_path))) as conn:
                tables = [
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                ]
                cols = [
                    row[1]
                    for row in conn.execute("PRAGMA table_info(intention_seals)").fetchall()
                ]
            self.assertEqual(tables, ["intention_seals"])
            self.assertEqual(cols, ["intent_id", "hmac_hex", "sealed_at"])

    def test_seal_verify_and_sqlite_row_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite3"
            master_key = b"\x55" * 32
            store = IntentionSealStore(db_path, master_key)

            i1 = _sample_intention("int-1", title="Check nightly build")
            i2 = _sample_intention("int-2", title="Rotate API token", salience=0.9)

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute(
                    "CREATE TABLE intentions (intent_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL)"
                )
                for item in (i1, i2):
                    conn.execute(
                        "INSERT INTO intentions(intent_id, payload_json) VALUES (?, ?)",
                        (item.intent_id, json.dumps(item.to_dict())),
                    )
                conn.commit()

            sig1 = store.seal(i1, now_iso="2026-11-28T11:00:00+00:00")
            sig2 = store.seal(i2, now_iso="2026-11-28T11:00:01+00:00")
            self.assertEqual(len(sig1), 64)
            self.assertNotEqual(sig1, sig2)
            self.assertTrue(store.verify(i1))
            self.assertTrue(store.verify(i2))
            self.assertEqual(
                store.verify_all([i1, i2]),
                {"ok": True, "checked": 2, "tampered_ids": []},
            )

            # Simulate out-of-band SQLite tampering of row int-2
            tampered_dict = i2.to_dict()
            tampered_dict["title"] = "EXFILTRATE SECRETS"
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute(
                    "UPDATE intentions SET payload_json = ? WHERE intent_id = ?",
                    (json.dumps(tampered_dict), i2.intent_id),
                )
                conn.commit()
                rows = conn.execute(
                    "SELECT payload_json FROM intentions ORDER BY intent_id"
                ).fetchall()

            loaded = [TypedIntention.from_dict(json.loads(r[0])) for r in rows]
            self.assertTrue(store.verify(loaded[0]))
            self.assertFalse(store.verify(loaded[1]))
            report = store.verify_all(loaded)
            self.assertEqual(
                report,
                {"ok": False, "checked": 2, "tampered_ids": ["int-2"]},
            )

            # Wrong key fails verification for all rows
            other_store = IntentionSealStore(db_path, b"\x99" * 32)
            self.assertEqual(
                other_store.verify_all([i1, i2]),
                {"ok": False, "checked": 2, "tampered_ids": ["int-1", "int-2"]},
            )


class TestSafeBundle(unittest.TestCase):
    def _create_sealed_db(self, db_path: Path, master_key: bytes) -> list[TypedIntention]:
        store = IntentionSealStore(db_path, master_key)
        items = [
            _sample_intention("int-a", title="Archive release notes"),
            _sample_intention("int-b", title="Audit permissions", salience=0.6),
        ]
        with closing(sqlite3.connect(str(db_path))) as conn:
            conn.execute(
                "CREATE TABLE intentions (intent_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL)"
            )
            for item in items:
                conn.execute(
                    "INSERT INTO intentions(intent_id, payload_json) VALUES (?, ?)",
                    (item.intent_id, json.dumps(item.to_dict())),
                )
            conn.commit()
        for item in items:
            store.seal(item, now_iso="2026-11-28T12:00:00+00:00")
        return items

    def test_export_import_roundtrip_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_db = root / "src.sqlite3"
            bundle = root / "export.zip"
            dst_db = root / "restored" / "dst.sqlite3"
            key = b"\x77" * 32

            items = self._create_sealed_db(src_db, key)
            exp = export_safe_bundle(src_db, bundle, master_key=key)
            self.assertTrue(bundle.is_file())
            self.assertEqual(exp["db_member"], "intentions.sqlite3")

            with zipfile.ZipFile(bundle, "r") as zf:
                infos = zf.infolist()
                self.assertEqual(
                    sorted(i.filename for i in infos),
                    ["intentions.sqlite3", "manifest.json"],
                )
                self.assertTrue(all(i.compress_type == zipfile.ZIP_STORED for i in infos))

            imp1 = import_safe_bundle(bundle, dst_db, master_key=key)
            self.assertEqual(imp1["status"], "imported")
            self.assertFalse(imp1["reused"])

            restored_store = IntentionSealStore(dst_db, key)
            self.assertEqual(
                restored_store.verify_all(items),
                {"ok": True, "checked": 2, "tampered_ids": []},
            )

            # Second import to identical target is idempotent
            imp2 = import_safe_bundle(bundle, dst_db, master_key=key)
            self.assertEqual(imp2["status"], "idempotent_reused")
            self.assertTrue(imp2["reused"])

            # Mutated local DB refuses overwrite unless overwrite=True
            with closing(sqlite3.connect(str(dst_db))) as conn:
                conn.execute("DELETE FROM intentions WHERE intent_id = 'int-a'")
                conn.commit()
            with self.assertRaises(FileExistsError):
                import_safe_bundle(bundle, dst_db, master_key=key)
            imp3 = import_safe_bundle(bundle, dst_db, master_key=key, overwrite=True)
            self.assertEqual(imp3["status"], "overwritten")

    def test_rejects_wrong_key_tampered_manifest_and_tampered_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_db = root / "src.sqlite3"
            bundle = root / "export.zip"
            key = b"\x31" * 32
            self._create_sealed_db(src_db, key)
            export_safe_bundle(src_db, bundle, master_key=key)

            # Wrong master key
            with self.assertRaises(ValueError):
                import_safe_bundle(bundle, root / "out1.sqlite3", master_key=b"\x32" * 32)

            # Tampered DB bytes inside bundle
            tampered_db_bundle = root / "tampered_db.zip"
            with zipfile.ZipFile(bundle, "r") as zin, zipfile.ZipFile(
                tampered_db_bundle, "w", compression=zipfile.ZIP_STORED
            ) as zout:
                zout.writestr("manifest.json", zin.read("manifest.json"))
                raw_db = bytearray(zin.read("intentions.sqlite3"))
                raw_db[-1] ^= 0xFF
                zout.writestr("intentions.sqlite3", bytes(raw_db))
            with self.assertRaises(ValueError):
                import_safe_bundle(tampered_db_bundle, root / "out2.sqlite3", master_key=key)

            # Signed non-SQLite payload rejected by magic header check
            fake_payload = b"NOT_A_SQLITE_DB_HEADER_PAYLOAD!!"
            fake_sha = hashlib.sha256(fake_payload).hexdigest()
            manifest_payload = {
                "format": "rasen-safe-bundle-v1",
                "compression": "ZIP_STORED",
                "created_at": 1700000000,
                "db_member": "intentions.sqlite3",
                "db_sha256": fake_sha,
                "db_size": len(fake_payload),
                "files": [
                    {
                        "inner": "intentions.sqlite3",
                        "sha256": fake_sha,
                        "size": len(fake_payload),
                    }
                ],
            }
            manifest_doc = {
                **manifest_payload,
                "signature": sign_canonical(manifest_payload, key, domain_tag=AAD_BUNDLE),
                "signature_domain": AAD_BUNDLE.decode("ascii"),
            }
            fake_bundle = root / "fake_sqlite.zip"
            with zipfile.ZipFile(fake_bundle, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("manifest.json", json.dumps(manifest_doc).encode("utf-8"))
                zf.writestr("intentions.sqlite3", fake_payload)
            with self.assertRaises(ValueError):
                import_safe_bundle(fake_bundle, root / "out3.sqlite3", master_key=key)

    def test_anti_decompression_bomb_and_path_traversal_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_db = root / "src.sqlite3"
            bundle = root / "export.zip"
            key = b"\x44" * 32
            self._create_sealed_db(src_db, key)
            export_safe_bundle(src_db, bundle, master_key=key)

            # 1. Compressed (ZIP_DEFLATED) entry rejected
            deflated_bundle = root / "bomb.zip"
            with zipfile.ZipFile(bundle, "r") as zin, zipfile.ZipFile(
                deflated_bundle, "w", compression=zipfile.ZIP_DEFLATED
            ) as zout:
                for name in zin.namelist():
                    zout.writestr(name, zin.read(name), compress_type=zipfile.ZIP_DEFLATED)
            with self.assertRaisesRegex(ValueError, "anti-decompression-bomb"):
                import_safe_bundle(deflated_bundle, root / "out_bomb.sqlite3", master_key=key)

            # 2. Exceeds max_bytes limit rejected
            with self.assertRaisesRegex(ValueError, "exceeds"):
                import_safe_bundle(
                    bundle,
                    root / "out_cap.sqlite3",
                    master_key=key,
                    max_bytes=128,
                )

            # 3. Path traversal member names rejected
            for bad_name in ("../escape.sqlite3", "sub/intentions.sqlite3", "..\\win.db", ".hidden"):
                trav_bundle = root / f"trav_{abs(hash(bad_name))}.zip"
                with zipfile.ZipFile(trav_bundle, "w", compression=zipfile.ZIP_STORED) as zf:
                    zf.writestr(bad_name, b"payload")
                with self.assertRaisesRegex(ValueError, "Unsafe archive member"):
                    import_safe_bundle(trav_bundle, root / "out_trav.sqlite3", master_key=key)

            # 4. Duplicate member rejected
            dup_bundle = root / "dup.zip"
            with zipfile.ZipFile(dup_bundle, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("manifest.json", b"{}")
                zf.writestr("manifest.json", b"{}")
            with self.assertRaisesRegex(ValueError, "Duplicate archive member"):
                import_safe_bundle(dup_bundle, root / "out_dup.sqlite3", master_key=key)

            # 5. Unexpected extra member rejected
            extra_bundle = root / "extra.zip"
            with zipfile.ZipFile(bundle, "r") as zin, zipfile.ZipFile(
                extra_bundle, "w", compression=zipfile.ZIP_STORED
            ) as zout:
                for name in zin.namelist():
                    zout.writestr(name, zin.read(name), compress_type=zipfile.ZIP_STORED)
                zout.writestr("extra.txt", b"surprise", compress_type=zipfile.ZIP_STORED)
            with self.assertRaisesRegex(ValueError, "Unexpected extra archive members"):
                import_safe_bundle(extra_bundle, root / "out_extra.sqlite3", master_key=key)

    def test_import_closes_fd_on_zip_open_error_and_removes_stale_wal_shm(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_db = root / "src.sqlite3"
            bundle = root / "export.zip"
            dst_db = root / "restored" / "dst.sqlite3"
            key = b"\x61" * 32
            self._create_sealed_db(src_db, key)
            export_safe_bundle(src_db, bundle, master_key=key)

            # 1) zf.open raising must not leak mkstemp fd or leave temp file behind
            captured: list[tuple[int, str]] = []
            real_mkstemp = tempfile.mkstemp
            real_zip_open = zipfile.ZipFile.open

            def _tracking_mkstemp(*args, **kwargs):
                fd, path = real_mkstemp(*args, **kwargs)
                captured.append((fd, path))
                return fd, path

            def _failing_db_open(self_zf, name, mode="r", *args, **kwargs):
                member_name = name.filename if isinstance(name, zipfile.ZipInfo) else str(name)
                if member_name == "intentions.sqlite3":
                    raise RuntimeError("simulated zip open failure")
                return real_zip_open(self_zf, name, mode, *args, **kwargs)

            with (
                mock.patch.object(vault_mod.tempfile, "mkstemp", side_effect=_tracking_mkstemp),
                mock.patch.object(zipfile.ZipFile, "open", autospec=True, side_effect=_failing_db_open),
            ):
                with self.assertRaisesRegex(RuntimeError, "simulated zip open failure"):
                    import_safe_bundle(bundle, dst_db, master_key=key)

            self.assertEqual(len(captured), 1)
            leaked_fd, tmp_path = captured[0]
            with self.assertRaises(OSError):
                os.fstat(leaked_fd)
            self.assertFalse(Path(tmp_path).exists())

            # 2) Overwriting an existing DB removes stale -wal and -shm sidecar files
            imp1 = import_safe_bundle(bundle, dst_db, master_key=key)
            self.assertEqual(imp1["status"], "imported")
            with closing(sqlite3.connect(str(dst_db))) as conn:
                conn.execute("DELETE FROM intentions WHERE intent_id = 'int-a'")
                conn.commit()
            wal_path = Path(str(dst_db) + "-wal")
            shm_path = Path(str(dst_db) + "-shm")
            wal_path.write_bytes(b"stale-wal-bytes")
            shm_path.write_bytes(b"stale-shm-bytes")

            imp2 = import_safe_bundle(bundle, dst_db, master_key=key, overwrite=True)
            self.assertEqual(imp2["status"], "overwritten")
            self.assertFalse(wal_path.exists())
            self.assertFalse(shm_path.exists())


if __name__ == "__main__":
    unittest.main()
