"""Wave 1B-1 lifecycle, replacement rollback and concurrent vault regressions."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from rasen_fuukin.core.kernel import RasenKernel
from rasen_fuukin.security.audit_chain import AuditChainLedger
from rasen_fuukin.security.vault import SecretVault


class Wave1B1Tests(unittest.TestCase):
    def test_loopback_shutdown_paths(self):
        code = '''
import socket, threading, time
from rasen_fuukin.security.loopback_server import RasenLoopbackServer
def released(server):
    with socket.socket() as sock:
        sock.bind(server.server_address)
    server.stop()
    server.close()
    try:
        server.start()
    except RuntimeError:
        pass
    else:
        raise AssertionError("closed server restarted")
for method in ("stop", "close"):
    server = RasenLoopbackServer()
    started = time.monotonic()
    getattr(server, method)()
    assert time.monotonic() - started < 1
    released(server)
for _ in range(20):
    server = RasenLoopbackServer().start()
    worker = server._thread
    server.stop()
    assert not worker.is_alive()
    released(server)
for background, self_stop in ((False, False), (False, True), (True, True)):
    server = RasenLoopbackServer()
    entered = threading.Event()
    def callback():
        if self_stop:
            server.stop()
        entered.set()
    server._httpd.service_actions = callback
    if background:
        worker = server.start()._thread
    else:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
    assert entered.wait(1), "service callback deadlocked"
    server.stop()
    worker.join(1)
    assert not worker.is_alive()
    released(server)
server = RasenLoopbackServer()
run = server._run_serve_forever
entered, release = threading.Event(), threading.Event()
def delayed(**kwargs):
    entered.set()
    assert release.wait(1)
    run(**kwargs)
server._run_serve_forever = delayed
worker = server.start()._thread
assert entered.wait(1)
timer = threading.Timer(0.05, release.set)
timer.start()
server.stop()
timer.join()
assert not worker.is_alive()
released(server)
'''
        result = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", "-c", code],
            capture_output=True, text=True, timeout=25,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")

    def test_failed_replacement_restores_all_slots(self):
        kernel = RasenKernel(env={})
        provider = object()
        old = SimpleNamespace(
            name="old",
            register_cli=lambda k: k.register_cli("cmd", lambda: "old"),
            register_hooks=lambda k: k.register_hooks("tick", lambda p: "old"),
            register_providers=lambda k: k.register_providers("matcher", "old", provider),
        )
        self.assertEqual(kernel.register_plugin(old).status, "loaded")
        commands, providers = kernel.cli_commands, kernel.list_providers()
        handlers, seq = kernel.hooks.handlers("tick"), kernel.hooks._seq

        class Broken:
            def register_cli(self, k):
                k.register_cli("cmd", lambda: "new", replace=True)

            def register_hooks(self, k):
                k.hooks.unregister("tick", handlers[0])
                k.register_hooks("tick", lambda p: "new")
                k.register_hooks("new_event", lambda p: p)

            def register_providers(self, k):
                k.register_providers("matcher", "old", object(), replace=True)
                k.register_providers("matcher", "new", object(), default=True)
                k.register_providers("stager", "new", object())
                raise RuntimeError("registration aborted")

        with self.assertLogs("rasen_fuukin.core.kernel", level="WARNING"):
            record = kernel.register_plugin(Broken())
        self.assertEqual(record.status, "failed")
        self.assertEqual(kernel.cli_commands, commands)
        self.assertEqual(kernel.list_providers(), providers)
        self.assertEqual(kernel.get_cli_command("cmd").handler(), "old")
        self.assertIs(kernel.get_provider("matcher"), provider)
        self.assertIsNone(kernel.get_provider("stager"))
        self.assertEqual(kernel.hooks.events(), ("tick",))
        self.assertEqual(kernel.hooks.emit("tick").results, ("old",))
        self.assertEqual(kernel.hooks._seq, seq)

    def test_threaded_vault_creation_and_updates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            (path.parent / "sub").mkdir()
            barrier = threading.Barrier(8)
            original_save = SecretVault.save

            def delayed_save(vault, data):
                time.sleep(0.01)
                original_save(vault, data)

            def worker(index):
                vault = SecretVault(path if index % 2 else path.parent / "sub" / ".." / path.name)
                barrier.wait(timeout=3)
                key = vault.get_or_create_master_key()
                barrier.wait(timeout=3)
                vault.set_secret(str(index), str(index))
                return key

            with patch.object(SecretVault, "save", autospec=True, side_effect=delayed_save):
                with ThreadPoolExecutor(max_workers=8) as pool:
                    keys = list(pool.map(worker, range(8)))
            self.assertEqual(len(set(keys)), 1)
            self.assertEqual(len(keys[0]), 32)
            self.assertEqual(SecretVault(path).get_or_create_master_key(), keys[0])
            self.assertEqual(SecretVault(path).load(strict=True)["secrets"], {str(i): str(i) for i in range(8)})

    def test_process_vault_creation_and_updates(self):
        code = '''
import sys, time
from rasen_fuukin.security.vault import SecretVault
original_save = SecretVault.save
def delayed_save(self, data):
    time.sleep(0.03)
    original_save(self, data)
SecretVault.save = delayed_save
vault = SecretVault(sys.argv[1])
key = vault.get_or_create_master_key()
vault.set_secret(sys.argv[2], sys.argv[2])
print(key.hex())
'''
        with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(max_workers=4) as pool:
            path = Path(tmp) / "vault.json"
            def worker(index):
                return subprocess.run([sys.executable, "-B", "-W", "error::ResourceWarning", "-c", code, str(path), str(index)], capture_output=True, text=True, timeout=10)
            results = list(pool.map(worker, range(4)))
            for result in results:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
            self.assertEqual({r.stdout.strip() for r in results}, {SecretVault(path).get_or_create_master_key().hex()})
            self.assertEqual(SecretVault(path).list_keys(), [str(i) for i in range(4)])

    def test_unwritable_memory_substitute_and_legacy_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            vault = SecretVault(path)
            data = {}
            with patch("builtins.open", side_effect=PermissionError(13, "read only")), patch.object(
                vault, "load", side_effect=lambda **kw: dict(data)
            ), patch.object(vault, "save", side_effect=data.update):
                self.assertEqual(vault.get_or_create_master_key(), vault.get_or_create_master_key())
            path.write_text('{"secrets":{"old":"value"}}', encoding="utf-8")
            self.assertEqual(vault.load()["secrets"], {"old": "value"})
            vault.set_secret("new", "value")
            self.assertTrue(vault.delete_secret("old"))
            self.assertFalse(vault.delete_secret("old"))
            self.assertEqual(vault.list_keys(), ["new"])

    def test_atomic_replace_retries_and_preserves_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = SecretVault(Path(tmp) / "vault.json")
            ledger = AuditChainLedger(Path(tmp) / "audit.sqlite")
            self.addCleanup(ledger.close)
            replace = os.replace
            for write in (lambda: vault.save({"secrets": {"key": "value"}}),
                          lambda: ledger._write_sidecar_anchor(1, "hash", "mac")):
                with self.subTest(write=write), patch("sys.platform", "win32"), patch(
                    "rasen_fuukin.security.vault._dpapi_seal", side_effect=lambda raw: raw
                ):
                    def transient(src, dst):
                        if mocked.call_count == 1:
                            raise PermissionError(13, "temporarily busy")
                        replace(src, dst)
                    with patch("os.replace", side_effect=transient) as mocked:
                        write()
                    self.assertEqual(mocked.call_count, 2)
                    for error, count in ((PermissionError(13, "busy"), 8), (OSError(5, "I/O failure"), 1)):
                        with patch("os.replace", side_effect=error) as mocked, self.assertRaises(type(error)):
                            write()
                        self.assertEqual(mocked.call_count, count)
                    self.assertEqual(list(Path(tmp).glob("*.tmp")), [])
