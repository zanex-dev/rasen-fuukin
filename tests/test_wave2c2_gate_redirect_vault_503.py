"""Wave 2C-2 identity, redirect, vault locking and overload regressions."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from rasen_fuukin.compiler.runner import CompilerRunnerError, HttpOpenAICompatRunner
from rasen_fuukin.security.action_gate import ActionProposalGate, classify_action_command
from rasen_fuukin.security.loopback_server import RasenLoopbackServer
from rasen_fuukin.security.vault import SecretVault


@contextmanager
def _http_server():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.server.received.append(dict(self.headers))
            redirect = self.path == "/redirect"
            self.send_response(self.server.redirect_code if redirect else 200)
            if redirect:
                self.send_header("Location", self.server.redirect_url)
            body = b"" if redirect else json.dumps({"choices": [{"message": {"content": '{"ok":true}'}}]}).encode()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.received = []
        server.redirect_code = 302
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(2)


class Wave2C2Tests(unittest.TestCase):
    def test_l0_requires_bare_program_identity_and_preserves_l2(self):
        cases = {
            "L1": ("ls.ps1", "./git.cmd status", r".\pwd.bat", r"C:\evil\ls", "./cat README.md",
                   r".\ls", r"C:\evil\pwd.bat", "LS.EXE", "'./git' status", "C:ls",
                   "pwd.sh", "cat.py README.md", r"C:\evil\powershell.exe -Command Get-Date",
                   '"ls".ps1', "'ls'.sh", '"cat"/../evil README.md', '"whoami".exe',
                   '"git"status', '"LS".Ps1', '"ls"".exe"',
                   '"ls"\u00a0.ps1', '"whoami"\v.exe'),
            "L0": ("ls -la", "dir", "pwd", "whoami", "cat README.md", "git status", "LS -la",
                   '"ls" -la', "'git'\tstatus", 'cat "README".md'),
            "L2": ("/usr/bin/rm -rf /", r"C:\evil\shutdown.exe /s", '"/usr/bin/rm".exe -rf /'),
        }
        gate = ActionProposalGate(":memory:")
        self.addCleanup(gate.close)
        for tier, commands in cases.items():
            for command in commands:
                with self.subTest(command=command):
                    self.assertEqual(classify_action_command(command)[0], tier)
                    proposal = gate.propose("intent", command)
                    self.assertEqual(proposal["status"], {"L0": "auto_approved", "L1": "pending", "L2": "rejected_l2"}[tier])
        for invalid in (None, True, ["ls"]):
            with self.subTest(invalid=invalid), self.assertRaises(TypeError):
                classify_action_command(invalid)

    def test_real_redirects_do_not_forward_credentials(self):
        with _http_server() as target, _http_server() as source:
            url = f"http://127.0.0.1:{source.server_port}/redirect"
            source.redirect_url = f"http://127.0.0.1:{target.server_port}/result"
            for code in (302, 307):
                source.redirect_code = code
                with self.subTest(code=code), self.assertRaisesRegex(CompilerRunnerError, "cross-origin redirect with credentials"):
                    HttpOpenAICompatRunner(url, api_key="private-key").complete_json("system", "{}")
                self.assertEqual(target.received, [])
            source.redirect_code = 302
            for name in ("aUtHoRiZaTiOn", "pRoXy-AuThOrIzAtIoN", "cOoKiE"):
                with self.subTest(header=name), self.assertRaisesRegex(CompilerRunnerError, "cross-origin"):
                    HttpOpenAICompatRunner(url, extra_headers={name: "private"}).complete_json("system", "{}")
                self.assertEqual(target.received, [])
            self.assertEqual(HttpOpenAICompatRunner(url).complete_json("system", "{}"), {"ok": True})
            self.assertEqual(len(target.received), 1)
            self.assertFalse({k.lower() for k in target.received[0]} & {"authorization", "proxy-authorization", "cookie"})
            source.redirect_url = "/result"
            self.assertEqual(HttpOpenAICompatRunner(url, api_key="private-key").complete_json("system", "{}"), {"ok": True})
            self.assertEqual(source.received[-1]["Authorization"], "Bearer private-key")

    def test_redirect_scheme_origin_and_unredirected_headers(self):
        from rasen_fuukin.compiler.runner import _SafeRedirectHandler

        handler = _SafeRedirectHandler()
        request = urllib.request.Request("https://EXAMPLE.test:443/start", headers={"Authorization": "secret"})
        with io.BytesIO() as response:
            redirected = handler.redirect_request(request, response, 302, "Found", {}, "https://example.test/next")
            self.assertEqual(redirected.get_header("Authorization"), "secret")
        for destination, reason in (("http://example.test/next", "HTTPS-to-HTTP"),
                                    ("ftp://example.test/next", "scheme"),
                                    ("https://example.test:444/next", "cross-origin")):
            with self.subTest(destination=destination), io.BytesIO() as response:
                with self.assertRaisesRegex(urllib.error.URLError, reason):
                    handler.redirect_request(request, response, 302, "Found", {}, destination)
                self.assertTrue(response.closed)
        request = urllib.request.Request("https://example.test/start")
        request.add_unredirected_header("cOoKiE", "")
        with io.BytesIO() as response, self.assertRaisesRegex(urllib.error.URLError, "cross-origin"):
            handler.redirect_request(request, response, 302, "Found", {}, "https://other.test/")
        with io.BytesIO() as response, self.assertRaisesRegex(urllib.error.URLError, "HTTPS-to-HTTP"):
            handler.redirect_request(urllib.request.Request("https://example.test/"), response, 302, "Found", {}, "http://example.test/")

    def test_vault_reentry_across_instances_unwinds_and_releases(self):
        code = '''
from pathlib import Path
import sys, time
from rasen_fuukin.security.vault import SecretVault
path = Path(sys.argv[1])
(path.parent / "sub").mkdir()
vault = SecretVault(path)
alias = SecretVault(path.parent / "sub" / ".." / path.name)
with vault._exclusive():
    start = time.monotonic()
    try:
        with alias._exclusive():
            with vault._exclusive():
                raise LookupError("unwind")
    except LookupError:
        pass
    assert time.monotonic() - start < 0.2
    key = alias.get_or_create_master_key()
assert vault.get_or_create_master_key() == key
print(key.hex())
'''
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run([sys.executable, "-B", "-W", "error::ResourceWarning", "-c", code, str(Path(tmp) / "vault.json")], capture_output=True, text=True, timeout=3)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertEqual(len(result.stdout.strip()), 64)
            if os.name == "nt":
                self.assertEqual((Path(tmp) / "vault.json.lock").stat().st_size, 0)

    def test_processes_initialize_empty_lock_with_one_master_key(self):
        code = '''
import sys, time
from rasen_fuukin.security.vault import SecretVault
while time.time() < float(sys.argv[2]):
    time.sleep(0.001)
print(SecretVault(sys.argv[1]).get_or_create_master_key().hex())
'''
        with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(max_workers=6) as pool:
            for round_id in range(3):
                path = Path(tmp) / str(round_id) / "vault.json"
                path.parent.mkdir()
                Path(str(path) + ".lock").touch()
                start_at = str(time.time() + 0.5)
                def worker(_):
                    return subprocess.run([sys.executable, "-B", "-W", "error::ResourceWarning", "-c", code, str(path), start_at], capture_output=True, text=True, timeout=10)
                results = list(pool.map(worker, range(6)))
                for result in results:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, "")
                self.assertEqual({r.stdout.strip() for r in results}, {SecretVault(path).get_or_create_master_key().hex()})
                if os.name == "nt":
                    self.assertEqual(Path(str(path) + ".lock").stat().st_size, 0)

    def test_four_silent_overloads_do_not_serialize_accept(self):
        entered, release = threading.Event(), threading.Event()
        def dispatch(*_):
            entered.set()
            release.wait(2)
            return {"ok": True}
        with RasenLoopbackServer(max_concurrent_requests=1, request_timeout=1, require_admin_token=False, dispatch_fn=dispatch) as server, ExitStack() as stack:
            first = stack.enter_context(closing(http.client.HTTPConnection(server.host, server.port, timeout=2)))
            try:
                first.request("POST", "/v1/tick", b"{}", {"X-Rasen-Request-Id": "wave2c2-first", "Connection": "close"})
                self.assertTrue(entered.wait(1))
                before = time.monotonic()
                for _ in range(4):
                    idle = stack.enter_context(socket.create_connection(server.server_address, timeout=1))
                    with http.client.HTTPResponse(idle) as response:
                        response.begin()
                        self.assertEqual(response.status, 503)
                        self.assertEqual(json.loads(response.read())["error"], "busy")
                self.assertLess(time.monotonic() - before, 0.3)
                release.set()
                with first.getresponse() as accepted:
                    self.assertEqual(accepted.status, 200)
                    accepted.read()
                healthy = stack.enter_context(closing(http.client.HTTPConnection(server.host, server.port, timeout=1)))
                before = time.monotonic()
                healthy.request("GET", "/v1/health", headers={"Connection": "close"})
                with healthy.getresponse() as response:
                    self.assertEqual(response.status, 200)
                    response.read()
                self.assertLess(time.monotonic() - before, 0.3)
            finally:
                release.set()


if __name__ == "__main__":
    unittest.main()
