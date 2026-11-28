"""Unit tests for SingleInstanceLock and RasenDaemonRunner."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from rasen_fuukin.daemon import (
    DaemonAlreadyRunningError,
    RasenDaemonRunner,
    SingleInstanceLock,
)
from rasen_fuukin.daemon import runner as runner_module
from rasen_fuukin.engine import RasenEngine


class _FakeActionGate:
    def __init__(self, events: list[str], *, fail: bool = False) -> None:
        self._events = events
        self._fail = fail
        self.calls = 0

    def expire_stale(self) -> list[str]:
        self.calls += 1
        self._events.append("expire_stale")
        if self._fail:
            raise RuntimeError("expire_stale boom")
        return ["prop-expired-1"]


class _FakeEngine:
    def __init__(
        self,
        events: list[str] | None = None,
        *,
        fail_expire: bool = False,
        fail_tick: bool = False,
    ) -> None:
        self.events: list[str] = events if events is not None else []
        self.action_gate = _FakeActionGate(self.events, fail=fail_expire)
        self.fail_tick = fail_tick
        self.tick_calls: list[dict[str, object]] = []

    def idle_tick(
        self,
        *,
        now_iso: str | None = None,
        user_state: str = "auto",
        sync_cards: bool = False,
    ) -> dict[str, object]:
        self.events.append("idle_tick")
        self.tick_calls.append(
            {
                "now_iso": now_iso,
                "user_state": user_state,
                "sync_cards": sync_cards,
            }
        )
        if self.fail_tick:
            raise RuntimeError("idle_tick boom")
        return {
            "now_iso": now_iso,
            "user_state": user_state,
            "sync_cards": sync_cards,
            "break_seal": [],
        }


class TestSingleInstanceLock(unittest.TestCase):
    def test_acquire_writes_metadata_and_release_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "daemon.lock"
            lock = SingleInstanceLock(lock_path)
            lock.acquire()
            try:
                self.assertTrue(lock.is_acquired)
                self.assertTrue(lock_path.exists())
                data = json.loads(lock_path.read_text(encoding="utf-8"))
                self.assertEqual(data["pid"], os.getpid())
                self.assertIsInstance(data["started_at"], str)
                self.assertTrue(data["started_at"].endswith("Z"))
                # Same instance calling acquire() again is idempotent.
                lock.acquire()
            finally:
                lock.release()

            self.assertFalse(lock.is_acquired)
            self.assertFalse(lock_path.exists())
            # Second release is idempotent.
            lock.release()

    def test_same_process_duplicate_instance_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "daemon.lock"
            first = SingleInstanceLock(lock_path)
            second = SingleInstanceLock(lock_path)
            first.acquire()
            try:
                with self.assertRaises(DaemonAlreadyRunningError) as ctx:
                    second.acquire()
                self.assertEqual(ctx.exception.pid, os.getpid())
                self.assertFalse(second.is_acquired)
            finally:
                first.release()

            # Once first releases, second can acquire cleanly.
            second.acquire()
            try:
                self.assertTrue(second.is_acquired)
            finally:
                second.release()

    def test_live_cross_process_pid_blocks_acquire(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "live.lock"
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                lock_path.write_text(
                    json.dumps({"pid": proc.pid, "started_at": "2026-11-28T00:00:00Z"}),
                    encoding="utf-8",
                )
                lock = SingleInstanceLock(lock_path)
                with self.assertRaises(DaemonAlreadyRunningError) as ctx:
                    lock.acquire()
                self.assertEqual(ctx.exception.pid, proc.pid)
                self.assertFalse(lock.is_acquired)
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_stale_dead_pid_lock_self_heals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "stale.lock"
            proc = subprocess.Popen(
                [sys.executable, "-c", "pass"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            dead_pid = proc.pid
            proc.wait(timeout=5)

            lock_path.write_text(
                json.dumps({"pid": dead_pid, "started_at": "2020-01-01T00:00:00Z"}),
                encoding="utf-8",
            )
            lock = SingleInstanceLock(lock_path)
            lock.acquire()
            try:
                self.assertTrue(lock.is_acquired)
                data = json.loads(lock_path.read_text(encoding="utf-8"))
                self.assertEqual(data["pid"], os.getpid())
            finally:
                lock.release()
            self.assertFalse(lock_path.exists())

    def test_corrupted_lock_file_self_heals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "corrupt.lock"
            lock_path.write_text("{not valid json", encoding="utf-8")
            with SingleInstanceLock(lock_path) as lock:
                self.assertTrue(lock.is_acquired)
                data = json.loads(lock_path.read_text(encoding="utf-8"))
                self.assertEqual(data["pid"], os.getpid())
            self.assertFalse(lock_path.exists())

    def test_fresh_empty_lock_file_waits_for_concurrent_writer(self) -> None:
        import threading
        import time

        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "race.lock"
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                lock_path.write_bytes(b"")

                def _delayed_write() -> None:
                    time.sleep(0.03)
                    lock_path.write_text(
                        json.dumps({"pid": proc.pid, "started_at": "2026-11-29T00:00:00Z"}),
                        encoding="utf-8",
                    )

                writer = threading.Thread(target=_delayed_write, daemon=True)
                writer.start()
                try:
                    lock = SingleInstanceLock(lock_path)
                    with self.assertRaises(DaemonAlreadyRunningError) as ctx:
                        lock.acquire()
                    self.assertEqual(ctx.exception.pid, proc.pid)
                    self.assertFalse(lock.is_acquired)
                finally:
                    writer.join(timeout=2.0)

                preserved = json.loads(lock_path.read_text(encoding="utf-8"))
                self.assertEqual(preserved["pid"], proc.pid)
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_stale_empty_lock_file_self_heals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "empty.lock"
            lock_path.write_bytes(b"")
            with SingleInstanceLock(lock_path) as lock:
                self.assertTrue(lock.is_acquired)
                data = json.loads(lock_path.read_text(encoding="utf-8"))
                self.assertEqual(data["pid"], os.getpid())
            self.assertFalse(lock_path.exists())

    def test_posix_pid_probe_semantics(self) -> None:
        with mock.patch.object(runner_module.sys, "platform", "linux"):
            with mock.patch.object(runner_module.os, "kill", return_value=None):
                self.assertTrue(runner_module._is_pid_alive(999999))
            with mock.patch.object(
                runner_module.os,
                "kill",
                side_effect=ProcessLookupError(),
            ):
                self.assertFalse(runner_module._is_pid_alive(999999))
            with mock.patch.object(
                runner_module.os,
                "kill",
                side_effect=PermissionError(),
            ):
                self.assertTrue(runner_module._is_pid_alive(999999))

    def test_wintypes_import_is_scoped_inside_win32_branch(self) -> None:
        source_path = Path(runner_module.__file__)
        tree = ast.parse(source_path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module == "ctypes":
                names = [alias.name for alias in node.names]
                self.assertNotIn("wintypes", names)
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
                self.assertNotIn("ctypes.wintypes", names)


class TestRasenDaemonRunner(unittest.TestCase):
    def test_step_once_order_and_hook_fault_isolation(self) -> None:
        events: list[str] = []
        engine = _FakeEngine(events)

        def hook_ok_1() -> None:
            events.append("hook_1")

        def hook_boom() -> None:
            events.append("hook_boom")
            raise ValueError("sensor offline")

        def hook_ok_2() -> None:
            events.append("hook_2")

        daemon = RasenDaemonRunner(
            engine,
            interval_sec=10.0,
            sync_cards=True,
            hooks=(hook_ok_1, hook_boom, hook_ok_2),
        )
        result = daemon.step_once(now_iso="2026-11-28T11:30:00Z")

        self.assertEqual(
            events,
            ["hook_1", "hook_boom", "hook_2", "expire_stale", "idle_tick"],
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["tick"], 1)
        self.assertEqual(result["hooks_run"], 3)
        self.assertEqual(result["hooks_succeeded"], 2)
        self.assertEqual(len(result["hook_errors"]), 1)
        self.assertEqual(result["hook_errors"][0]["name"], "hook_boom")
        self.assertEqual(result["expired_proposals"], ["prop-expired-1"])
        self.assertEqual(result["errors"], [])
        self.assertEqual(len(engine.tick_calls), 1)
        self.assertEqual(
            engine.tick_calls[0],
            {
                "now_iso": "2026-11-28T11:30:00Z",
                "user_state": "auto",
                "sync_cards": True,
            },
        )

    def test_step_once_isolates_expire_and_idle_tick_errors(self) -> None:
        events: list[str] = []
        engine = _FakeEngine(events, fail_expire=True, fail_tick=True)
        daemon = RasenDaemonRunner(engine, sync_cards=False)

        result = daemon.step_once(now_iso="2026-11-28T11:31:00Z")
        self.assertEqual(events, ["expire_stale", "idle_tick"])
        self.assertFalse(result["ok"])
        self.assertEqual(len(result["errors"]), 2)
        self.assertEqual(result["errors"][0]["stage"], "action_gate.expire_stale")
        self.assertEqual(result["errors"][1]["stage"], "engine.idle_tick")
        self.assertIsNotNone(daemon.last_error)

    def test_background_loop_survives_faults_and_stops_promptly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "runner.lock"
            engine = _FakeEngine()
            ticks_seen = threading.Event()

            def flaky_hook() -> None:
                if daemon.tick_count >= 2:
                    ticks_seen.set()
                raise RuntimeError("transient hook fault")

            daemon = RasenDaemonRunner(
                engine,
                interval_sec=0.02,
                sync_cards=True,
                hooks=(flaky_hook,),
                lock_path=lock_path,
            )
            daemon.start()
            try:
                self.assertTrue(daemon.is_running)
                self.assertTrue(lock_path.exists())
                self.assertTrue(ticks_seen.wait(timeout=2.0))
                self.assertGreaterEqual(daemon.tick_count, 2)
                self.assertGreaterEqual(len(engine.tick_calls), 2)
            finally:
                daemon.stop(timeout=2.0)

            self.assertFalse(daemon.is_running)
            self.assertFalse(lock_path.exists())

    def test_graceful_stop_interrupts_long_interval_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "long_interval.lock"
            engine = _FakeEngine()
            first_tick_done = threading.Event()

            def mark_tick() -> None:
                first_tick_done.set()

            daemon = RasenDaemonRunner(
                engine,
                interval_sec=60.0,
                hooks=(mark_tick,),
                lock_path=lock_path,
            )
            daemon.start()
            try:
                self.assertTrue(first_tick_done.wait(timeout=2.0))
                t0 = time.monotonic()
                daemon.stop(timeout=2.0)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.0)
            finally:
                daemon.stop(timeout=1.0)

            self.assertFalse(daemon.is_running)
            self.assertFalse(lock_path.exists())

    def test_dual_runner_mutex_conflict_and_recovery_after_stop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "shared.lock"
            engine_a = _FakeEngine()
            engine_b = _FakeEngine()

            runner_a = RasenDaemonRunner(engine_a, interval_sec=0.05, lock_path=lock_path)
            runner_b = RasenDaemonRunner(engine_b, interval_sec=0.05, lock_path=lock_path)

            runner_a.start()
            try:
                with self.assertRaises(DaemonAlreadyRunningError):
                    runner_b.start()
                self.assertFalse(runner_b.is_running)
            finally:
                runner_a.stop(timeout=2.0)

            runner_b.start()
            try:
                self.assertTrue(runner_b.is_running)
            finally:
                runner_b.stop(timeout=2.0)
            self.assertFalse(lock_path.exists())

    def test_background_runner_with_real_file_backed_engine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "rasen_home"
            lock_path = home / "daemon.lock"
            engine = RasenEngine(home=home, load_plugins=False)
            first_tick_done = threading.Event()

            def on_hook() -> None:
                first_tick_done.set()

            daemon = RasenDaemonRunner(
                engine,
                interval_sec=0.03,
                sync_cards=False,
                hooks=(on_hook,),
                lock_path=lock_path,
            )
            try:
                daemon.start()
                self.assertTrue(first_tick_done.wait(timeout=2.0))
                deadline = time.monotonic() + 2.0
                while daemon.tick_count < 1 and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertGreaterEqual(daemon.tick_count, 1)
                self.assertIsNotNone(daemon.last_result)
                assert daemon.last_result is not None
                self.assertTrue(daemon.last_result["ok"], daemon.last_result)
            finally:
                daemon.stop(timeout=2.0)
                engine.close()

    def test_background_runner_reuses_shared_hub_engine_across_ticks(self) -> None:
        main_thread_id = threading.get_ident()
        tick_records: list[tuple[int, int]] = []

        class _TrackedRasenEngine(RasenEngine):
            init_count = 0

            def __init__(self, *args, **kwargs) -> None:
                type(self).init_count += 1
                super().__init__(*args, **kwargs)

            def idle_tick(self, *args, **kwargs):
                tick_records.append((id(self), threading.get_ident()))
                return super().idle_tick(*args, **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "rasen_shared_hub"
            lock_path = home / "daemon.lock"
            engine = _TrackedRasenEngine(home=home, load_plugins=False)
            three_ticks = threading.Event()

            def on_hook() -> None:
                if len(tick_records) >= 3:
                    three_ticks.set()

            daemon = RasenDaemonRunner(
                engine,
                interval_sec=0.02,
                sync_cards=False,
                hooks=(on_hook,),
                lock_path=lock_path,
            )
            try:
                self.assertIsNotNone(getattr(engine, "db_hub", None))
                daemon.start()
                self.assertTrue(three_ticks.wait(timeout=3.0))
                deadline = time.monotonic() + 2.0
                while daemon.tick_count < 3 and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertGreaterEqual(daemon.tick_count, 3)
                self.assertIsNotNone(daemon.last_result)
                assert daemon.last_result is not None
                self.assertTrue(daemon.last_result["ok"], daemon.last_result)
                self.assertEqual(_TrackedRasenEngine.init_count, 1)
                self.assertGreaterEqual(len(tick_records), 3)
                self.assertTrue(all(obj_id == id(engine) for obj_id, _ in tick_records))
                self.assertTrue(all(tid != main_thread_id for _, tid in tick_records))
            finally:
                daemon.stop(timeout=2.0)
                engine.close()


if __name__ == "__main__":
    unittest.main()
