# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests of Keso Tray's logic (no desktop needed).

    uv run --python 3.12 --with pystray --with Pillow python -m unittest discover -s integrations/tray/tests
"""

from __future__ import annotations

import io
import json
import logging
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from keso_tray.config import (Config, ConfigError, Target, ensure_config, load_config,  # noqa: E402
                              parse_config, permission_warning, EXAMPLE_PATH)
from keso_tray.probe import ProbeResult, Status, interpret, probe  # noqa: E402
from keso_tray.state import Monitor, TargetState, aggregate, summary  # noqa: E402

TOKEN = "kes_secret_token_value_0123456789abcdef"


class FakeBridge:
    """Local HTTP server answering like a bridge."""

    def __init__(self) -> None:
        self.status = 200
        self.body: object = {"status": "ok"}
        self.raw: bytes | None = None
        self.require_token: str | None = None
        self.seen_auth: list[str | None] = []
        self.location: str | None = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def do_GET(self) -> None:  # noqa: N802
                auth = self.headers.get("Authorization")
                outer.seen_auth.append(auth)
                status = outer.status
                if outer.require_token and auth != f"Bearer {outer.require_token}":
                    status = 401
                data = outer.raw if outer.raw is not None else json.dumps(outer.body).encode()
                self.send_response(status)
                if outer.location:
                    self.send_header("Location", outer.location)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def closed_port_url() -> str:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return f"http://127.0.0.1:{port}"


HA_OK = {"version": "0.1.2", "mode": "haos", "core": {"connected": True, "version": "2026.12"},
         "supervisor": {"available": True, "connected": True}}


class ProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bridge = FakeBridge()
        self.addCleanup(self.bridge.close)

    def target(self, kind: str, **kw: object) -> Target:
        return Target(name=kind, kind=kind, url=self.bridge.url, **kw)  # type: ignore[arg-type]

    def test_keso_healthz_ok_without_token(self) -> None:
        result = probe(self.target("keso"), TOKEN, 2)
        self.assertEqual(result.status, Status.OK)
        self.assertEqual(self.bridge.seen_auth, [None])

    def test_bearer_sent_to_bridges(self) -> None:
        self.bridge.require_token = TOKEN
        self.bridge.body = HA_OK
        self.assertEqual(probe(self.target("home-assistant"), TOKEN, 2).status, Status.OK)
        self.assertEqual(self.bridge.seen_auth, [f"Bearer {TOKEN}"])

    def test_wrong_token_is_down_and_not_leaked(self) -> None:
        self.bridge.require_token = "other_token_value_xxxxxxxxxxxxxxxx"
        result = probe(self.target("kdenlive"), TOKEN, 2)
        self.assertEqual(result.status, Status.DOWN)
        self.assertIn("401", result.detail)
        self.assertNotIn(TOKEN, result.detail)

    def test_ha_degraded_when_core_or_supervisor_disconnected(self) -> None:
        self.bridge.body = {**HA_OK, "core": {"connected": False, "error": "ha_unreachable"}}
        result = probe(self.target("home-assistant"), TOKEN, 2)
        self.assertEqual(result.status, Status.DEGRADED)
        self.assertIn("Core", result.detail)
        self.bridge.body = {**HA_OK, "supervisor": {"available": True, "connected": False}}
        self.assertEqual(probe(self.target("home-assistant"), TOKEN, 2).status, Status.DEGRADED)
        # No Supervisor at all (Docker install) is not a degradation.
        self.bridge.body = {**HA_OK, "supervisor": {"available": False, "connected": False}}
        self.assertEqual(probe(self.target("home-assistant"), TOKEN, 2).status, Status.OK)

    def test_kdenlive_degraded_when_binary_missing(self) -> None:
        self.bridge.body = {"version": "0.1.0", "binaries": {"ffmpeg": True, "ffprobe": True,
                                                             "melt": False, "nvenc": []}}
        result = probe(self.target("kdenlive"), TOKEN, 2)
        self.assertEqual(result.status, Status.DEGRADED)
        self.assertIn("melt", result.detail)

    def test_server_error_and_non_json(self) -> None:
        self.bridge.status = 500
        self.assertEqual(probe(self.target("kdenlive"), TOKEN, 2).status, Status.DOWN)
        self.bridge.status = 200
        self.bridge.raw = b"<html>"
        self.assertEqual(probe(self.target("keso"), None, 2).status, Status.DEGRADED)

    def test_blender_ok(self) -> None:
        self.bridge.body = {"bridge_version": "1.0", "blender_version": "4.3.0"}
        result = probe(self.target("blender"), TOKEN, 2)
        self.assertEqual(result.status, Status.OK)

    def test_unreachable(self) -> None:
        url = closed_port_url()
        self.assertEqual(probe(Target("k", "keso", url), None, 2).status, Status.DOWN)
        # Blender absent is neutral, never red.
        self.assertEqual(probe(Target("b", "blender", url), TOKEN, 2).status, Status.CLOSED)

    def test_timeout_is_bounded(self) -> None:
        import socket
        import time
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)  # accepts the TCP handshake, never answers
        self.addCleanup(listener.close)
        url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        start = time.monotonic()
        result = probe(Target("k", "keso", url), None, 0.5)
        self.assertLess(time.monotonic() - start, 3)
        self.assertEqual(result.status, Status.DOWN)

    def test_redirect_is_never_followed(self) -> None:
        second = FakeBridge()
        self.addCleanup(second.close)
        second.body = HA_OK
        for status in (301, 302, 303, 307, 308):
            self.bridge.status = status
            self.bridge.location = second.url + "/api/v1/status"
            for kind in ("home-assistant", "kdenlive", "blender", "keso"):
                result = probe(self.target(kind), TOKEN, 2)
                self.assertNotEqual(result.status, Status.OK, (status, kind))
                self.assertIn("redirection refusée", result.detail)
                self.assertNotIn(TOKEN, result.detail)
                self.assertNotIn(second.url, result.detail)
        self.assertEqual(second.seen_auth, [])  # the second server got no request at all
        self.assertIn(f"Bearer {TOKEN}", self.bridge.seen_auth)

    def test_probe_never_raises(self) -> None:
        def broken(request: object, timeout: float) -> object:
            raise RuntimeError(TOKEN)
        result = probe(Target("k", "kdenlive", "http://x"), TOKEN, 1, opener=broken)
        self.assertEqual(result.status, Status.DOWN)
        self.assertNotIn(TOKEN, result.detail)


class InterpretTests(unittest.TestCase):
    def test_non_dict(self) -> None:
        self.assertEqual(interpret("keso", []).status, Status.DEGRADED)

    def test_keso_status_not_ok(self) -> None:
        self.assertEqual(interpret("keso", {"status": "starting"}).status, Status.DEGRADED)


def state(kind: str = "keso", required: bool = True) -> TargetState:
    return TargetState(Target(kind, kind, "http://x", required=required))


class DebounceTests(unittest.TestCase):
    def test_two_failures_before_alert_and_immediate_recovery(self) -> None:
        s = state()
        self.assertIsNone(s.update(ProbeResult(Status.OK), 1))
        self.assertEqual(s.last_success, 1)
        self.assertIsNone(s.update(ProbeResult(Status.DOWN, "x"), 2))
        self.assertEqual(s.status, Status.OK)  # one failure: still green
        note = s.update(ProbeResult(Status.DOWN, "injoignable"), 3)
        self.assertEqual(s.status, Status.DOWN)
        self.assertIn("en panne", note or "")
        self.assertIsNone(s.update(ProbeResult(Status.DOWN), 4))  # no repeat
        self.assertIn("rétabli", s.update(ProbeResult(Status.OK), 5) or "")
        self.assertEqual(s.last_success, 5)

    def test_isolated_failure_is_forgotten(self) -> None:
        s = state()
        s.update(ProbeResult(Status.OK), 1)
        s.update(ProbeResult(Status.DOWN), 2)
        s.update(ProbeResult(Status.OK), 3)
        self.assertIsNone(s.update(ProbeResult(Status.DOWN), 4))
        self.assertEqual(s.status, Status.OK)

    def test_first_state_has_no_popup(self) -> None:
        s = state()
        s.update(ProbeResult(Status.DOWN), 1)
        self.assertEqual(s.status, Status.UNKNOWN)
        self.assertIsNone(s.update(ProbeResult(Status.DOWN), 2))
        self.assertEqual(s.status, Status.DOWN)

    def test_closed_is_not_a_failure(self) -> None:
        s = state("blender", required=False)
        s.update(ProbeResult(Status.OK), 1)
        self.assertIsNone(s.update(ProbeResult(Status.CLOSED), 2))
        self.assertEqual(s.status, Status.CLOSED)


class AggregateTests(unittest.TestCase):
    def make(self, *pairs: tuple[Status, bool]) -> list[TargetState]:
        out = []
        for i, (status, required) in enumerate(pairs):
            s = TargetState(Target(f"t{i}", "keso", "http://x", required=required))
            s.status = status
            out.append(s)
        return out

    def test_colours(self) -> None:
        self.assertEqual(aggregate([]), Status.UNKNOWN)
        self.assertEqual(aggregate(self.make((Status.UNKNOWN, True))), Status.UNKNOWN)
        self.assertEqual(aggregate(self.make((Status.OK, True), (Status.CLOSED, False))), Status.OK)
        self.assertEqual(aggregate(self.make((Status.OK, True), (Status.DEGRADED, True))), Status.DEGRADED)
        self.assertEqual(aggregate(self.make((Status.OK, True), (Status.DOWN, False))), Status.DEGRADED)
        self.assertEqual(aggregate(self.make((Status.DEGRADED, True), (Status.DOWN, True))), Status.DOWN)

    def test_summary_is_short(self) -> None:
        text = summary(self.make(*[(Status.OK, True)] * 30))
        self.assertLessEqual(len(text), 127)
        self.assertTrue(text.startswith("Keso : OK"))


class ConfigTests(unittest.TestCase):
    def test_example_is_valid_and_generic(self) -> None:
        config = load_config(EXAMPLE_PATH)
        self.assertEqual(config.interval, 30)
        self.assertEqual(config.timeout, 5)
        text = EXAMPLE_PATH.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"192\.168\.")
        self.assertNotIn("labs" + "-home", text)
        self.assertNotIn('"token":', text)
        blender = next(t for t in config.targets if t.kind == "blender")
        self.assertFalse(blender.required)

    def test_ensure_config_copies_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keso-tray" / "config.json"
            self.assertTrue(ensure_config(path))
            path.write_text('{"targets": []}', encoding="utf-8")
            self.assertFalse(ensure_config(path))
            self.assertEqual(load_config(path).targets, ())

    def test_defaults_and_validation(self) -> None:
        config = parse_config({"targets": [{"name": "k", "type": "keso", "url": "http://h/"}]})
        self.assertEqual((config.interval, config.timeout), (30.0, 5.0))
        self.assertEqual(config.targets[0].url, "http://h")
        for bad in ({"targets": [{"name": "k", "type": "nope", "url": "http://h"}]},
                    {"targets": [{"name": "k", "type": "keso", "url": "ftp://h"}]},
                    {"targets": [{"name": "k", "type": "keso", "url": "http://h"}] * 2},
                    {"interval": 0},
                    {"targets": [{"name": "k", "type": "keso", "url": "http://h", "required": "yes"}]},
                    []):
            with self.assertRaises(ConfigError):
                parse_config(bad)

    def test_token_from_env(self) -> None:
        t = Target("b", "kdenlive", "http://h", token_env="MY_TOKEN")
        self.assertEqual(t.resolve_token({"MY_TOKEN": " abc "}), "abc")
        self.assertIsNone(t.resolve_token({}))
        self.assertEqual(Target("b", "kdenlive", "http://h", token="x", token_env="MY_TOKEN")
                         .resolve_token({"MY_TOKEN": "y"}), "x")

    def test_token_not_in_repr(self) -> None:
        t = Target("b", "kdenlive", "http://h", token=TOKEN)
        self.assertNotIn(TOKEN, repr(t))
        self.assertNotIn(TOKEN, repr(Config(targets=(t,))))

    def test_permission_warning(self) -> None:
        path = Path("C:/x/config.json")
        broad = "C:\\x\\config.json Everyone:(R)\n NT AUTHORITY\\SYSTEM:(F)\n"
        private = "C:\\x\\config.json PC\\me:(F)\n NT AUTHORITY\\SYSTEM:(F)\n BUILTIN\\Administrators:(F)\n"
        self.assertIsNotNone(permission_warning(path, run=lambda cmd: broad))
        self.assertIsNone(permission_warning(path, run=lambda cmd: private))
        self.assertIsNotNone(permission_warning(path, run=lambda cmd: "BUILTIN\\Users:(RX)"))


class MonitorTests(unittest.TestCase):
    def test_no_token_in_logs_details_or_tooltip(self) -> None:
        target = Target("Video", "kdenlive", "http://h", token=TOKEN)
        config = Config(targets=(Target("Keso", "keso", "http://k"), target))

        def prober(t: Target, token: str | None, timeout: float) -> ProbeResult:
            if t.kind == "keso":
                return ProbeResult(Status.OK)
            return ProbeResult(Status.DOWN, f"echo {token}")

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        logger = logging.getLogger("keso_tray")
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        self.addCleanup(logger.removeHandler, handler)
        updates: list[tuple[list[TargetState], list[str]]] = []
        monitor = Monitor(config, lambda s, n: updates.append((s, n)), prober=prober)
        for _ in range(3):
            monitor.poll_once()
        texts = [stream.getvalue(), summary(monitor.states)]
        texts += [s.menu_line() for s in monitor.states]
        texts += [n for _, notes in updates for n in notes]
        for text in texts:
            self.assertNotIn(TOKEN, text)
        self.assertEqual(aggregate(monitor.states), Status.DOWN)

    def test_exceptions_do_not_escape(self) -> None:
        config = Config(targets=(Target("Keso", "keso", "http://k"),))

        def prober(t: Target, token: str | None, timeout: float) -> ProbeResult:
            raise ValueError("boom")

        def on_update(states: list[TargetState], notes: list[str]) -> None:
            raise RuntimeError("ui")

        monitor = Monitor(config, on_update, prober=prober)
        logging.getLogger("keso_tray").disabled = True
        self.addCleanup(setattr, logging.getLogger("keso_tray"), "disabled", False)
        monitor.poll_once()
        monitor.poll_once()
        self.assertEqual(monitor.states[0].status, Status.DOWN)

    def test_thread_refresh_and_stop(self) -> None:
        config = Config(targets=(Target("Keso", "keso", "http://k"),), interval=60)
        calls = threading.Semaphore(0)
        monitor = Monitor(config, lambda s, n: calls.release(),
                          prober=lambda t, tok, to: ProbeResult(Status.OK))
        monitor.start()
        self.assertTrue(calls.acquire(timeout=5))
        monitor.refresh()
        self.assertTrue(calls.acquire(timeout=5))
        monitor.stop()
        monitor._thread.join(5)  # type: ignore[union-attr]
        self.assertFalse(monitor._thread.is_alive())  # type: ignore[union-attr]

    def test_update_receives_copies_and_reads_take_the_lock(self) -> None:
        config = Config(targets=(Target("Keso", "keso", "http://k"),))
        received: list[list[TargetState]] = []
        monitor = Monitor(config, lambda s, n: received.append(s),
                          prober=lambda t, tok, to: ProbeResult(Status.OK))
        monitor.poll_once()
        self.assertIsNot(received[0][0], monitor.states[0])
        self.assertEqual(received[0][0].status, Status.OK)
        self.assertIsNot(monitor.snapshot()[0], monitor.states[0])
        monitor._lock.acquire()
        try:
            reader = threading.Thread(target=monitor.menu_line, args=(0,), daemon=True)
            reader.start()
            reader.join(0.2)
            self.assertTrue(reader.is_alive())  # blocked while the poller holds the lock
        finally:
            monitor._lock.release()
        reader.join(5)
        self.assertFalse(reader.is_alive())

    def test_disabled_targets_are_skipped(self) -> None:
        config = Config(targets=(Target("Keso", "keso", "http://k", enabled=False),))
        self.assertEqual(Monitor(config, lambda s, n: None).states, [])


class IconTests(unittest.TestCase):
    def test_icons_render(self) -> None:
        from keso_tray.icons import COLORS, make_icon
        for status in Status:
            image = make_icon(status)
            self.assertEqual(image.size, (64, 64))
            self.assertEqual(image.getpixel((8, 32))[:3], COLORS[status])


if __name__ == "__main__":
    unittest.main()
