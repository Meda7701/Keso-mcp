# SPDX-License-Identifier: GPL-3.0-or-later
"""State per target with debounce, global aggregation and the polling thread."""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Callable

from .config import Config, Target, redact
from .probe import ProbeResult, Status, probe

FAILURE_THRESHOLD = 2
BAD = (Status.DOWN, Status.DEGRADED)

log = logging.getLogger("keso_tray")


@dataclass
class TargetState:
    """Displayed status of one target. A failure is shown only after
    ``threshold`` consecutive failing probes; a recovery is shown at once."""

    target: Target
    threshold: int = FAILURE_THRESHOLD
    status: Status = Status.UNKNOWN
    detail: str = ""
    last_success: float | None = None
    failures: int = 0
    _pending: ProbeResult | None = field(default=None, repr=False)

    def update(self, result: ProbeResult, now: float) -> str | None:
        """Apply one probe result. Returns a notification message on a change
        between healthy and failing, else None."""
        previous = self.status
        if result.status in BAD:
            self.failures += 1
            if self.failures < self.threshold and previous not in BAD:
                return None  # debounce: keep showing the previous state
        else:
            self.failures = 0
            if result.status is Status.OK:
                self.last_success = now
        self.status, self.detail = result.status, result.detail
        if previous is Status.UNKNOWN:
            return None  # first known state: the icon colour says it, no popup
        if self.status in BAD and previous not in BAD:
            return f"{self.target.name} : {self.status.label}" + \
                (f" — {self.detail}" if self.detail else "")
        if previous in BAD and self.status not in BAD:
            return f"{self.target.name} : rétabli ({self.status.label})"
        return None

    def menu_line(self) -> str:
        when = time.strftime("%H:%M:%S", time.localtime(self.last_success)) \
            if self.last_success else "jamais"
        detail = f" — {self.detail}" if self.detail else ""
        return f"{self.target.name} : {self.status.label}{detail} (dernier succès {when})"


def aggregate(states: list[TargetState]) -> Status:
    """Global colour: red if a required target is down, orange if anything is
    degraded or an optional target is down, grey until something is probed."""
    statuses = [s.status for s in states]
    if not statuses or all(s is Status.UNKNOWN for s in statuses):
        return Status.UNKNOWN
    if any(s.status is Status.DOWN and s.target.required for s in states):
        return Status.DOWN
    if any(s in BAD for s in statuses):
        return Status.DEGRADED
    if any(s is Status.OK for s in statuses):
        return Status.OK
    return Status.UNKNOWN if Status.UNKNOWN in statuses else Status.OK


def summary(states: list[TargetState]) -> str:
    """Tooltip text (Windows caps it at 127 characters). No token, no URL."""
    overall = aggregate(states)
    counts: dict[str, int] = {}
    for s in states:
        counts[s.status.label] = counts.get(s.status.label, 0) + 1
    parts = ", ".join(f"{n} {label}" for label, n in counts.items())
    return (f"Keso : {overall.label}" + (f" ({parts})" if parts else ""))[:120]


Prober = Callable[[Target, "str | None", float], ProbeResult]


class Monitor:
    """Polls every enabled target in a background thread."""

    def __init__(self, config: Config, on_update: Callable[[list[TargetState], list[str]], None],
                 prober: Prober | None = None, clock: Callable[[], float] = time.time) -> None:
        self.config = config
        self.states = [TargetState(t) for t in config.active_targets]
        self._on_update = on_update
        self._probe = prober or (lambda t, tok, to: probe(t, tok, to))
        self._clock = clock
        self._secrets = config.secrets()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def poll_once(self) -> list[str]:
        notes: list[str] = []
        with self._lock:
            for state in self.states:
                try:
                    token = state.target.resolve_token()
                    result = self._probe(state.target, token, self.config.timeout)
                except Exception as error:  # noqa: BLE001
                    result = ProbeResult(Status.DOWN, f"erreur ({type(error).__name__})")
                result = ProbeResult(result.status, redact(result.detail, self._secrets))
                note = state.update(result, self._clock())
                if note:
                    notes.append(note)
                    log.info("%s", note)
                log.debug("%s -> %s %s", state.target.name, state.status.value, state.detail)
            snapshot = [replace(s) for s in self.states]
        try:
            # Copies taken under the lock: the UI never reads a state being updated.
            self._on_update(snapshot, notes)
        except Exception:  # noqa: BLE001
            log.exception("échec de la mise à jour de l'interface")
        return notes

    def snapshot(self) -> list[TargetState]:
        """Copies of the states, read under the lock."""
        with self._lock:
            return [replace(s) for s in self.states]

    def menu_line(self, index: int) -> str:
        """Menu text of one target, read under the lock (called from the UI thread)."""
        with self._lock:
            return self.states[index].menu_line()

    def refresh(self) -> None:
        self._wake.set()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="keso-tray-poll", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:  # noqa: BLE001 — the thread must survive anything
                log.exception("échec du sondage")
            self._wake.wait(self.config.interval)
            self._wake.clear()
