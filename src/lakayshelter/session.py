"""Qt-free session logic: unlock throttling, idle timeout, entry preparation."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping

from .validation import detect

_DELAYS = (1, 2, 4, 8, 16, 30)


class UnlockThrottle:
    """In-memory delay after wrong passwords: 1, 2, 4, 8, 16 s, then 30 s."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._failures = 0
        self._until = 0.0

    def record_failure(self) -> None:
        delay = _DELAYS[min(self._failures, len(_DELAYS) - 1)]
        self._failures += 1
        self._until = self._clock() + delay

    def record_success(self) -> None:
        self._failures = 0
        self._until = 0.0

    def seconds_remaining(self) -> float:
        return max(0.0, self._until - self._clock())


class IdleTimer:
    """Tracks inactivity; `expired()` is True once `timeout_s` passed since `touch()`."""

    def __init__(self, timeout_s: float = 300, clock: Callable[[], float] = time.monotonic) -> None:
        self.timeout_s = timeout_s
        self._clock = clock
        self._last = clock()

    def touch(self) -> None:
        self._last = self._clock()

    def expired(self) -> bool:
        return self._clock() - self._last >= self.timeout_s


def idle_timeout_from_env(env: Mapping[str, str]) -> float:
    """LAKAYSHELTER_IDLE_SECONDS if an integer in 10..300, else 300."""
    raw = env.get("LAKAYSHELTER_IDLE_SECONDS", "")
    if raw.isascii() and raw.isdigit():
        value = int(raw)
        if 10 <= value <= 300:
            return value
    return 300


def prepare_entry(label: str, secret: str, save_anyway: bool) -> tuple[str, str] | str:
    """Return (normalized, kind) to store, or an error message to display."""
    if not secret.strip():
        return "Enter a seed phrase or private key."
    d = detect(secret)
    if d.kind is not None:
        return (d.normalized, d.kind)
    if save_anyway:
        return (secret, "other")
    return d.message
