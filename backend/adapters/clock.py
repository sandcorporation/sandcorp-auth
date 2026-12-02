"""Clock adapter: the one place services ask "what time is it".

Services call `get_clock().now()` instead of `datetime.now()` so tests can freeze time
(tests/conftest.py `frozen_clock`). `now()` is always timezone-aware UTC.

The system clock is the kit's (`sandcorp_kit.core.clock.now`, #165), so a kit `use_clock(...)`
and this adapter read the same time; `set_clock()` (the app's own override) still wins for
`get_clock()` callers.
"""

from datetime import datetime
from typing import Protocol

from sandcorp_kit.core import clock as kit_clock


class Clock(Protocol):
    def now(self) -> datetime: ...


class SystemClock:
    def now(self) -> datetime:
        return kit_clock.now()


_clock: Clock = SystemClock()


def get_clock() -> Clock:
    return _clock


def set_clock(clock: Clock) -> Clock:
    """Install `clock` and return the previous one so callers can restore it."""
    global _clock
    previous, _clock = _clock, clock
    return previous
