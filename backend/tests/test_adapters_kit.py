"""The clock and randomness adapters sit on sandcorp-kit core; the app surface is intact (#165)."""

from datetime import UTC, datetime, timedelta

from sandcorp_kit.core.clock import FixedClock as KitFixedClock
from sandcorp_kit.core.clock import use_clock
from sandcorp_kit.core.ids import SeededIds, use_ids

from adapters.clock import SystemClock, get_clock, set_clock
from adapters.randomness import SystemRandomness, get_randomness
from tests.conftest import FrozenClock


def test_clock_follows_kit_use_clock() -> None:
    assert isinstance(get_clock(), SystemClock)
    pinned = datetime(2030, 5, 6, 7, 8, 9, tzinfo=UTC)

    with use_clock(KitFixedClock(pinned)):
        assert get_clock().now() == pinned

    assert get_clock().now() != pinned
    assert get_clock().now().tzinfo is not None
    assert get_clock().now().utcoffset() == timedelta(0)


def test_set_clock_still_wins() -> None:
    app_clock = FrozenClock(datetime(2031, 1, 1, tzinfo=UTC))
    kit_time = datetime(2032, 2, 2, tzinfo=UTC)

    previous = set_clock(app_clock)
    try:
        with use_clock(KitFixedClock(kit_time)):
            assert get_clock() is app_clock
            assert get_clock().now() == app_clock.now()
    finally:
        set_clock(previous)

    assert get_clock() is previous


def test_frozen_clock_fixture_moves_kit_time_too(frozen_clock: FrozenClock) -> None:
    from sandcorp_kit.core.clock import now as kit_now

    assert kit_now() == get_clock().now() == datetime(2026, 1, 1, tzinfo=UTC)
    frozen_clock.advance(90)
    assert kit_now() == get_clock().now() == datetime(2026, 1, 1, 0, 1, 30, tzinfo=UTC)


def test_randomness_uses_kit_ids() -> None:
    assert isinstance(get_randomness(), SystemRandomness)
    expected = SeededIds("auth").token_bytes(16)

    with use_ids(SeededIds("auth")):
        assert get_randomness().token_bytes(16) == expected

    assert get_randomness().token_bytes(16) != expected
    assert len(get_randomness().token_bytes(32)) == 32
