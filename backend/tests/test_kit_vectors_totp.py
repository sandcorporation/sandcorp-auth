"""`totp.json` against `services/totp.py` (#168)."""

import base64
from datetime import UTC, datetime

import pytest
from django.contrib.auth.models import User

from accounts.models import TotpDevice
from adapters.clock import set_clock
from services import totp
from services.crypto import encrypt_secret
from tests.conftest import FrozenClock
from tests.kit_vectors import Case, cases, check, load

VECTOR = load("totp.json")
KEYS = {"op", "unix", "code", "last_step"}


def test_fixture_secrets_agree() -> None:
    fixtures = VECTOR["fixtures"]
    encoded = base64.b32encode(fixtures["secret_ascii"].encode()).decode()
    assert encoded == fixtures["secret_base32"]


@pytest.mark.django_db
@pytest.mark.parametrize("case", cases(VECTOR, KEYS))
def test_case(case: Case) -> None:
    check("totp", case["name"], lambda: run(case))


def run(case: Case) -> None:
    owner = User.objects.create_user("owner")
    device = TotpDevice.objects.create(
        user=owner,
        secret_encrypted=encrypt_secret(VECTOR["fixtures"]["secret_base32"].encode()),
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        last_used_counter=case["last_step"] if case.get("last_step", -1) >= 0 else None,
    )
    clock = FrozenClock(datetime.fromtimestamp(case["unix"], tz=UTC))
    previous = set_clock(clock)
    try:
        if case["op"] == "code":
            assert {"code": totp.current_code(device)} == case["expect"]
        else:
            assert case["op"] == "match", f"unknown op {case['op']}"
            accepted = totp.accept_code(device, case["code"])
            device.refresh_from_db()
            step = device.last_used_counter if accepted else None
            assert {"step": step} == case["expect"]
    finally:
        set_clock(previous)
