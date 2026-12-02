"""`manage.py secrets status|reseal` — the stored secrets under sandcorp-kit's `EncryptedField`
(#171, #186).

`status` only reads: per secret column, how many rows hold a secret (`rows`), need one and have
none (`empty`), cannot be opened (`unopenable` — the key that sealed it left `KIT_ENCRYPTION_KEYS`)
or were sealed with an older key than the write key (`stale_key`), and which kit key id sealed
each row. Exit code 1 when a secret is missing or cannot be opened — run it after a deploy and
before a key leaves the bundle.

`reseal` seals the rows with an older key again with the current write key (the first key of
`KIT_ENCRYPTION_KEYS`) — key rotation. A row that cannot be opened has no other copy; it is only
counted (exit code 1). A row that changed while it ran is left for the next run. Safe to run any
number of times. Prints counts only.
"""

from argparse import ArgumentParser

from django.core.management.base import BaseCommand, CommandError
from sandcorp_kit.core import crypto as kit_crypto

from core.sealed_columns import columns, kid_counts, kit_keys_error, reseal, survey


class Command(BaseCommand):
    help = "저장된 비밀(서명 개인 키·TOTP·웹훅)의 봉인 열 점검(status)·쓰기 키로 다시 봉인(reseal)"

    def add_arguments(self, parser: ArgumentParser) -> None:
        actions = parser.add_subparsers(dest="action", required=True)
        actions.add_parser(
            "status", help="읽기만 한다 — 비밀이 있는 행·빈 행·못 여는 행·키별 행 수"
        )
        actions.add_parser("reseal", help="옛 키로 봉인된 행을 쓰기 키로 다시 봉인한다")

    def handle(self, *args: object, **options: object) -> None:
        why = kit_keys_error()
        if why is not None:
            raise CommandError(
                f"sandcorp-kit 키 묶음을 쓸 수 없다({why}) — "
                "KIT_ENCRYPTION_KEYS·KIT_BLIND_INDEX_KEY를 확인한다",
                returncode=1,
            )
        self.stdout.write(f"쓰기 키: {kit_crypto.keys().current}")
        status = options["action"] == "status"
        bad = 0
        for column in columns():
            tally = survey(column) if status else reseal(column)
            self.stdout.write(tally.line(column.label))
            if status:
                for kid, count in sorted(kid_counts(column).items()):
                    self.stdout.write(f"  키 {kid}: {count}")
            else:
                self.stdout.write(f"  resealed={tally.resealed}")
            bad += tally.broken
        if bad:
            raise CommandError(
                f"없거나 열 수 없는 비밀이 {bad}건 있다 — 키 묶음에 봉인한 키가 있는지 확인한다",
                returncode=1,
            )
