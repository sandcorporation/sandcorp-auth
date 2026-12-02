"""`manage.py secrets status|reseal` — the stored secrets under sandcorp-kit's `EncryptedField`
(#171).

Until the Fernet columns are dropped (they are what is read), each secret is in two columns and
the sealed one has to agree with the Fernet one. `status` only reads: per secret column, how many
rows have no sealed value yet (`to_fill`), are done or empty (`skipped`), have a Fernet value that
cannot be read (`failed`), have a sealed value that disagrees with the Fernet one (`mismatch` —
a release that did not know the sealed column changed the Fernet one alone), cannot be opened
(`unopenable` — its key left `KIT_ENCRYPTION_KEYS`) or were sealed with an older key
(`stale_key`), and which kit key id sealed each row. Exit code 1 when a value cannot be read or
the two columns disagree — run it after a deploy.

`reseal` seals the rows nobody has sealed yet and seals the others again from the Fernet value
when they disagree, cannot be opened or carry an older key — with the current write key (the first
key of `KIT_ENCRYPTION_KEYS`). A row whose Fernet value changed while it ran is left for the next
run. Safe to run any number of times. Prints counts only.
"""

from argparse import ArgumentParser

from django.core.management.base import BaseCommand, CommandError
from sandcorp_kit.core import crypto as kit_crypto

from core.secret_backfill import Tally, kid_counts, kit_keys_error, real_columns, reseal, survey


class Command(BaseCommand):
    help = (
        "저장된 비밀(서명 개인 키·TOTP·웹훅)의 봉인 열 점검(status)·Fernet 값으로 다시 봉인(reseal)"
    )

    def add_arguments(self, parser: ArgumentParser) -> None:
        actions = parser.add_subparsers(dest="action", required=True)
        actions.add_parser("status", help="읽기만 한다 — 채울 행·못 읽는 행·어긋난 행·키별 행 수")
        actions.add_parser("reseal", help="봉인 안 된 행과 어긋난 행·옛 키 행을 쓰기 키로 봉인한다")

    def handle(self, *args: object, **options: object) -> None:
        why = kit_keys_error()
        if why is not None:
            raise CommandError(
                f"sandcorp-kit 키 묶음을 쓸 수 없다({why}) — "
                "KIT_ENCRYPTION_KEYS·KIT_BLIND_INDEX_KEY를 확인한다",
                returncode=1,
            )
        self.stdout.write(f"쓰기 키: {kit_crypto.keys().current}")
        bad = 0
        status = options["action"] == "status"
        for column in real_columns():
            tally = survey(column) if status else reseal(column)
            self.stdout.write(tally.line(column.label, "to_fill" if status else "filled"))
            if status:
                self.stdout.write(tally.check_line())
                for kid, count in sorted(kid_counts(column).items()):
                    self.stdout.write(f"  키 {kid}: {count}")
                bad += tally.failed + tally.needs_reseal
            else:
                self.stdout.write(self._after(tally))
                bad += tally.failed
        if bad:
            raise CommandError(
                f"읽지 못한 비밀·어긋난 봉인 열이 {bad}건 있다"
                + ("" if not status else " — secrets reseal을 돈다"),
                returncode=1,
            )

    def _after(self, tally: Tally) -> str:
        return (
            f"  resealed={tally.resealed} (mismatch={tally.mismatch} "
            f"unopenable={tally.unopenable} stale_key={tally.stale_key})"
        )
