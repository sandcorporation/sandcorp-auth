"""`manage.py secrets status|reseal` — the stored secrets under sandcorp-kit's `EncryptedField`
(#171).

`status` only reads: per secret column, how many rows `reseal`/the backfill migration would seal
(`to_fill`), how many are done or empty (`skipped`), how many Fernet values cannot be read
(`failed`), which kit key id sealed each row, and whether the kit's key bundle works. Exit code 1
when something cannot be sealed or read — run it before a deploy.

`reseal` seals the rows nobody has sealed yet and re-seals the rows an older key sealed with the
current write key (the first key of `KIT_ENCRYPTION_KEYS`). Run it again after putting a new
key first in the bundle; once no row is left on the old key it can leave the bundle. Safe to run
any number of times. Prints counts only.
"""

from argparse import ArgumentParser

from django.core.management.base import BaseCommand, CommandError
from sandcorp_kit.core import crypto as kit_crypto

from core.secret_backfill import Column, fill, kid_counts, kit_keys_error, real_columns, reseal


class Command(BaseCommand):
    help = (
        "저장된 비밀(서명 개인 키·TOTP·웹훅)의 봉인 상태 보기(status)·현재 키로 다시 봉인(reseal)"
    )

    def add_arguments(self, parser: ArgumentParser) -> None:
        actions = parser.add_subparsers(dest="action", required=True)
        actions.add_parser("status", help="읽기만 한다 — 채울 행·못 읽는 행·키별 행 수")
        actions.add_parser("reseal", help="봉인 안 된 행과 옛 키로 봉인된 행을 쓰기 키로 봉인한다")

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
        for column in real_columns():
            if options["action"] == "status":
                tally = fill(column, dry_run=True)
                self.stdout.write(tally.line(column.label, "to_fill"))
                self._kids(kid_counts(column))
            else:
                tally = fill(column)
                self.stdout.write(tally.line(column.label))
                bad += self._reseal(column)
            bad += tally.failed
        if bad:
            raise CommandError(f"읽지 못한 비밀이 {bad}건 있다", returncode=1)

    def _kids(self, counts: dict[str, int]) -> None:
        for kid, count in sorted(counts.items()):
            self.stdout.write(f"  키 {kid}: {count}")

    def _reseal(self, column: Column) -> int:
        tally = reseal(column)
        self.stdout.write(
            f"  쓰기 키로 다시 봉인: resealed={tally.filled} kept={tally.skipped} "
            f"failed={tally.failed}"
        )
        return tally.failed
