from argparse import ArgumentParser

from django.core.management.base import BaseCommand, CommandError

from services.signing import (
    ALGORITHMS,
    EDDSA,
    ActiveSigningKeyExists,
    create_signing_key,
    list_signing_keys,
    rotate_signing_key,
)


class Command(BaseCommand):
    help = "Manage token signing keys: create (first key of an algorithm), rotate, list."

    def add_arguments(self, parser: ArgumentParser) -> None:
        parser.add_argument("action", choices=["create", "rotate", "list"])
        parser.add_argument(
            "--algorithm",
            choices=ALGORITHMS,
            default=EDDSA,
            help="create·rotate: the key's algorithm (default EdDSA; RS256 for the machine "
            "tokens of a resource set with `resources machine-token-alg`)",
        )

    def handle(self, *args: object, **options: str) -> None:
        action = options["action"]
        algorithm = options["algorithm"]
        if action == "create":
            try:
                key = create_signing_key(algorithm)
            except ActiveSigningKeyExists:
                raise CommandError(
                    f"an active {algorithm} signing key already exists; "
                    f"use `signing_keys rotate --algorithm {algorithm}`",
                    returncode=1,
                ) from None
            self.stdout.write(f"created active key {key.kid} ({algorithm})")
        elif action == "rotate":
            key = rotate_signing_key(algorithm)
            self.stdout.write(f"rotated: new active key {key.kid} ({algorithm})")
        else:
            self._list()

    def _list(self) -> None:
        self.stdout.write(f"{'kid':<24} {'state':<8} {'created_at':<26} {'retired_at':<26} alg")
        for key in list_signing_keys():
            state = "active" if key.active else "retired"
            retired = key.retired_at.isoformat() if key.retired_at else "-"
            self.stdout.write(
                f"{key.kid:<24} {state:<8} {key.created_at.isoformat():<26} {retired:<26} "
                f"{key.algorithm}"
            )
