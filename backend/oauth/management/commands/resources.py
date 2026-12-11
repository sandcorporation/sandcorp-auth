from argparse import ArgumentParser

from django.core.management.base import BaseCommand, CommandError

from oauth.models import Resource
from services.machine_clients import NoKeyForAlgorithm, UnknownAlgorithm, set_machine_token_alg
from services.signing import ALGORITHMS

ACTOR = "manage.py resources"


class Command(BaseCommand):
    help = "리소스 관리: machine-token-alg(기계 토큰 서명 알고리즘, #223), list."

    def add_arguments(self, parser: ArgumentParser) -> None:
        actions = parser.add_subparsers(dest="action", required=True)
        alg = actions.add_parser(
            "machine-token-alg",
            help="이 리소스에 묶인 기계 클라이언트의 액세스 토큰을 어느 알고리즘으로 서명할지",
        )
        alg.add_argument("--resource", required=True, help="리소스 URL(토큰 aud)")
        alg.add_argument("--alg", required=True, help=" | ".join(ALGORITHMS))
        actions.add_parser("list", help="리소스 목록과 기계 토큰 서명 알고리즘")

    def handle(self, *args: object, **options: object) -> None:
        if options["action"] == "machine-token-alg":
            url = str(options["resource"])
            resource = Resource.objects.filter(url=url).first()
            if resource is None:
                raise CommandError(f"리소스가 없습니다: {url}", returncode=1)
            try:
                set_machine_token_alg(resource, str(options["alg"]), actor=ACTOR)
            except (UnknownAlgorithm, NoKeyForAlgorithm) as error:
                raise CommandError(str(error), returncode=1) from None
            self.stdout.write(f"{url}의 기계 토큰 서명 알고리즘: {resource.machine_token_alg}")
        else:
            for resource in Resource.objects.order_by("url"):
                self.stdout.write(f"{resource.url}\t{resource.machine_token_alg}")
