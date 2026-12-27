from argparse import ArgumentParser

from django.core.management.base import BaseCommand, CommandError

from oauth.models import Resource
from services.machine_clients import NoKeyForAlgorithm, UnknownAlgorithm, set_machine_token_alg
from services.members import (
    LoginInfoResourceClosed,
    UnknownMemberAccess,
    set_resource_member_access,
)
from services.resources import ResourceRefused, create_resource
from services.signing import ALGORITHMS

ACTOR = "manage.py resources"


class Command(BaseCommand):
    help = (
        "리소스 관리: create(닫힌 리소스 더하기), "
        "machine-token-alg(기계 토큰 서명 알고리즘, #223), "
        "member-access(일반 사용자 허용, #231), list."
    )

    def add_arguments(self, parser: ArgumentParser) -> None:
        actions = parser.add_subparsers(dest="action", required=True)
        create = actions.add_parser(
            "create", help="리소스를 더한다. 일반 사용자 허용은 닫힘으로 시작한다"
        )
        create.add_argument("--name", required=True)
        create.add_argument("--url", required=True, help="리소스 URL(토큰 aud)")
        alg = actions.add_parser(
            "machine-token-alg",
            help="이 리소스에 묶인 기계 클라이언트의 액세스 토큰을 어느 알고리즘으로 서명할지",
        )
        alg.add_argument("--resource", required=True, help="리소스 URL(토큰 aud)")
        alg.add_argument("--alg", required=True, help=" | ".join(ALGORITHMS))
        access = actions.add_parser(
            "member-access",
            help="이 리소스에 누가 일반 사용자를 데려올 수 있는지(일반 사용자 허용)",
        )
        access.add_argument("--resource", required=True, help="리소스 URL(토큰 aud)")
        access.add_argument(
            "--access",
            required=True,
            help=(
                "closed=닫힘(기본) | "
                "our_sites=우리 사이트만(사이트 리소스를 이은, 관리자가 등록한 클라이언트에게만) | "
                "all_apps=모든 AI 앱까지(스스로 등록한 AI 앱도 연 스코프를 받음)"
            ),
        )
        actions.add_parser("list", help="리소스 목록, 기계 토큰 서명 알고리즘, 일반 사용자 허용")

    def handle(self, *args: object, **options: object) -> None:
        if options["action"] == "list":
            for resource in Resource.objects.order_by("url"):
                self.stdout.write(
                    f"{resource.url}\t{resource.machine_token_alg}\t{resource.member_access}"
                )
            return
        if options["action"] == "create":
            try:
                made = create_resource(str(options["name"]), str(options["url"]), actor=ACTOR)
            except ResourceRefused as error:
                raise CommandError(str(error), returncode=1) from None
            self.stdout.write(f"리소스를 만들었습니다: {made.url} (일반 사용자 허용: 닫힘)")
            return
        url = str(options["resource"])
        found = Resource.objects.filter(url=url).first()
        if found is None:
            raise CommandError(f"리소스가 없습니다: {url}", returncode=1)
        if options["action"] == "machine-token-alg":
            try:
                set_machine_token_alg(found, str(options["alg"]), actor=ACTOR)
            except (UnknownAlgorithm, NoKeyForAlgorithm) as error:
                raise CommandError(str(error), returncode=1) from None
            self.stdout.write(f"{url}의 기계 토큰 서명 알고리즘: {found.machine_token_alg}")
        else:
            try:
                set_resource_member_access(found, str(options["access"]), actor=ACTOR)
            except (UnknownMemberAccess, LoginInfoResourceClosed) as error:
                raise CommandError(str(error), returncode=1) from None
            self.stdout.write(f"{url}의 일반 사용자 허용: {found.member_access}")
