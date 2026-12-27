from argparse import ArgumentParser
from typing import NoReturn

from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.db import transaction

from oauth.models import Client, Resource
from services.confidential_clients import (
    InvalidRedirectUri,
    create_confidential_client,
    rotate_client_secret,
)
from services.machine_clients import MachineClientError, create_machine_client
from services.members import ALLOWS_MEMBERS_NOTICE, set_allows_members
from services.post_logout_uris import set_post_logout_redirect_uris
from services.public_clients import create_public_client
from services.site_resources import (
    OWNER_ONLY_WARNING,
    SiteResourceRefused,
    linkable_resource,
    set_site_resource,
)
from services.webhooks import InvalidWebhookUrl, set_webhook

ACTOR = "manage.py clients"
CLIENT_ID_DASH_HINT = "`-`로 시작하는 client_id는 --client-id=<id> 꼴로 붙여 쓴다"
SITE_RESOURCE_HELP = (
    "사이트 리소스(이 클라이언트가 사람을 로그인시키는 사이트의 리소스 URL). "
    "그 리소스의 「일반 사용자 허용」이 「우리 사이트만」 이상일 때 일반 사용자를 받는다. "
    f"{OWNER_ONLY_WARNING}"
)


class _ActionParser(CommandParser):
    """Sub-command parser: when `--client-id` lost its value, say how to pass a `-…` id (#155)."""

    def error(self, message: str) -> NoReturn:
        if "--client-id" in message:
            message = f"{message} ({CLIENT_ID_DASH_HINT})"
        super().error(message)
        raise CommandError(message)  # stubs type CommandParser.error as returning; it never does


class Command(BaseCommand):
    help = (
        "OAuth 클라이언트 관리: create-confidential(사이트 관리 화면 로그인용 기밀 클라이언트), "
        "create-public(한 PC의 loopback에서 도는 프로그램용 공개 클라이언트, ADR 0007), "
        "create-machine(client_credentials로 토큰을 받는 기계 클라이언트), "
        "rotate-secret, members(옛 일반 사용자 허용, 로그인에 효과 없음), "
        "site-resource(사이트 리소스 잇기·풀기, #235), "
        "webhook(user.deleted 웹훅 주소·서명 비밀), "
        "logout-uris(앱에서 로그아웃한 뒤 돌아갈 주소), list. "
        "시크릿 원문은 발급할 때 한 번만 출력한다."
    )

    def add_arguments(self, parser: ArgumentParser) -> None:
        actions = parser.add_subparsers(dest="action", required=True, parser_class=_ActionParser)
        create = actions.add_parser("create-confidential", help="기밀 클라이언트를 만든다")
        create.add_argument("--name", required=True)
        create.add_argument(
            "--redirect-uri",
            dest="redirect_uris",
            action="append",
            required=True,
            help="https만, 정확 일치(끝 슬래시 포함). 여러 번 줄 수 있다",
        )
        create.add_argument(
            "--allow-members",
            action="store_true",
            help=f"옛 표시를 켠다. {ALLOWS_MEMBERS_NOTICE}",
        )
        create.add_argument("--site-resource", help=SITE_RESOURCE_HELP)
        public = actions.add_parser(
            "create-public",
            help="공개 클라이언트를 만든다(PC의 loopback에서 도는 프로그램, 시크릿 없음·PKCE)",
        )
        public.add_argument("--name", required=True)
        public.add_argument(
            "--redirect-uri",
            dest="redirect_uris",
            action="append",
            required=True,
            help="http://127.0.0.1:<포트>/… 또는 http://[::1]:<포트>/…만, "
            "포트까지 정확 일치. 여러 번 줄 수 있다",
        )
        public.add_argument(
            "--login-info",
            action="store_true",
            help="openid·profile·email 스코프를 준다(로그인할 때마다 동의 화면). 기본은 끔",
        )
        public.add_argument(
            "--allow-members",
            action="store_true",
            help=f"옛 표시를 켠다. {ALLOWS_MEMBERS_NOTICE}",
        )
        public.add_argument("--site-resource", help=SITE_RESOURCE_HELP)
        site = actions.add_parser(
            "site-resource",
            help="클라이언트를 사이트 리소스에 잇거나 푼다(#235)",
            description=f"{SITE_RESOURCE_HELP} 관리자가 등록한 기밀·공개 클라이언트에만 "
            "하나를 잇는다. 로그인 정보용 내부 리소스에는 잇지 못한다. 보기는 `clients list`.",
        )
        site.add_argument("--client-id", required=True)
        link = site.add_mutually_exclusive_group(required=True)
        link.add_argument("--resource", help="이을 리소스 URL(이미 이어져 있으면 바꾼다)")
        link.add_argument("--clear", action="store_true", help="이음을 푼다")
        machine = actions.add_parser(
            "create-machine",
            help="기계 클라이언트를 만든다(사람 없이 client_credentials로 토큰을 받는다)",
        )
        machine.add_argument("--name", required=True)
        machine.add_argument(
            "--resource", required=True, help="토큰의 aud가 될 등록된 리소스 URL 하나"
        )
        machine.add_argument(
            "--scope",
            dest="scopes",
            action="append",
            required=True,
            help="그 리소스의 스코프 이름. 여러 번 주거나 공백으로 나눠 줄 수 있다",
        )
        rotate = actions.add_parser(
            "rotate-secret",
            help="기밀·기계 클라이언트의 시크릿을 새로 발급한다(옛 것은 즉시 무효)",
        )
        rotate.add_argument("--client-id", required=True)
        members = actions.add_parser(
            "members",
            help="옛 일반 사용자 허용 표시를 켜거나 끈다(로그인에 효과 없음)",
            description=ALLOWS_MEMBERS_NOTICE,
        )
        members.add_argument("--client-id", required=True)
        switch = members.add_mutually_exclusive_group(required=True)
        switch.add_argument("--allow", dest="allow", action="store_true")
        switch.add_argument("--deny", dest="allow", action="store_false")
        webhook = actions.add_parser(
            "webhook", help="user.deleted 웹훅 주소를 정하고 서명 비밀을 발급한다(ADR 0004)"
        )
        webhook.add_argument("--client-id", required=True)
        target = webhook.add_mutually_exclusive_group()
        target.add_argument("--url", help="https 주소. 처음 정하면 서명 비밀도 발급한다")
        target.add_argument("--remove", action="store_true", help="웹훅을 끈다(주소·비밀 삭제)")
        webhook.add_argument(
            "--rotate-secret",
            action="store_true",
            help="서명 비밀을 새로 발급한다(옛 것은 즉시 무효)",
        )
        logout = actions.add_parser(
            "logout-uris",
            help="앱에서 로그아웃한 뒤 돌아갈 주소(post_logout_redirect_uri)를 정한다(#225)",
        )
        logout.add_argument("--client-id", required=True)
        logout.add_argument(
            "--uri",
            dest="uris",
            action="append",
            default=[],
            help="정확히 일치해야 한다(끝 슬래시 포함). 여러 번 줄 수 있고, 주면 전부 바뀐다",
        )
        logout.add_argument("--clear", action="store_true", help="돌아갈 주소를 모두 비운다")
        actions.add_parser("list", help="클라이언트 목록(시크릿 없음)")

    def handle(self, *args: object, **options: object) -> None:
        action = options["action"]
        if action == "create-confidential":
            uris = options["redirect_uris"]
            assert isinstance(uris, list)
            site = self._site_resource(options["site_resource"])
            try:
                with transaction.atomic():
                    issued = create_confidential_client(
                        str(options["name"]), [str(uri) for uri in uris], actor=ACTOR
                    )
                    if site is not None:
                        set_site_resource(issued.client, site, actor=ACTOR)
            except (InvalidRedirectUri, ValueError) as error:
                raise CommandError(str(error), returncode=1) from None
            if options["allow_members"]:
                set_allows_members(issued.client, True, actor=ACTOR)
                self.stdout.write(ALLOWS_MEMBERS_NOTICE)
            self._print_secret("기밀 클라이언트를 만들었습니다.", issued.client, issued.secret)
        elif action == "create-public":
            uris = options["redirect_uris"]
            assert isinstance(uris, list)
            site = self._site_resource(options["site_resource"])
            try:
                with transaction.atomic():
                    created = create_public_client(
                        str(options["name"]),
                        [str(uri) for uri in uris],
                        login_info=bool(options["login_info"]),
                        actor=ACTOR,
                    )
                    if site is not None:
                        set_site_resource(created, site, actor=ACTOR)
            except (InvalidRedirectUri, ValueError) as error:
                raise CommandError(str(error), returncode=1) from None
            if options["allow_members"]:
                set_allows_members(created, True, actor=ACTOR)
                self.stdout.write(ALLOWS_MEMBERS_NOTICE)
            self.stdout.write(
                "공개 클라이언트를 만들었습니다(시크릿 없음, PKCE S256, "
                "token_endpoint_auth_method=none).\n"
                f"name: {created.name}\n"
                f"client_id: {created.client_id}\n"
                f"redirect_uris: {' '.join(created.redirect_uris)}\n"
                f"login_info: {'on' if created.allows_login_info else 'off'}\n"
                f"allows_members: {'on' if created.allows_members else 'off'}"
                + ("" if site is None else f"\nsite_resource: {site.url}")
            )
        elif action == "create-machine":
            scopes = options["scopes"]
            assert isinstance(scopes, list)
            try:
                issued = create_machine_client(
                    str(options["name"]),
                    str(options["resource"]),
                    [name for value in scopes for name in str(value).split()],
                    actor=ACTOR,
                )
            except MachineClientError as error:
                raise CommandError(str(error), returncode=1) from None
            self._print_secret("기계 클라이언트를 만들었습니다.", issued.client, issued.secret)
        elif action == "rotate-secret":
            client_id = str(options["client_id"])
            client = (
                Client.objects.filter(
                    client_id=client_id,
                    kind__in=[Client.Kind.CONFIDENTIAL, Client.Kind.MACHINE],
                ).first()
                if client_id.isascii()
                else None
            )
            if client is None:
                raise CommandError(f"기밀·기계 클라이언트가 없습니다: {client_id}", returncode=1)
            secret = rotate_client_secret(client, actor=ACTOR)
            self._print_secret(
                "시크릿을 새로 발급했습니다. 옛 시크릿은 이제 통하지 않습니다.", client, secret
            )
        elif action == "members":
            client_id = str(options["client_id"])
            found = (
                Client.objects.filter(client_id=client_id).first() if client_id.isascii() else None
            )
            if found is None:
                raise CommandError(f"클라이언트가 없습니다: {client_id}", returncode=1)
            allowed = bool(options["allow"])
            set_allows_members(found, allowed, actor=ACTOR)
            state = "켰습니다" if allowed else "껐습니다"
            self.stdout.write(
                f"{found.name}({found.client_id})의 옛 일반 사용자 허용을 {state}.\n"
                f"{ALLOWS_MEMBERS_NOTICE}"
            )
        elif action == "site-resource":
            self._site_resource_link(options)
        elif action == "webhook":
            self._webhook(options)
        elif action == "logout-uris":
            self._logout_uris(options)
        else:
            clients = Client.objects.select_related("machine_resource", "site_resource")
            for client in clients.order_by("created_at"):
                state = "active" if client.active else "inactive"
                members = "members=on" if client.allows_members else "members=off"
                uris = " ".join(client.redirect_uris)
                if client.kind == Client.Kind.MACHINE and client.machine_resource is not None:
                    uris = (
                        f"resource={client.machine_resource.url} "
                        f"scope={' '.join(client.machine_scopes)}"
                    )
                self.stdout.write(
                    f"{client.client_id}\t{client.kind}\t{client.registered_via}\t{state}\t"
                    f"{client.name}\t{uris}\t{members}\twebhook={client.webhook_url or 'off'}"
                    + ("\tlogin_info=on" if client.allows_login_info else "")
                    + (
                        f"\tsite_resource={client.site_resource.url}"
                        if client.site_resource is not None
                        else ""
                    )
                    + (
                        f"\tlogout_uris={' '.join(client.post_logout_redirect_uris)}"
                        if client.post_logout_redirect_uris
                        else ""
                    )
                )

    def _site_resource(self, url: object) -> Resource | None:
        """The resource to link to, checked before anything is written; None without `url`."""
        if url is None:
            return None
        try:
            return linkable_resource(str(url))
        except SiteResourceRefused as error:
            raise CommandError(str(error), returncode=1) from None

    def _site_resource_link(self, options: dict[str, object]) -> None:
        client_id = str(options["client_id"])
        found = Client.objects.filter(client_id=client_id).first() if client_id.isascii() else None
        if found is None:
            raise CommandError(f"클라이언트가 없습니다: {client_id}", returncode=1)
        resource = None if options["clear"] else self._site_resource(options["resource"])
        try:
            set_site_resource(found, resource, actor=ACTOR)
        except SiteResourceRefused as error:
            raise CommandError(str(error), returncode=1) from None
        if resource is None:
            self.stdout.write(f"{found.name}({found.client_id})의 사이트 리소스를 비웠습니다.")
            return
        self.stdout.write(f"{found.name}({found.client_id})의 사이트 리소스: {resource.url}")

    def _logout_uris(self, options: dict[str, object]) -> None:
        client_id = str(options["client_id"])
        found = Client.objects.filter(client_id=client_id).first() if client_id.isascii() else None
        if found is None:
            raise CommandError(f"클라이언트가 없습니다: {client_id}", returncode=1)
        uris = options["uris"]
        assert isinstance(uris, list)
        if bool(options["clear"]) == bool(uris):
            raise CommandError("--uri(여러 번 가능)와 --clear 중 하나만 필요합니다.", returncode=1)
        try:
            saved = set_post_logout_redirect_uris(found, uris, actor=ACTOR)
        except InvalidRedirectUri as error:
            raise CommandError(str(error), returncode=1) from None
        if not saved:
            self.stdout.write(
                f"{found.name}({found.client_id})의 로그아웃 후 돌아갈 주소를 비웠습니다."
            )
            return
        self.stdout.write(
            f"{found.name}({found.client_id})의 로그아웃 후 돌아갈 주소: {' '.join(saved)}"
        )

    def _webhook(self, options: dict[str, object]) -> None:
        client_id = str(options["client_id"])
        found = Client.objects.filter(client_id=client_id).first() if client_id.isascii() else None
        if found is None:
            raise CommandError(f"클라이언트가 없습니다: {client_id}", returncode=1)
        url = "" if options["remove"] else options["url"]
        rotate = bool(options["rotate_secret"])
        if url is None and not rotate:
            raise CommandError(
                "--url, --remove, --rotate-secret 중 하나가 필요합니다.", returncode=1
            )
        if rotate and url is None and not found.webhook_url:
            raise CommandError("웹훅 주소가 없습니다. --url 로 먼저 정하세요.", returncode=1)
        try:
            secret = set_webhook(
                found, url=None if url is None else str(url), rotate_secret=rotate, actor=ACTOR
            )
        except InvalidWebhookUrl as error:
            raise CommandError(f"https 주소가 아닙니다: {error}", returncode=1) from None
        if not found.webhook_url:
            self.stdout.write(f"{found.name}({found.client_id})의 웹훅을 껐습니다.")
            return
        self.stdout.write(f"{found.name}({found.client_id})의 웹훅: {found.webhook_url}")
        if secret is not None:
            self.stdout.write(
                f"webhook_secret: {secret}\n"
                "서명 비밀은 지금 한 번만 보입니다. 사이트의 웹훅 검증 설정에 바로 넣으세요"
                "(docs/resource-server-token-validation.md 11절)."
            )

    def _print_secret(self, headline: str, client: Client, secret: str) -> None:
        if client.kind == Client.Kind.MACHINE and client.machine_resource is not None:
            bound = (
                f"resource: {client.machine_resource.url}\n"
                f"scope: {' '.join(client.machine_scopes)}\n"
                "grant_type: client_credentials (client_secret_basic 또는 client_secret_post)\n"
            )
        else:
            bound = (
                f"redirect_uris: {' '.join(client.redirect_uris)}\n"
                f"allows_members: {'on' if client.allows_members else 'off'}\n"
            )
            if client.site_resource is not None:
                bound += f"site_resource: {client.site_resource.url}\n"
        self.stdout.write(
            f"{headline}\n"
            f"name: {client.name}\n"
            f"client_id: {client.client_id}\n"
            f"client_secret: {secret}\n"
            f"{bound}"
            "시크릿은 지금 한 번만 보입니다(저장된 것은 해시뿐). 사이트 설정에 바로 넣으세요."
        )
