"""A client's 「사이트 리소스」 (`Client.site_resource`, #235, spec #233): the resource of the site
a client logs people into.

Only a client the administrator registered for people (confidential or public) is linked, to at
most one resource, never to the login info resource (`USERINFO_RESOURCE`), which many sites
share. The operator links them one by one (`manage.py clients site-resource`, or the admin);
nothing links by name or address. A client only the owner uses stays unlinked: once linked, it
opens together with its resource whenever that resource's 「일반 사용자 허용」 is raised. A linked
resource cannot be deleted (`PROTECT`).

No login reads the link yet. `services.members.client_accepts_members_by_resource` does, and only
`manage.py compare_member_rules` calls that.
"""

from typing import Final

from oauth.models import Client, Resource
from services import audit
from services.oidc import USERINFO_RESOURCE

# For the command help. The admin (`Client.site_resource` help text) and docs/operations.md say
# the same.
OWNER_ONLY_WARNING: Final = (
    "대표만 쓰는 클라이언트는 잇지 않는다. 이어 두면 그 리소스의 「일반 사용자 허용」을 올릴 때 "
    "함께 열린다(AI 앱과 사이트의 관리 화면이 한 리소스를 함께 쓰는 경우)."
)


class SiteResourceRefused(ValueError):
    pass


def takes_site_resource(client: Client) -> bool:
    """Whether `client` is one the operator may link: registered by the administrator for people
    (not a machine client, not DCR or CIMD)."""
    return client.registered_via == Client.Via.ADMIN and client.kind != Client.Kind.MACHINE


def linkable_resource(url: str) -> Resource:
    """The resource at `url`, if a client may be linked to it. Raises SiteResourceRefused."""
    resource = Resource.objects.filter(url=url).first()
    if resource is None:
        raise SiteResourceRefused(f"리소스가 없습니다: {url}")
    check_site_resource_url(resource.url)
    return resource


def check_site_resource_url(url: str) -> None:
    if url == USERINFO_RESOURCE:
        raise SiteResourceRefused(f"로그인 정보용 내부 리소스에는 잇지 못합니다: {url}")


def set_site_resource(
    client: Client, resource: Resource | None, *, actor: str, ip: str = ""
) -> None:
    """Link `client` to `resource`, or unlink it (`None`), with an audit record when that changes
    something. Raises SiteResourceRefused."""
    if resource is not None:
        if not takes_site_resource(client):
            raise SiteResourceRefused(
                f"관리자가 등록한 기밀·공개 클라이언트에만 잇습니다: {client.client_id}"
            )
        check_site_resource_url(resource.url)
    previous = client.site_resource
    if previous == resource:
        return
    Client.objects.filter(pk=client.pk).update(site_resource=resource)
    client.site_resource = resource
    record_site_resource_changed(client, previous, actor=actor, ip=ip)


def record_site_resource_changed(
    client: Client, previous: Resource | None, *, actor: str, ip: str = ""
) -> None:
    current = client.site_resource
    audit.record(
        audit.CLIENT_SITE_RESOURCE_CHANGED,
        actor=actor,
        client_id=client.client_id,
        ip=ip,
        detail={
            "client_id": client.client_id,
            "site_resource": None if current is None else current.url,
            "previous": None if previous is None else previous.url,
        },
    )
