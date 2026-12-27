"""A client's 「사이트 리소스」 (`Client.site_resource`, #235, spec #233): the resource of the site
a client logs people into.

Only a client the administrator registered for people (confidential or public) is linked, to at
most one resource, never to the login info resource (`USERINFO_RESOURCE`), which many sites
share. Such a client is made with its link (`create_confidential_client`,
`create_public_client`, #244) and the link is only ever changed, never cleared; nothing links by
name or address. A client of a site only the owner uses is not linked to a
resource AI apps share — it would open to members when that resource does — but to a resource of
the site's own, left closed. A linked resource cannot be deleted (`PROTECT`).

An unlinked client takes no member (`services.members.client_accepts_members`). Only a row from
before #244 is unlinked: the admin does not keep such a client active.
"""

from typing import Final

from django.db.models import QuerySet

from oauth.models import Client, Resource
from services import audit
from services.oidc import USERINFO_RESOURCE

# For the command help. The admin (`Client.site_resource` help text) and docs/operations.md say
# the same.
OWNER_ONLY_WARNING: Final = (
    "대표만 쓰는 사이트의 클라이언트는 AI 앱과 함께 쓰는 리소스에 잇지 않는다. "
    "사이트용 리소스를 따로 만들어 닫힘으로 두고 거기에 잇는다. 함께 쓰는 리소스에 이으면 "
    "그 리소스를 일반 사용자에게 열 때 이 사이트의 로그인도 함께 열린다."
)


class SiteResourceRefused(ValueError):
    pass


def takes_site_resource(client: Client) -> bool:
    """Whether `client` is one the operator may link: registered by the administrator for people
    (not a machine client, not DCR or CIMD)."""
    return client.registered_via == Client.Via.ADMIN and client.kind != Client.Kind.MACHINE


def linkable_resources() -> QuerySet[Resource]:
    """The resources a client may be linked to, for the admin forms."""
    return Resource.objects.exclude(url=USERINFO_RESOURCE).order_by("url")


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


def set_site_resource(client: Client, resource: Resource, *, actor: str, ip: str = "") -> None:
    """Link `client` to `resource`, with an audit record when that changes something. Raises
    SiteResourceRefused."""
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
