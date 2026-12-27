"""Which `scope` and `resource` a client may send to `/authorize`, as pure rules: the
authorization endpoint (`oauth.grants`) refuses the rest, and `manage.py compare_member_rules`
walks only what passes.
"""

from collections.abc import Iterable

from oauth.models import Client
from services.oidc import LOGIN_INFO_SCOPES, OPENID, USERINFO_RESOURCE


class ScopeRequestRefused(ValueError):
    """The message is the `error_description` of `invalid_scope`."""


def asked_resources(values: list[str], scopes: list[str]) -> list[str]:
    """The `resource` values of a request: without one, an OpenID Connect request (scope
    `openid`) asks for the internal login info resource."""
    if not values and OPENID in scopes:
        return [USERINFO_RESOURCE]
    return values


def check_scope_request(
    names: list[str], client: Client, resource_url: str, resource_scopes: Iterable[str]
) -> None:
    """`names` (sorted, distinct) asked by `client` for the resource at `resource_url`, whose
    scope names are `resource_scopes`: each belongs to the resource, or is a login info scope
    (`services.oidc`) asked for with `openid` by a confidential client or a public one the owner
    marked for login info (ADR 0007); besides those, at least one scope of the resource.
    Raises ScopeRequestRefused."""
    if not names:
        raise ScopeRequestRefused("'scope' is required.")
    login_info = LOGIN_INFO_SCOPES.intersection(names)
    if login_info:
        if OPENID not in login_info:
            raise ScopeRequestRefused("'profile' and 'email' need 'openid'.")
        if client.is_public and not client.public_login_info:
            raise ScopeRequestRefused("Login info scopes are for confidential clients only.")
    own = set(names) if resource_url == USERINFO_RESOURCE else set(names) - login_info
    if not own:
        raise ScopeRequestRefused(f"'scope' needs a scope of {resource_url}.")
    unknown = own - set(resource_scopes)
    if unknown:
        raise ScopeRequestRefused(f"Scopes not in {resource_url}: {sorted(unknown)}")
