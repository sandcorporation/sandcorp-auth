"""What a site gets for a member who signed in without a `resource`: the access token, the ID
token and the userinfo answer (spec #233 row 9). Passes on both sides of the change of the
member decision, so the client here carries both the old mark and the link.
"""

import pytest
from django.contrib.auth.models import User
from django.test import Client

from oauth.models import Client as OAuthClient
from oauth.models import Resource, SigningKey
from services.confidential_clients import create_confidential_client
from services.oidc import USERINFO_RESOURCE
from tests.conftest import (
    MEMBER_EMAIL,
    MEMBER_NAME,
    exchange_code,
    obtain_authorization_code,
    refresh,
)
from tests.test_oidc import SITE, unverified, userinfo, verify_id_token

pytestmark = pytest.mark.django_db

ACCESS = {"iss", "sub", "aud", "client_id", "scope", "iat", "exp", "jti", "acct"}
ID_TOKEN = {
    "iss",
    "sub",
    "aud",
    "iat",
    "exp",
    "auth_time",
    "nonce",
    "acct",
    "email",
    "email_verified",
    "name",
}


def test_a_member_of_a_site_that_takes_members_gets_the_same_tokens(
    member_client: Client, member: User, signing_key: SigningKey
) -> None:
    shop = Resource.objects.create(
        name="Shop", url="https://shop.example.com/api", member_access="our_sites"
    )
    issued = create_confidential_client("Shop", ["https://shop.example.com/cb"], actor="test")
    app = issued.client
    OAuthClient.objects.filter(pk=app.pk).update(site_resource=shop, allows_members=True)
    code, verifier = obtain_authorization_code(
        member_client, app, resource=None, scope="openid profile email", nonce="n-1"
    )
    response = exchange_code(member_client, app, code, verifier, client_secret=issued.secret)
    assert response.status_code == 200, response.content
    tokens = response.json()
    assert set(tokens) == {
        "access_token",
        "token_type",
        "expires_in",
        "refresh_token",
        "id_token",
        "scope",
    }

    access = unverified(tokens["access_token"])
    assert set(access) == ACCESS
    assert (access["iss"], access["aud"], access["sub"]) == (
        SITE,
        USERINFO_RESOURCE,
        member.username,
    )
    assert (access["client_id"], access["scope"], access["acct"]) == (
        app.client_id,
        "email openid profile",
        "member",
    )

    id_token = verify_id_token(member_client, tokens["id_token"], app.client_id)
    assert set(id_token) == ID_TOKEN
    assert (id_token["sub"], id_token["acct"], id_token["nonce"]) == (
        member.username,
        "member",
        "n-1",
    )

    assert userinfo(member_client, tokens["access_token"]).json() == {
        "sub": member.username,
        "acct": "member",
        "email": MEMBER_EMAIL,
        "email_verified": True,
        "name": MEMBER_NAME,
    }

    again = refresh(member_client, app, tokens["refresh_token"], client_secret=issued.secret)
    assert again.status_code == 200, again.content
    assert set(unverified(again.json()["access_token"])) == ACCESS
    assert unverified(again.json()["access_token"])["aud"] == USERINFO_RESOURCE
