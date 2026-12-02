"""The real provider HTTP adapter (`KitProviderHttp`) on the kit's outbound gate, run against the
kit's `FakeNetwork` (no real network). The autouse `fake_providers` fixture replaces the whole
adapter in every other test, so only these tests can catch a wrong credential hand-off: the
`client_secret` form field goes to the token endpoints only, and a Bearer token goes to the one
user endpoint it was made for."""

import json
from collections.abc import Mapping
from urllib.parse import parse_qs

import pytest
from sandcorp_kit.core.outbound import Limits
from sandcorp_kit.core.outbound.testing import FakeNetwork

from adapters.http import FetchError
from adapters.social_http import PROVIDER_LIMITS, KitProviderHttp, ProviderTarget, provider_targets
from services import social_providers as providers

DNS = {
    "oauth2.googleapis.com": ["142.250.0.1"],
    "www.googleapis.com": ["142.250.0.2"],
    "kauth.kakao.com": ["211.249.0.1"],
    "kapi.kakao.com": ["211.249.0.2"],
    "github.com": ["140.82.0.1"],
    "api.github.com": ["140.82.0.2"],
}
SECRET = "s3cret-value"


def make() -> tuple[FakeNetwork, KitProviderHttp]:
    net = FakeNetwork(DNS)
    return net, KitProviderHttp(network=net.network)


def sent(net: FakeNetwork, index: int = 0) -> Mapping[str, str]:
    return {name.lower(): value for name, value in net.calls[index].headers}


def test_kakao_bearer_forwarded_to_exact_target() -> None:
    net, http = make()
    net.reply(providers.KAKAO_USER_URL, json={"id": 7})

    fetched = http.get(providers.KAKAO_USER_URL, headers={"Authorization": "Bearer kakao-at"})

    assert json.loads(fetched.body) == {"id": 7}
    assert len(net.calls) == 1
    call = net.calls[0]
    assert (call.host, call.port, call.method, call.target) == (
        "kapi.kakao.com",
        443,
        "GET",
        "/v2/user/me",
    )
    assert sent(net)["authorization"] == "Bearer kakao-at"


def test_github_user_and_emails_authorization() -> None:
    net, http = make()
    net.reply(providers.GITHUB_USER_URL, json={"id": 1})
    net.reply(providers.GITHUB_EMAILS_URL, json=[])
    headers = {
        "Authorization": "Bearer gho_abc",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": providers.GITHUB_API_VERSION,
        "User-Agent": "sandcorp-auth",
    }

    http.get(providers.GITHUB_USER_URL, headers=headers)
    http.get(providers.GITHUB_EMAILS_URL, headers=headers)

    assert [call.target for call in net.calls] == ["/user", "/user/emails"]
    for index in (0, 1):
        got = sent(net, index)
        assert got["authorization"] == "Bearer gho_abc"
        assert got["user-agent"] == "sandcorp-auth"
        assert got["accept"] == "application/vnd.github+json"
        assert got["x-github-api-version"] == providers.GITHUB_API_VERSION
    assert headers["Authorization"] == "Bearer gho_abc"  # the caller's mapping is untouched


def test_client_secret_sent_only_to_token_endpoint() -> None:
    net, http = make()
    net.reply(providers.GOOGLE_TOKEN_URL, json={"access_token": "x"})
    net.reply(providers.KAKAO_TOKEN_URL, json={"access_token": "x"})
    net.reply(providers.GITHUB_TOKEN_URL, json={"access_token": "x"})
    form = {"grant_type": "authorization_code", "code": "c", "client_secret": SECRET}

    for url in (providers.GOOGLE_TOKEN_URL, providers.KAKAO_TOKEN_URL, providers.GITHUB_TOKEN_URL):
        http.post_form(url, form)

    assert form == {"grant_type": "authorization_code", "code": "c", "client_secret": SECRET}
    assert [call.method for call in net.calls] == ["POST"] * 3
    for call in net.calls:
        assert parse_qs(call.body.decode())["client_secret"] == [SECRET]
        assert parse_qs(call.body.decode())["code"] == ["c"]
        assert dict(call.headers)["Content-Type"].startswith("application/x-www-form-urlencoded")

    # Anywhere else the secret is not sent at all: the call is refused before any byte leaves.
    net.reply("https://kapi.kakao.com/v2/user/me", json={})
    net.reply("https://evil.example/token", json={})
    before = len(net.calls)
    for url in (
        "https://kapi.kakao.com/v2/user/me",
        "https://kauth.kakao.com/oauth/token/extra",
        "https://oauth2.googleapis.com/other",
        "https://evil.example/token",
        "http://oauth2.googleapis.com/token",
    ):
        with pytest.raises(FetchError):
            http.post_form(url, form)
    assert len(net.calls) == before
    assert all(SECRET not in call.body.decode() for call in net.calls[before:])


def test_unknown_target_refused() -> None:
    net, http = make()
    net.reply("https://evil.example/x", json={})
    net.reply("https://kapi.kakao.com/v2/other", json={})
    bearer = {"Authorization": "Bearer t"}

    for url in (
        "https://evil.example/x",
        "https://kapi.kakao.com/v2/other",  # right origin, path not in the table
        "http://kapi.kakao.com/v2/user/me",  # not https
        "https://kauth.kakao.com/oauth/token",  # a POST-only entry asked with GET
    ):
        with pytest.raises(FetchError):
            http.get(url, headers=bearer)

    assert net.calls == []
    assert net.resolved == []  # not even a DNS question for an unknown target


def test_provider_error_status_returned_as_document() -> None:
    net, http = make()
    net.reply(providers.GOOGLE_TOKEN_URL, status=400, json={"error": "invalid_grant"})
    net.reply(providers.KAKAO_USER_URL, status=401, json={"msg": "bad token", "code": -401})

    posted = http.post_form(providers.GOOGLE_TOKEN_URL, {"client_secret": SECRET, "code": "x"})
    got = http.get(providers.KAKAO_USER_URL, headers={"Authorization": "Bearer nope"})

    assert (posted.status, json.loads(posted.body)) == (400, {"error": "invalid_grant"})
    assert (got.status, json.loads(got.body)) == (401, {"msg": "bad token", "code": -401})


def test_provider_unreachable_maps_to_fetch_error() -> None:
    net, http = make()
    net.reply(providers.KAKAO_USER_URL, fail="connect")
    net.reply(providers.GOOGLE_TOKEN_URL, fail="body")
    net.reply(providers.GITHUB_USER_URL, body=b"x" * (1024 * 1024 + 1))

    with pytest.raises(FetchError):
        http.get(providers.KAKAO_USER_URL, headers={"Authorization": "Bearer t"})
    with pytest.raises(FetchError):
        http.post_form(providers.GOOGLE_TOKEN_URL, {"client_secret": SECRET})
    with pytest.raises(FetchError):
        http.get(providers.GITHUB_USER_URL, headers={"Authorization": "Bearer t"})

    unresolvable = KitProviderHttp(network=FakeNetwork({"kapi.kakao.com": None}).network)
    with pytest.raises(FetchError):
        unresolvable.get(providers.KAKAO_USER_URL, headers={"Authorization": "Bearer t"})


def test_google_jwks_uses_public_transmitter() -> None:
    net, http = make()
    net.reply(providers.GOOGLE_JWKS_URL, json={"keys": []})

    fetched = http.get(providers.GOOGLE_JWKS_URL, headers={})

    assert json.loads(fetched.body) == {"keys": []}
    assert "authorization" not in sent(net)
    # A public transmitter carries no credentials: a Bearer token is refused, nothing is sent.
    with pytest.raises(FetchError):
        http.get(providers.GOOGLE_JWKS_URL, headers={"Authorization": "Bearer t"})
    assert len(net.calls) == 1


def test_table_covers_exactly_the_urls_the_providers_call() -> None:
    table = {(t.method, t.url): t.kind for t in provider_targets()}
    assert table == {
        ("POST", providers.GOOGLE_TOKEN_URL): "token",
        ("POST", providers.KAKAO_TOKEN_URL): "token",
        ("POST", providers.GITHUB_TOKEN_URL): "token",
        ("GET", providers.KAKAO_USER_URL): "bearer",
        ("GET", providers.GITHUB_USER_URL): "bearer",
        ("GET", providers.GITHUB_EMAILS_URL): "bearer",
        ("GET", providers.GOOGLE_JWKS_URL): "public",
    }
    assert all(isinstance(t, ProviderTarget) for t in provider_targets())


def test_provider_calls_are_bounded_well_under_the_gunicorn_timeout() -> None:
    # gunicorn runs two sync workers with `--timeout 30`: a provider that never answers must
    # give up long before that, or the whole service stalls (the old limit was 10 s).
    net, http = make()
    net.reply(providers.GOOGLE_TOKEN_URL, json={})
    net.reply(providers.KAKAO_USER_URL, json={})
    net.reply(providers.GOOGLE_JWKS_URL, json={"keys": []})

    http.post_form(providers.GOOGLE_TOKEN_URL, {"client_secret": SECRET})
    http.get(providers.KAKAO_USER_URL, headers={"Authorization": "Bearer t"})
    http.get(providers.GOOGLE_JWKS_URL, headers={})

    assert len(net.calls) == 3
    for call in net.calls:  # the fake clock starts at 0, so the deadline is the total limit
        assert (call.connect_timeout, call.deadline, call.max_bytes) == (3.0, 10.0, 1024 * 1024)
    assert Limits(connect=3.0, total=10.0, max_bytes=1024 * 1024, redirects=0) == PROVIDER_LIMITS
