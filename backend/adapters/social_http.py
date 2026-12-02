"""HTTP to the social login providers (Google, Kakao, GitHub): the token endpoint, Google's JWKS,
Kakao's user API and GitHub's `/user`·`/user/emails`. The hosts are fixed provider hosts, not
caller-chosen URLs (unlike CIMD in `http.py`).

Services call `get_provider_http()`; tests install a fake with `set_provider_http()`
(tests/conftest.py `fake_providers`, autouse, so no test ever reaches a real provider; the real
adapter is exercised in tests/test_social_http_adapter.py on the kit's `FakeNetwork`).

The real client goes through sandcorp-kit's outbound gate (#166). Only the exact (origin,
method, path) triples in `provider_targets()` can be called; anything else is a FetchError
before a byte is sent. The services still hand over the secret the way they always did — the
`client_secret` form field and the `Authorization: Bearer` header — and this adapter pulls it
out and gives it to the kit as a credential bound to its one target (`FormField`,
`bearer_to`+`fetch(bearer=)`), so it can never reach another URL. A non-2xx answer comes back
as its status and body (providers explain errors in JSON); only a failure to get any answer
raises FetchError. Redirects are not followed.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final, Literal, Protocol
from urllib.parse import urlsplit

from sandcorp_kit.core.outbound import (
    FormField,
    Limits,
    Network,
    OutboundFailed,
    OutboundRefused,
    Reply,
    Target,
    configured,
    public,
)

from adapters.http import FetchedDocument, FetchError

USER_AGENT: Final = "sandcorp-auth"
# Not the kit's `Limits.API` (30 s total): gunicorn runs two sync workers with `--timeout 30`, so
# a provider that never answers would kill a worker and stall the service. 10 s, as before.
PROVIDER_LIMITS: Final = Limits(connect=3.0, total=10.0, max_bytes=1024 * 1024, redirects=0)
BEARER_PREFIX: Final = "Bearer "

Kind = Literal["token", "bearer", "public"]


@dataclass(frozen=True)
class ProviderTarget:
    """One provider call the app makes: `token` carries `client_secret` in the form, `bearer`
    carries a Bearer token, `public` carries nothing secret."""

    name: str
    method: str
    url: str
    kind: Kind


_TARGETS: Final = (
    ProviderTarget("google_token", "POST", "https://oauth2.googleapis.com/token", "token"),
    ProviderTarget("kakao_token", "POST", "https://kauth.kakao.com/oauth/token", "token"),
    ProviderTarget("github_token", "POST", "https://github.com/login/oauth/access_token", "token"),
    ProviderTarget("kakao_user", "GET", "https://kapi.kakao.com/v2/user/me", "bearer"),
    ProviderTarget("github_user", "GET", "https://api.github.com/user", "bearer"),
    ProviderTarget("github_emails", "GET", "https://api.github.com/user/emails", "bearer"),
    ProviderTarget("google_jwks", "GET", "https://www.googleapis.com/oauth2/v3/certs", "public"),
)


def provider_targets() -> tuple[ProviderTarget, ...]:
    return _TARGETS


def _find(method: str, url: str) -> ProviderTarget:
    parts = urlsplit(url)
    for target in _TARGETS:
        known = urlsplit(target.url)
        if (
            target.method == method
            and parts.scheme == known.scheme
            and parts.netloc == known.netloc
            and parts.path == known.path
        ):
            return target
    raise FetchError(
        f"not a known provider call: {method} {parts.scheme}://{parts.netloc}{parts.path}"
    )


class ProviderHttp(Protocol):
    def post_form(self, url: str, data: Mapping[str, str]) -> FetchedDocument:
        """POST `data` form-encoded to the https `url`."""
        ...

    def get(self, url: str, *, headers: Mapping[str, str]) -> FetchedDocument:
        """GET the https `url` with extra request `headers`."""
        ...


def _origin(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}", parts.path


class KitProviderHttp:
    def __init__(self, *, network: Network | None = None) -> None:
        self.network = network if network is not None else Network()

    @staticmethod
    def _convert(call: Callable[[], Reply]) -> FetchedDocument:
        try:
            reply = call()
        except OutboundFailed as error:
            raise FetchError(f"{error.stage}: {error.reason or 'failed'}") from error
        except OutboundRefused as error:
            raise FetchError(f"refused: {error.reason}") from error
        return FetchedDocument(reply.status, reply.headers, reply.body)

    def post_form(self, url: str, data: Mapping[str, str]) -> FetchedDocument:
        target = _find("POST", url)
        if target.kind != "token":
            raise FetchError(f"not a token endpoint: {target.name}")
        origin, path = _origin(url)
        fields = dict(data)  # the caller's mapping stays as it was
        secret = fields.pop("client_secret", None)
        credentials = (
            [FormField("client_secret", secret, to=Target(origin, "POST", path))]
            if secret is not None
            else []
        )
        transmitter = configured(
            target.name,
            origins=[origin],
            limits=PROVIDER_LIMITS,
            credentials=credentials,
            network=self.network,
        )
        return self._convert(
            lambda: transmitter.fetch(
                url,
                method="POST",
                form=fields,
                headers={"Accept": "application/json", "User-Agent": USER_AGENT},
            )
        )

    def get(self, url: str, *, headers: Mapping[str, str]) -> FetchedDocument:
        target = _find("GET", url)
        extra = dict(headers)
        authorization = next((k for k in extra if k.lower() == "authorization"), None)
        token: str | None = None
        if authorization is not None:
            value = extra.pop(authorization)
            if not value.startswith(BEARER_PREFIX) or not value[len(BEARER_PREFIX) :]:
                raise FetchError("only a Bearer authorization is sent to a provider")
            token = value[len(BEARER_PREFIX) :]
        if not any(k.lower() == "accept" for k in extra):
            extra["Accept"] = "application/json"
        if not any(k.lower() == "user-agent" for k in extra):
            extra["User-Agent"] = USER_AGENT
        if target.kind == "public":
            if token is not None:  # the kit's public transmitter refuses it; say why up front
                raise FetchError(f"{target.name} takes no credentials")
            transmitter = public(PROVIDER_LIMITS, network=self.network)
            return self._convert(lambda: transmitter.fetch(url, headers=extra))
        origin, path = _origin(url)
        transmitter = configured(
            target.name,
            origins=[origin],
            limits=PROVIDER_LIMITS,
            bearer_to=[Target(origin, "GET", path)],
            network=self.network,
        )
        return self._convert(lambda: transmitter.fetch(url, headers=extra, bearer=token))


_provider_http: ProviderHttp = KitProviderHttp()


def get_provider_http() -> ProviderHttp:
    return _provider_http


def set_provider_http(client: ProviderHttp) -> ProviderHttp:
    """Install `client` and return the previous one so callers can restore it."""
    global _provider_http
    previous, _provider_http = _provider_http, client
    return previous
