from datetime import datetime
from typing import Final

from authlib.oauth2.rfc6749 import AuthorizationCodeMixin, ClientMixin, TokenMixin
from django.conf import settings
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.auth.hashers import check_password
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import Case, Q, Value, When

from adapters.clock import get_clock
from core.sealed_field import SealedField
from services.redirect_uris import (
    ALLOWED_GRANT_TYPES,
    CLIENT_CREDENTIALS,
    loopback_redirect_uri,
    redirect_uri_matches,
)


def _live_marker(condition: Q) -> models.GeneratedField:
    """A stored column that is 1 while `condition` holds and NULL otherwise.

    MySQL has no partial (conditional) unique indexes, so "at most one row where `condition`"
    is a plain unique constraint over this column: NULLs never collide in a unique index.
    """
    return models.GeneratedField(
        expression=Case(When(condition, then=Value(1)), default=Value(None)),
        output_field=models.SmallIntegerField(null=True),
        db_persist=True,
    )


class SigningKey(models.Model):
    """A key that signs tokens (EdDSA = Ed25519, RS256 = RSA). The private half is stored sealed.

    One key per algorithm is active (it signs new tokens of that algorithm). Rotation retires the
    active key of the algorithm (`retired_at`); a retired key stays in the JWKS for
    ACCESS_TOKEN_LIFETIME afterwards. #223: RS256 is only for the machine tokens of a resource
    that asks for it (`Resource.machine_token_alg`).
    """

    class Algorithm(models.TextChoices):
        EDDSA = "EdDSA", "EdDSA"
        RS256 = "RS256", "RS256"

    kid = models.CharField(max_length=64, unique=True)
    # db_default: the release before this one keeps inserting keys without the column during a
    # roll-over.
    algorithm = models.CharField(
        max_length=16,
        choices=Algorithm.choices,
        default=Algorithm.EDDSA,
        db_default=Algorithm.EDDSA,
    )
    # EdDSA: base64url (no padding) of the raw 32-byte public key, the JWK `x` value.
    # RS256: base64url (no padding) of the modulus, the JWK `n` value (`e` is always 65537).
    public_key = models.CharField(max_length=1024)
    # EdDSA: the raw 32-byte private key. RS256: the PKCS#8 DER of the private key. Base64 and
    # sealed with sandcorp-kit's `EncryptedField` (#171, #186). A `SealedField`: loading a row
    # does not open it (`services.crypto.open_sealed`).
    private_key_sealed = SealedField(editable=False)
    created_at = models.DateTimeField()
    active = models.BooleanField(default=False)
    retired_at = models.DateTimeField(null=True, blank=True)
    # 1 for the active EdDSA key, 2 for the active RS256 key, NULL for the retired: a plain
    # unique constraint over it lets one key per algorithm be active (MySQL has no partial index).
    active_marker = models.GeneratedField(
        expression=Case(
            When(Q(active=True, algorithm="EdDSA"), then=Value(1)),
            When(Q(active=True, algorithm="RS256"), then=Value(2)),
            default=Value(None),
        ),
        output_field=models.SmallIntegerField(null=True),
        db_persist=True,
    )

    class Meta:
        verbose_name = "서명 키"
        verbose_name_plural = "서명 키"
        constraints = [
            models.UniqueConstraint(fields=["active_marker"], name="oauth_signingkey_single_active")
        ]

    def __str__(self) -> str:
        return self.kid


class Resource(models.Model):
    """A site protected by tokens. `url` is the token audience (`aud`) and `resource` value."""

    class MemberAccess(models.TextChoices):
        CLOSED = "closed", "닫힘"
        OUR_SITES = "our_sites", "우리 사이트만"
        ALL_APPS = "all_apps", "모든 AI 앱까지"

    name = models.CharField(max_length=100)
    url = models.URLField(unique=True)
    # How the access tokens of machine clients bound to this resource are signed (#223): EdDSA,
    # or RS256 for a caller that takes no EdDSA. Set with `manage.py resources machine-token-alg`.
    machine_token_alg = models.CharField(
        "기계 토큰 서명 알고리즘",
        max_length=16,
        choices=SigningKey.Algorithm.choices,
        default=SigningKey.Algorithm.EDDSA,
        db_default=SigningKey.Algorithm.EDDSA,
    )
    # Who may connect for members (#231, spec #230). Set with `manage.py resources member-access`
    # or in the admin; both refuse to open the login info resource. db_default: the release before
    # this one keeps creating resources without the column.
    member_access = models.CharField(
        "일반 사용자 허용",
        max_length=16,
        choices=MemberAccess.choices,
        default=MemberAccess.CLOSED,
        db_default=MemberAccess.CLOSED,
        help_text=(
            "닫힘: 일반 사용자에게 열지 않습니다. "
            "우리 사이트만: 관리자가 등록한 클라이언트에게만 엽니다. "
            "모든 AI 앱까지: 스스로 등록한 AI 앱도 연 스코프를 받습니다. "
            "관리자가 등록한 클라이언트는 사이트 리소스가 이어져 있고 그 값이 「우리 사이트만」 "
            "이상이어야 일반 사용자를 받으며, 다른 리소스를 요청하면 그 리소스의 값도 같아야 "
            "합니다. 값을 내리면 다음 갱신부터 끊깁니다."
        ),
    )

    class Meta:
        verbose_name = "리소스"
        verbose_name_plural = "리소스"

    def __str__(self) -> str:
        return f"{self.name} ({self.url})"


# Scope names a member may never hold, whatever the resource says (ADR 0003).
NEVER_MEMBER_SCOPES: Final = ("admin", "editor")


class Scope(models.Model):
    """A permission inside one resource. `description` is what the owner reads on consent.

    `members_allowed` (#47): a member (ADR 0003) may hold this scope of this resource. What the
    member may actually do with it is the resource's call; auth only knows it may be signed.
    `admin` and `editor` can never be marked (`NEVER_MEMBER_SCOPES`: `clean` and a check
    constraint)."""

    resource = models.ForeignKey(Resource, on_delete=models.CASCADE, related_name="scopes")
    name = models.CharField(max_length=64)
    description = models.CharField(max_length=200)
    members_allowed = models.BooleanField("일반 사용자 허용", default=False)

    class Meta:
        verbose_name = "스코프"
        verbose_name_plural = "스코프"
        constraints = [
            models.UniqueConstraint(fields=["resource", "name"], name="oauth_scope_unique_name"),
            models.CheckConstraint(
                condition=~Q(members_allowed=True, name__in=NEVER_MEMBER_SCOPES),
                name="oauth_scope_never_member_admin_editor",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.resource.url} {self.name}"

    def clean(self) -> None:
        super().clean()
        if self.members_allowed and self.name in NEVER_MEMBER_SCOPES:
            raise ValidationError(
                {"members_allowed": f"'{self.name}' 스코프는 일반 사용자에게 줄 수 없습니다."}
            )


class Client(ClientMixin, models.Model):  # type: ignore[misc]  # authlib has no type stubs
    """A program that receives tokens on the owner's behalf.

    Registered through a Client ID Metadata Document (CIMD: `client_id` is the document URL and
    this row is the cache of that document), Dynamic Client Registration, or admin. Registration
    alone grants nothing: every token goes through the owner's consent.
    """

    class Kind(models.TextChoices):
        PUBLIC = "public", "공개"
        CONFIDENTIAL = "confidential", "기밀"
        MACHINE = "machine", "기계"

    class Via(models.TextChoices):
        CIMD = "cimd", "CIMD"
        DCR = "dcr", "DCR"
        ADMIN = "admin", "admin"

    # ascii_bin: compared byte for byte (case-sensitive), and 2048 ASCII bytes fit MySQL's
    # 3072-byte unique index limit (utf8mb4 would need 8192). Non-ASCII ids never reach the DB
    # (services.clients.find_client).
    client_id = models.CharField(max_length=2048, unique=True, db_collation="ascii_bin")
    name = models.CharField(max_length=200)
    redirect_uris = models.JSONField(default=list)
    # Where the end-session endpoint may send the browser back (#225, OIDC RP-Initiated Logout):
    # exact strings only, set by `manage.py clients logout-uris` or the admin. `db_default`: a
    # container of the previous release inserts clients without this column during a deploy.
    post_logout_redirect_uris = models.JSONField(
        "로그아웃 후 돌아갈 URI", default=list, db_default=[], blank=True
    )
    kind = models.CharField(max_length=16, choices=Kind.choices, default=Kind.PUBLIC)
    # Django password hash of the client secret (confidential clients only).
    secret_hash = models.CharField(max_length=256, blank=True, default="")
    registered_via = models.CharField(max_length=8, choices=Via.choices)
    created_at = models.DateTimeField()
    active = models.BooleanField(default=True)
    # The old "allows members" mark (ADR 0003). No login reads it since #236 (spec #233): only
    # `manage.py compare_member_rules` does, and the previous release, which is why the value and
    # the ways to set it stay until deploy C.
    allows_members = models.BooleanField(
        "옛 일반 사용자 허용(효과 없음)",
        default=False,
        # db_default: the release that drops the field from the model inserts without it (#233).
        db_default=False,
        help_text="로그인에 효과가 없습니다. 일반 사용자를 받으려면 「사이트 리소스」에 잇고 "
        "그 리소스의 「일반 사용자 허용」을 정하세요.",
    )
    # 「사이트 리소스」 (#235, spec #233): the resource of the site this client logs people into.
    # Only for a client the administrator made for people (`services.site_resources`). Without
    # it such a client takes no member (`services.members.client_accepts_members`). Nullable:
    # the release before the column inserts clients without it.
    site_resource = models.ForeignKey(
        Resource,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="site_clients",
        verbose_name="사이트 리소스",
        help_text=(
            "이 클라이언트가 사람을 로그인시키는 사이트의 리소스. "
            "대표만 쓰는 사이트의 클라이언트는 AI 앱과 함께 쓰는 리소스에 잇지 않는다. "
            "사이트용 리소스를 따로 만들어 닫힘으로 두고 거기에 잇는다"
            "(함께 쓰는 리소스에 이으면 그 리소스를 일반 사용자에게 열 때 "
            "이 사이트의 로그인도 함께 열린다). "
            "비워 두면 일반 사용자를 받지 않는다."
        ),
    )
    # "패스키로 step-up 대신" (#212, spec #210): the owner's passkey session stands in for
    # password + TOTP at this app's `/authorize`. Off: the owner types password + TOTP again.
    passkey_step_up = models.BooleanField(
        "패스키로 step-up 대신",
        default=True,
        help_text="켜면 패스키로 들어온 대표에게 비밀번호+OTP를 다시 묻지 않는다. "
        "끄면 이 앱에서는 패스키로 들어와도 비밀번호+OTP를 다시 묻는다.",
    )
    # user.deleted webhook (#39, ADR 0004): where to POST it, and the HMAC secret sealed
    # in `webhook_secret_sealed` (HMAC needs the secret itself, so it is not hashed).
    webhook_url = models.URLField(
        "웹훅 URL",
        max_length=500,
        blank=True,
        default="",
        help_text="탈퇴한 사용자를 알리는 user.deleted 웹훅을 받을 https 주소. "
        "비우면 보내지 않는다.",
    )
    webhook_secret_sealed = SealedField(null=True, blank=True, editable=False)  # type: ignore[misc]
    # "Login info" (#102, ADR 0007): a public client the owner registered (`manage.py clients
    # create-public --login-info`) for a program on one PC that listens on loopback. Only then
    # may a public client ask for openid/profile/email; its redirect URIs match exactly (port
    # included) and every /authorize shows the consent screen. Never set by DCR/CIMD.
    allows_login_info = models.BooleanField(
        "로그인 정보 허용",
        default=False,
        help_text="관리자가 만든 공개(loopback) 클라이언트만. 켜져 있으면 openid·profile·email "
        "스코프를 받는다. 만들 때만 정한다.",
    )
    # Machine clients (#76): the one resource (`aud`) and the scope names of it that a
    # client_credentials token carries. Set by `manage.py clients create-machine` only.
    machine_resource = models.ForeignKey(
        Resource,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="machine_clients",
    )
    machine_scopes = models.JSONField(default=list, blank=True)
    # CIMD cache: when the document was fetched, until when it may be used without refetching,
    # and the document itself. Empty for DCR/admin clients.
    metadata_fetched_at = models.DateTimeField(null=True, blank=True)
    metadata_expires_at = models.DateTimeField(null=True, blank=True)
    metadata_document = models.JSONField(null=True, blank=True)

    class Meta:
        verbose_name = "클라이언트"
        verbose_name_plural = "클라이언트"
        constraints = [
            # Login info for a public client only when the owner registered it (ADR 0007).
            models.CheckConstraint(
                condition=Q(allows_login_info=False) | Q(kind="public", registered_via="admin"),
                name="oauth_client_login_info_admin_public_only",
            ),
            # A site resource only on a client the owner registered for people (#235).
            models.CheckConstraint(
                condition=Q(site_resource__isnull=True)
                | Q(registered_via="admin", kind__in=["confidential", "public"]),
                name="oauth_client_site_resource_admin_only",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.name} ({self.client_id})"

    @property
    def is_public(self) -> bool:
        return self.kind == self.Kind.PUBLIC

    @property
    def public_login_info(self) -> bool:
        """A public client that may ask for login info scopes (ADR 0007): registered by the
        owner with the mark on. The CheckConstraint keeps DCR/CIMD rows out; this checks again."""
        return self.is_public and self.registered_via == self.Via.ADMIN and self.allows_login_info

    def asks_consent_every_time(self, redirect_uri: str) -> bool:
        """Whether /authorize shows the consent screen for a code going to `redirect_uri` even
        when a live consent covers the scopes (RFC 8252 §8.6): a login info public client
        always (ADR 0007), a self-registered one (DCR, CIMD) when the address is loopback."""
        if self.public_login_info:
            return True
        self_registered = self.registered_via in (self.Via.DCR, self.Via.CIMD)
        return self.is_public and self_registered and loopback_redirect_uri(redirect_uri)

    # authlib ClientMixin

    def get_client_id(self) -> str:
        return self.client_id

    def get_default_redirect_uri(self) -> str | None:
        uris: list[str] = self.redirect_uris
        return uris[0] if len(uris) == 1 else None

    def get_allowed_scope(self, scope: str | None) -> str:
        """Clients are not limited to a scope set: the requested `resource` decides which scope
        names exist (checked by the authorization endpoint) and the owner's consent grants them."""
        return " ".join(sorted(set((scope or "").split())))

    def check_redirect_uri(self, redirect_uri: str) -> bool:
        """authlib asks this at /authorize; loopback ports are free (`redirect_uri_matches`),
        except for a login info client (ADR 0007): exact match, port included."""
        uris: list[str] = self.redirect_uris
        if self.public_login_info:
            return redirect_uri in uris
        return any(redirect_uri_matches(redirect_uri, uri) for uri in uris)

    def check_client_secret(self, client_secret: str) -> bool:
        if self.is_public or not self.secret_hash:
            return False
        return check_password(client_secret, self.secret_hash)

    def check_endpoint_auth_method(self, method: str, endpoint: str) -> bool:
        if self.is_public:
            return method == "none"
        return method in ("client_secret_basic", "client_secret_post")

    def check_response_type(self, response_type: str) -> bool:
        # A machine client acts for itself: it never sends anyone to /authorize.
        return response_type == "code" and self.kind != self.Kind.MACHINE

    def check_grant_type(self, grant_type: str) -> bool:
        """client_credentials for machine clients only, and nothing else for them (#76)."""
        if self.kind == self.Kind.MACHINE:
            return grant_type == CLIENT_CREDENTIALS
        return grant_type in ALLOWED_GRANT_TYPES


class Consent(models.Model):
    """The owner's permission for one client to act on one resource with a set of scopes.

    Alive while `revoked_at` is null; one live consent per (owner, client, resource). A request
    whose scopes are all in the live consent is answered without asking again.
    """

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    client = models.ForeignKey(Client, on_delete=models.CASCADE, related_name="consents")
    resource = models.ForeignKey(Resource, on_delete=models.CASCADE, related_name="consents")
    # Sorted scope names: `resource`'s scopes, plus login info scopes (openid, profile, email;
    # services.oidc) when they were asked for together with a resource.
    scopes = models.JSONField(default=list)
    granted_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)
    live_marker = _live_marker(Q(revoked_at__isnull=True))

    class Meta:
        verbose_name = "동의"
        verbose_name_plural = "동의"
        constraints = [
            models.UniqueConstraint(
                fields=["user", "client", "resource", "live_marker"],
                name="oauth_consent_single_live",
            )
        ]

    def __str__(self) -> str:
        return f"{self.client.name} → {self.resource.name} [{' '.join(self.scopes)}]"

    def covers(self, scopes: list[str]) -> bool:
        return set(scopes) <= set(self.scopes)


class AuthorizationCode(AuthorizationCodeMixin, models.Model):  # type: ignore[misc]  # no stubs
    """A one-time code the client exchanges for tokens. Only the SHA-256 of the code is stored.

    Bound to the client, redirect URI, PKCE challenge, resource, scopes and the consent that
    allowed it. Lives `AUTHORIZATION_CODE_LIFETIME`; `used_at` is set when it is exchanged.
    """

    code_hash = models.CharField(max_length=64, unique=True)
    client = models.ForeignKey(Client, on_delete=models.CASCADE, related_name="+")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    consent = models.ForeignKey(Consent, on_delete=models.CASCADE, related_name="codes")
    resource = models.ForeignKey(Resource, on_delete=models.CASCADE, related_name="+")
    redirect_uri = models.CharField(max_length=2048)
    scope = models.CharField(max_length=1000)
    code_challenge = models.CharField(max_length=128)
    code_challenge_method = models.CharField(max_length=8)
    # OpenID Connect `nonce` from the authorization request, copied into the ID token.
    nonce = models.CharField(max_length=255, blank=True, default="")
    # When the owner last logged in (password + TOTP) before the code was issued.
    auth_time = models.DateTimeField()
    # Issued to the owner in a session signed in with a social login, without a recent
    # password + TOTP (#100): only member-level grants, and its tokens carry `amr: ["fed"]`.
    via_social = models.BooleanField(default=False)
    # Issued in a session signed in with a passkey (#212): its tokens carry `amr: ["pop"]`, and
    # `/token` asks again that the client's `passkey_step_up` is still on (the owner).
    via_passkey = models.BooleanField(default=False)
    created_at = models.DateTimeField()

    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "인가 코드"
        verbose_name_plural = "인가 코드"

    def __str__(self) -> str:
        return f"{self.client.name} {self.created_at:%Y-%m-%d %H:%M:%S}"

    @property
    def expires_at(self) -> datetime:
        lifetime = settings.AUTHORIZATION_CODE_LIFETIME
        expires: datetime = self.created_at + lifetime
        return expires

    def is_expired(self) -> bool:
        return get_clock().now() >= self.expires_at

    # authlib AuthorizationCodeMixin

    def get_redirect_uri(self) -> str:
        return self.redirect_uri

    def get_scope(self) -> str:
        return self.scope

    def get_auth_time(self) -> int:
        return int(self.auth_time.timestamp())

    def get_nonce(self) -> str | None:
        return self.nonce or None


class RefreshTokenFamily(models.Model):
    """The refresh tokens that descend from one consent. One live family per consent: the
    first code exchange of a consent opens it, later exchanges add tokens to it. Revoking the
    family (code reuse, refresh token reuse, consent revocation) kills every token in it."""

    consent = models.ForeignKey(Consent, on_delete=models.CASCADE, related_name="families")
    client = models.ForeignKey(Client, on_delete=models.CASCADE, related_name="+")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    resource = models.ForeignKey(Resource, on_delete=models.CASCADE, related_name="+")
    created_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_reason = models.CharField(max_length=40, blank=True)
    live_marker = _live_marker(Q(revoked_at__isnull=True))

    class Meta:
        verbose_name = "리프레시 토큰 패밀리"
        verbose_name_plural = "리프레시 토큰 패밀리"
        constraints = [
            models.UniqueConstraint(
                fields=["consent", "live_marker"], name="oauth_refresh_family_single_live"
            )
        ]

    def __str__(self) -> str:
        return f"{self.client.name} → {self.resource.name} {self.created_at:%Y-%m-%d %H:%M:%S}"


class RefreshToken(TokenMixin, models.Model):  # type: ignore[misc]  # authlib has no type stubs
    """One refresh token (opaque; only its SHA-256 is stored). Lives `REFRESH_TOKEN_LIFETIME`.
    Dead once revoked, replaced (`replaced_by`, set by rotation) or its family is revoked."""

    family = models.ForeignKey(RefreshTokenFamily, on_delete=models.CASCADE, related_name="tokens")
    token_hash = models.CharField(max_length=64, unique=True)
    scope = models.CharField(max_length=1000)
    # jti of the access token issued together with this refresh token.
    jti = models.CharField(max_length=64, blank=True)
    # The owner's login time behind the code this token descends from (the ID token's
    # `auth_time` on refresh). Null for tokens issued before OpenID Connect was added.
    auth_time = models.DateTimeField(null=True, blank=True)
    # Descends from a `via_social` code (#100); every successor keeps it.
    via_social = models.BooleanField(default=False)
    # Descends from a `via_passkey` code (#212); every successor keeps it.
    via_passkey = models.BooleanField(default=False)
    issued_at = models.DateTimeField()
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)
    replaced_by = models.OneToOneField(
        "self", on_delete=models.SET_NULL, null=True, blank=True, related_name="replaces"
    )

    class Meta:
        verbose_name = "리프레시 토큰"
        verbose_name_plural = "리프레시 토큰"

    def __str__(self) -> str:
        return f"{self.family} {self.issued_at:%Y-%m-%d %H:%M:%S}"

    # authlib TokenMixin (times from get_clock(), not time.time())

    def check_client(self, client: Client) -> bool:
        return bool(self.family.client_id == client.pk)

    def get_scope(self) -> str:
        return self.scope

    def get_expires_in(self) -> int:
        return int((self.expires_at - self.issued_at).total_seconds())

    def is_expired(self) -> bool:
        return get_clock().now() >= self.expires_at

    def is_revoked(self) -> bool:
        return (
            self.revoked_at is not None
            or self.replaced_by_id is not None
            or self.family.revoked_at is not None
        )

    def get_user(self) -> AbstractBaseUser:
        user: AbstractBaseUser = self.family.user
        return user

    def get_client(self) -> Client:
        return self.family.client


class WebhookDelivery(models.Model):
    """One webhook event for one client, waiting to be sent or sent (#39, ADR 0004).

    `body` is the exact JSON that is signed and sent on every attempt (same `event_id`, so the
    receiver can drop a repeat). `webhooks deliver` sends the rows whose `next_attempt_at` has
    come; a 2xx answer sets `delivered_at`, a failure schedules the next attempt, and after the
    last one `gave_up_at` is set.
    """

    event_id = models.CharField(max_length=26, unique=True, db_collation="ascii_bin")
    client = models.ForeignKey(Client, on_delete=models.CASCADE, related_name="webhook_deliveries")
    event_type = models.CharField(max_length=32)
    body = models.TextField()
    created_at = models.DateTimeField()
    attempts = models.PositiveIntegerField(default=0)
    next_attempt_at = models.DateTimeField(null=True, blank=True, db_index=True)
    last_attempt_at = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=200, blank=True, default="")
    delivered_at = models.DateTimeField(null=True, blank=True)
    gave_up_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "웹훅 전송"
        verbose_name_plural = "웹훅 전송"

    def __str__(self) -> str:
        return f"{self.event_type} {self.event_id} → {self.client_id}"
