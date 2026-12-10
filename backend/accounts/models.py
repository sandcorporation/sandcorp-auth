from django.conf import settings
from django.db import models
from django.db.backends.base.base import BaseDatabaseWrapper

from core.sealed_field import SealedField


class VarBinaryField(models.BinaryField):  # type: ignore[type-arg]
    """Bytes in a `VARBINARY(max_length)` column: unlike `BinaryField`'s `longblob`, MySQL can
    index and enforce unique on it (a passkey's credential id, up to 1023 bytes)."""

    def db_type(self, connection: BaseDatabaseWrapper) -> str | None:
        return f"varbinary({self.max_length})"


class TotpDevice(models.Model):
    """The owner's TOTP authenticator. `confirmed_at` is null until a first code is accepted:
    until then the account is "before TOTP enrollment" and may only reach the setup screen."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="totp_device"
    )
    # The TOTP secret sealed with sandcorp-kit's `EncryptedField` (#171); see `oauth.SigningKey`.
    secret_sealed = SealedField(editable=False)
    created_at = models.DateTimeField()
    confirmed_at = models.DateTimeField(null=True, blank=True)
    # Time-step counter of the last accepted code; codes at or before it are refused (no replay).
    last_used_counter = models.BigIntegerField(null=True, blank=True)

    class Meta:
        verbose_name = "TOTP 장치"
        verbose_name_plural = "TOTP 장치"

    def __str__(self) -> str:
        state = "등록됨" if self.confirmed_at else "등록 전"
        return f"TOTP 장치({state})"


class Member(models.Model):
    """Marks a Django User as a Sandcorp member (ADR 0003): signs in with a social login only,
    `username` is its opaque `sub` (`m_` + ULID), no password, never staff. The owner has no
    Member row. `email_verified` speaks for `User.email` (empty when there is none)."""

    class Status(models.TextChoices):
        # Made by a first social login; becomes active once the terms are agreed to (#37).
        PENDING_TERMS = "pending_terms", "동의 대기"
        ACTIVE = "active", "활성"
        # Withdrawn (#39, ADR 0004): inactive at once, personal data purged 30 days later; the
        # row stays as the tombstone of its `sub`.
        WITHDRAWN = "withdrawn", "탈퇴"

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="member"
    )
    created_at = models.DateTimeField()
    email_verified = models.BooleanField(default=False)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING_TERMS)
    withdrawn_at = models.DateTimeField("탈퇴 시각", null=True, blank=True)
    # When `members purge` erased the email, name, identities and agreements (ADR 0004).
    purged_at = models.DateTimeField("개인정보 삭제 시각", null=True, blank=True)

    class Meta:
        verbose_name = "일반 사용자"
        verbose_name_plural = "일반 사용자"

    def __str__(self) -> str:
        return f"일반 사용자 {self.user_id}"


class ExternalIdentity(models.Model):
    """A social login account (Google, Kakao, GitHub) linked to a Sandcorp account. (provider,
    provider_sub) belongs to one account only; an account may have several identities. What
    the provider said at link time is kept as it said it; nothing is merged automatically."""

    class Provider(models.TextChoices):
        GOOGLE = "google", "Google"
        KAKAO = "kakao", "Kakao"
        GITHUB = "github", "GitHub"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="identities"
    )
    provider = models.CharField(max_length=16, choices=Provider.choices)
    provider_sub = models.CharField(max_length=255)
    email = models.EmailField(blank=True, default="")
    email_verified = models.BooleanField(default=False)
    display_name = models.CharField(max_length=150, blank=True, default="")
    linked_at = models.DateTimeField()

    class Meta:
        verbose_name = "외부 로그인"
        verbose_name_plural = "외부 로그인"
        constraints = [
            models.UniqueConstraint(
                fields=["provider", "provider_sub"], name="accounts_identity_provider_sub_uniq"
            )
        ]

    def __str__(self) -> str:
        return f"{self.get_provider_display()} {self.provider_sub}"


class TermsDocument(models.Model):
    """One version of a terms document a member must agree to (#37). The text lives in
    `sandcorporation/privacy-and-terms`; only its public URL is kept here. The current version
    of a kind is the latest whose effective date has come; registered versions are not edited
    (agreements point at them), a change is a new version."""

    class Kind(models.TextChoices):
        TERMS = "terms", "Sandcorp 계정 이용약관"
        PRIVACY = "privacy", "개인정보 수집·이용"

    kind = models.CharField("종류", max_length=16, choices=Kind.choices)
    version = models.CharField("버전", max_length=32)
    effective_date = models.DateField("시행일")
    url = models.URLField("주소", max_length=500)
    created_at = models.DateTimeField("등록 시각")

    class Meta:
        verbose_name = "약관 문서"
        verbose_name_plural = "약관 문서"
        constraints = [
            models.UniqueConstraint(fields=["kind", "version"], name="accounts_terms_version_uniq")
        ]

    def __str__(self) -> str:
        return f"{self.get_kind_display()} {self.version}"


class TermsAgreement(models.Model):
    """A member's agreement to one document version, with the age-14 confirmation given with
    it. Kept as given: a later version adds rows, it never changes these."""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="terms_agreements"
    )
    document = models.ForeignKey(TermsDocument, on_delete=models.PROTECT, related_name="agreements")
    agreed_at = models.DateTimeField("동의 시각")
    age_confirmed = models.BooleanField("만 14세 이상 확인")

    class Meta:
        verbose_name = "약관 동의"
        verbose_name_plural = "약관 동의"
        constraints = [
            models.UniqueConstraint(
                fields=["user", "document"], name="accounts_terms_agreement_uniq"
            )
        ]

    def __str__(self) -> str:
        return f"{self.user_id} → {self.document}"


class Passkey(models.Model):
    """A WebAuthn credential of an account (#210): the owner's or a member's. Only the public
    key is kept (COSE bytes, no secret, so not sealed). `user_handle` is random per account and
    shared by all its passkeys: the first one makes it, the next ones inherit it; it carries no
    id or email. The name is the account holder's own label (at most 50 characters)."""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="passkeys"
    )
    # The authenticator's credential id (at most 1023 bytes by the WebAuthn spec).
    credential_id = VarBinaryField(max_length=1023, unique=True)
    public_key = models.BinaryField()
    sign_count = models.PositiveIntegerField(default=0)
    user_handle = VarBinaryField(max_length=64)
    transports = models.JSONField(default=list, blank=True)
    backed_up = models.BooleanField(default=False)
    name = models.CharField("이름", max_length=50)
    created_at = models.DateTimeField("등록 시각")
    last_used_at = models.DateTimeField("마지막 사용", null=True, blank=True)

    class Meta:
        verbose_name = "패스키"
        verbose_name_plural = "패스키"

    def __str__(self) -> str:
        return f"패스키 {self.pk}"
