from typing import Final

from django.core.management.base import BaseCommand, CommandError

from services.member_compare import Account, Difference, compare

ACCOUNT_LABELS: Final[dict[Account, str]] = {
    "owner": "대표",
    "owner_social": "대표(소셜 세션)",
    "member": "일반 사용자",
}
NO_RESOURCE: Final = "(리소스 없음)"


def _printable(value: str) -> str:
    """A client names itself (DCR, CIMD): no tab or newline of its may shape the output."""
    return "".join(char if char.isprintable() else " " for char in value)


def _consent(difference: Difference) -> str:
    if not difference.consented:
        return "동의 없음"
    # The owner's consent does not say which kind of session gave it.
    who = "일반 사용자" if difference.account == "member" else "대표"
    return f"{who}의 동의 있음"


class Command(BaseCommand):
    help = (
        "일반 사용자 허용의 옛 판정(클라이언트의 옛 표시)과 로그인이 쓰는 새 판정(리소스와 사이트 "
        "리소스, #233)을 지금 DB의 값으로 견주어 다른 줄만 낸다. 읽기만 한다. 옛 판정은 이전 "
        "릴리스로 되돌리면 다시 쓰인다. 줄: client_id, 이름, 리소스, 스코프, 계정 종류, "
        "옛 결과 → 새 결과, 살아 있는 "
        "동의(탭 구분). 스코프는 결과가 갈리는 종류마다 하나씩만 대표로 내고, 그 안의 더 작은 "
        "묶음이 같은 차이를 이미 보이면 뺀다. 견준 것이 없으면 실패한다."
    )

    def handle(self, *args: object, **options: object) -> None:
        found = compare()
        if not found.compared:
            raise CommandError("견준 것이 없습니다(활성 클라이언트·리소스를 확인)", returncode=1)
        for difference in found.differences:
            columns = [
                difference.client.client_id,
                difference.client.name,
                difference.resource_url or NO_RESOURCE,
                " ".join(difference.scopes),
                ACCOUNT_LABELS[difference.account],
                f"{difference.old} → {difference.new}",
                _consent(difference),
            ]
            self.stdout.write("\t".join(_printable(column) for column in columns))
        consented = sum(1 for difference in found.differences if difference.consented)
        self.stdout.write(
            f"견준 수: {found.compared}, 다른 수: {len(found.differences)}"
            f"(살아 있는 동의가 있는 것 {consented})\n"
            "사이트 리소스가 비어 있고 「일반 사용자 허용」이 켜진 클라이언트: "
            f"{found.unlinked_allows_members}"
        )
