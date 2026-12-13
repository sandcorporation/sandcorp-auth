# 0008. 앱에서 로그아웃하면 인증 서버 세션도 끝낸다 — OIDC RP-Initiated Logout 1.0

- 상태: 채택 (#225). ADR 0001의 「로그아웃 전파는 범위 밖」 중 인증 서버 세션을 끝내는 부분을 바꾼다.

## 배경

앱에서 로그아웃해도 인증 서버의 브라우저 세션이 남아, 같은 브라우저로 다시 로그인하면 묻지 않고 같은 사람으로 들어갔다. 공용 브라우저·계정 바꾸기에서 앞사람의 세션이 이어진다.

## 결정

1. `end_session_endpoint`(`/end-session`)를 더하고 discovery에 싣는다. GET·POST 둘 다 받는다. 받는 값은 `id_token_hint`, `client_id`, `post_logout_redirect_uri`, `state`다.
2. `prompt=login`은 쓰지 않는다. 그것은 앱이 보낼 때만 듣고, 다른 앱으로 들어오는 길에는 앞사람 세션이 그대로 남는다.
3. 끝나는 것은 **인증 서버의 브라우저 세션뿐**이다(로그인 중간 상태 값 포함). 동의·refresh 토큰·다른 앱의 세션은 건드리지 않는다. 앞/뒤 채널 로그아웃과 `prompt` 지원은 범위 밖이다.
4. 힌트가 맞으면(우리 키로 서명, 발급자·알고리즘 맞음, `aud`가 단일 클라이언트, `scope` 없음 — 액세스 토큰은 힌트가 아니다) 그 `sub`가 지금 세션의 사람과 같을 때만 묻지 않고 끝낸다. 봐주는 것은 **기한뿐**이다. JWKS에서 빠진 키의 토큰은 못 믿을 힌트다. 못 믿을 힌트·힌트 없음·다른 사람의 힌트는 힌트가 없는 것과 같다: 확인 화면을 보이고 CSRF로 지킨 POST로만 끝낸다. `client_id`와 힌트의 `aud`가 다르면 힌트도 돌아갈 주소도 쓰지 않는다.
5. 세션 쿠키가 SameSite=Lax라 다른 사이트에서 온 POST에는 실리지 않는다. 앱의 POST는 같은 값으로 303 GET으로 돌려 세션이 있는 브라우저가 같은 결과를 얻게 한다. 확인 화면의 POST(`confirm` 칸)만 CSRF로 지키고, 거기서도 `client_id`·돌아갈 주소를 처음부터 다시 검증한다(숨은 칸을 믿지 않는다).
6. `post_logout_redirect_uri`는 그 클라이언트에 미리 등록한 값과 글자 그대로 같을 때만 쓰고 `state`를 붙여 돌려보낸다(이미 쿼리가 있으면 `&`로). 아니거나 꺼진 클라이언트면 로그인 화면에 머문다. 등록은 `manage.py clients logout-uris`와 admin 변경 화면(열 `Client.post_logout_redirect_uris`, 검증 규칙은 그 클라이언트의 `redirect_uris`와 같고 공백·제어 문자는 더 거른다). 동적 등록·CIMD로는 등록하지 않는다.
7. 세션이 없으면 끝낼 것이 없으니 묻지 않는다: 등록된 주소면 바로 돌려보내고 아니면 로그인 화면이다. 감사 `logout`은 로그인한 세션을 끝냈을 때만 남기고 `client_id`를 담는다.
8. `id_token_hint`는 개인정보가 든 토큰이다. 오류 수집(`core/observability.py`)은 이미 쿼리 값을 가리고, gunicorn 접근 로그는 요청줄·Referer 대신 메서드·경로만 남기게 바꿨다. 확인 화면은 `Referrer-Policy: strict-origin`·`no-store`다(Referer에 주소의 쿼리가 실리지 않고, `no-referrer`면 브라우저가 폼 POST에 `Origin: null`을 실어 CSRF가 거절하므로 쓰지 않는다). 감사 기록에는 힌트를 넣지 않는다.

## 결과

- 마이그레이션은 열 더하기뿐이고 `db_default`를 둬서 배포 중 이전 판 컨테이너가 열 없이 클라이언트를 만들어도 된다.
- 앱은 `end_session_endpoint`로 보내기 전에 돌아갈 주소를 등록해야 한다(등록 안 하면 로그아웃은 되고 인증 서버 로그인 화면에서 끝난다).
- 프록시(NPMplus) 접근 로그는 이 저장소 밖이라, GET 요청줄의 쿼리를 남기지 않게 하는 것은 운영 몫이다(`docs/operations.md` 4절).
- 응답에 CSP `form-action`을 두면 확인 POST 뒤 앱으로 가는 리다이렉트를 브라우저가 막는다. 지금은 CSP 헤더를 두지 않는다.
