# 운영 문서

auth.sandcorp.co.kr(sandcorp-auth)를 배포하고 운영하는 사람(조율자)이 그대로 따라 하는 문서. 명령은 복사해 쓰도록 적었다. 토큰 검증 규칙과 사이트 쪽 연동은 [`resource-server-token-validation.md`](resource-server-token-validation.md), 용어는 [`../GLOSSARY.md`](../GLOSSARY.md).

## 0. 구성 한눈에

- main 병합 → GitHub Actions `release.yml`이 검사·이미지 빌드(ghcr) 뒤 `production` 브랜치를 승격하고, oracle 호스트에서 Jenkins가 production push마다 `deploy/deploy.sh`를 돈다(`Jenkinsfile`, [`ops/offhost-build.md`](ops/offhost-build.md) — 되돌리기 포함). Jenkins는 GHCR의 Actions 게시 이미지만 배포하며, oracle은 pull만 한다 → DB 접속 대기(`manage.py check --database default`, 2초 간격 30번) → `migrate` → web 교체 → 헬스 확인 → worker 교체(compose에 `worker`가 있을 때) → worker healthy → `/readyz` 확인(#170).
- compose 프로젝트 이름 `sandcorp-auth`, 파일 `docker-compose.prod.yml` + `docker-compose.oracle.yml`, 서비스 `web`(gunicorn, :8000)과 `worker`(키트 `kit_worker`, 포트 없음, 같은 이미지·같은 `.env`, #170). 컨테이너 이름은 `sandcorp-auth-web-1`·`sandcorp-auth-worker-1`. 워커 로그: `docker logs sandcorp-auth-worker-1`(Outbox 전송 실패·재시도·`dead`가 `sandcorp_kit.worker`·`services.webhook_outbox`로 찍힌다). 워커 컨테이너의 healthcheck는 `manage.py worker_health`(이 컨테이너의 박동 — 워커 id가 `<컨테이너 id>:<pid>`다 — 이 90초 안이면 통과; 교체 직전 컨테이너의 마지막 박동으로는 통과하지 않는다)다.
- DB는 compose 밖의 **OCI MySQL HeatWave**(MySQL 26.10, 같은 VCN의 사설 IP, 데이터베이스 `utf8mb4` / `utf8mb4_0900_as_cs`)다. web이 `.env`의 `DB_*`로 붙는다(ADR [0002](adr/0002-mysql-heatwave.md)). Postgres에서 옮길 때의 절차는 [`ops/db-migration.md`](ops/db-migration.md).
- web은 docker 브리지 게이트웨이 `172.17.0.1:18093`에만 묶인다. 바깥은 NPMplus가 TLS를 끝내고 `https://auth.sandcorp.co.kr` → `http://172.17.0.1:18093`으로 넘긴다.
- 비밀 값은 Jenkins 워크스페이스의 `.env`(oracle 호스트 `/var/jenkins_home/workspace/sandcorp-auth/.env`)에만 있다. 저장소에는 `.env.example`뿐이다.

### 관리 명령 실행하는 법

아래 문서의 `manage …`는 web 컨테이너 안의 `python manage.py …`다. oracle 호스트에서 둘 중 하나로 부른다.

```sh
# (가) 컨테이너 이름으로 — 어느 디렉터리에서나
docker exec -it sandcorp-auth-web-1 python manage.py <명령>

# (나) compose로 — Jenkins 워크스페이스에서
cd /var/jenkins_home/workspace/sandcorp-auth
docker compose -p sandcorp-auth -f docker-compose.prod.yml -f docker-compose.oracle.yml exec web python manage.py <명령>
```

비밀번호를 프롬프트로 받는 명령(`owner create`·`owner set-password`)은 `-it`(compose `exec`는 기본으로 TTY)가 있어야 한다.

## 1. env 변수

`.env.example`을 복사해 채운다. settings가 읽는 값 전부다(`grep -n 'env(' backend/config/settings.py`).

| 이름 | 필수 | 뜻 | 운영 값 / 만드는 법 |
| --- | --- | --- | --- |
| `DJANGO_SECRET_KEY` | 필수 | Django 서명 비밀(세션·CSRF, 리프레시 토큰 유예의 다음 토큰 계산 — 바꾸면 그 순간 유예 안의 동시 갱신만 실패한다). 없으면 기동 실패 | `python3 -c 'import secrets; print(secrets.token_urlsafe(50))'` |
| `DJANGO_ALLOWED_HOSTS` | 필수 | 받는 Host(쉼표 구분). **첫 값**을 헬스 체크가 Host 헤더로 쓴다 | `auth.sandcorp.co.kr` |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | 필수 | 폼 POST(로그인·동의·admin)를 받는 origin | `https://auth.sandcorp.co.kr` |
| `DJANGO_ADMIN_PATH` | 필수(사실상) | Django admin 경로. 생략하면 `admin/` | 추측하기 어려운 값. `python3 -c 'import secrets; print(secrets.token_urlsafe(12))'` |
| `SITE_URL` | 선택 | 서비스 절대 URL = 토큰 `iss`·메타데이터 `issuer`. 끝 `/` 없이 | `https://auth.sandcorp.co.kr`(기본값과 같음) |
| `SIGNING_KEY_ENCRYPTION_KEY` | 쓰지 않음 | (#186) 옛 Fernet 키. 운영에서는 필요 없고 `.env`에서 뺀다. 봉인되지 않은 옛 DB를 처음 migrate할 때만 채우기 마이그레이션이 읽는다 | — |
| `KIT_ENCRYPTION_KEYS` | 필수 | sandcorp-kit 키 묶음(`kid:키,kid:키…`, 키는 base64url 32바이트, **첫 키가 쓰기 키**). 서명 개인 키·TOTP 비밀·웹훅 비밀의 봉인 키(#171). 없으면 기동 실패. **잃으면 봉인된 비밀을 못 푼다**(5절) | 형식·만드는 법은 [키트 문서 「암호화」](https://github.com/sandcorporation/sandcorp-kit/blob/django-v0.4.0/spec/modules/privacy.md) |
| `KIT_BLIND_INDEX_KEY` | 필수 | 키트 블라인드 인덱스 키(`id:키`). 이 앱은 인덱스를 안 쓰지만 키트가 키 묶음을 열 때 요구한다 | 위와 같음 |
| `WEBAUTHN_RP_ID` | 선택 | 패스키(#210)의 rp id. 비우면 `SITE_URL`의 호스트. **등록된 패스키는 이 값에 묶인다 — 운영에서 바꾸면 기존 패스키가 모두 못 쓰게 된다**(아래 「패스키」) | 비워 둔다(= `auth.sandcorp.co.kr`) |
| `WEBAUTHN_ORIGIN` | 선택 | 패스키 응답이 와야 할 origin 하나(스킴+호스트[:포트], 끝 `/` 없이). 비우면 `SITE_URL`에서 끌어낸다. 다르면 응답을 거절한다 | 비워 둔다 |
| `SESSION_AGE_SECONDS` | 선택 | 이 서비스의 로그인 세션 수명(초). 로그인 시각부터 세며 활동해도 늘지 않고 브라우저를 닫아도 유지된다 | 기본 `604800`(7일) |
| `REFRESH_TOKEN_REUSE_GRACE_SECONDS` | 선택 | 리프레시 토큰 회전 뒤 같은 클라이언트의 같은 토큰을 재사용이 아닌 동시 갱신으로 보는 시간(초). 그 안에는 같은 새 토큰을 다시 준다. `0`이면 유예 없음 | 기본 `30` |
| `TRUST_X_FORWARDED_FOR` | 선택 | 앞에 선 신뢰 프록시 수 N. 호출자 IP를 `X-Forwarded-For` **오른쪽에서 N번째** 값으로 본다(값이 모자라거나 주소가 아니면 `REMOTE_ADDR`). `0`이면 헤더를 무시한다. 요청 제한·감사 로그의 IP가 여기서 나온다(요청 제한은 원본, 감사 로그는 일반 사용자 사건만 /24·/48로 줄여 저장 — 아래 「감사 로그」). 예전 표기 `true`는 `1`, `false`는 `0` | 프록시 한 단이라 `1`(기본). 직접 노출할 때만 `0` |
| `DJANGO_LOG_LEVEL` | 선택 | 루트 로그 수준 | 기본 `INFO` |
| `GUNICORN_WORKERS` | 선택 | gunicorn 워커 수 | 기본 `2`(web은 cpus 0.6, 512MB) |
| `DB_HOST` | 필수 | HeatWave 인스턴스의 사설 IP | OCI 콘솔의 DB 시스템 엔드포인트 |
| `DB_PORT` | 선택 | MySQL 포트 | 기본 `3306` |
| `DB_NAME` | 선택 | 데이터베이스 이름(`utf8mb4` / `utf8mb4_0900_as_cs`로 만든 것) | 기본 `sandcorp_auth` |
| `DB_USER` | 선택 | 그 데이터베이스에 전체 권한을 가진 서비스 계정 | 기본 `sandcorp_auth` |
| `DB_PASSWORD` | 필수 | 그 계정의 비밀번호 | HeatWave에서 계정을 만들 때 정한 값 |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | 선택 | Google 로그인(일반 사용자) OAuth 클라이언트. 하나라도 비면 Google 버튼이 없고 `/login/google*`은 404 | 보류(9절) — 지금은 비워 둔다 |
| `KAKAO_CLIENT_ID` / `KAKAO_CLIENT_SECRET` | 선택 | Kakao 로그인. `KAKAO_CLIENT_ID`는 「REST API 키」, 시크릿은 「Client Secret」 코드. 하나라도 비면 Kakao 버튼이 없다 | 9절 Kakao 절차(codemit과 같은 비즈 앱의 기존 키) |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | 선택 | GitHub 로그인(#91). GitHub OAuth App의 Client ID·Client secret. 하나라도 비면 GitHub 버튼이 없다 | 9절 GitHub 절차 |
| `HTTP_BIND` / `HTTP_PORT` | 선택 | web을 묶을 호스트 주소·포트 | oracle 덮어쓰기 기본 `172.17.0.1` / `18093` |

compose가 직접 넣으므로 `.env`에 두지 않는 것: `DJANGO_DEBUG`(운영 `0` 고정), `DJANGO_STATIC_ROOT`(이미지 기본값).

화면 CSS(#38): sandcorp-design의 dist CSS와 마크(`mark.svg`·`mark-dark.svg`)는 `backend/static/design/`에 저장소로 들어 있고(`make sync-design VERSION=…`), 이미지 빌드의 `collectstatic`이 모아 whitenoise가 `/static/design/sandcorp.css`·`/static/auth.css`로 내보낸다. 별도 운영 설정은 없다. CSP 헤더는 두지 않는다.

**운영 `.env`에 넣지 않는 것**: `AUTHLIB_INSECURE_TRANSPORT`. http로 OAuth 요청을 받게 하는 스위치라 **로컬 확인 때만** 쓴다(8절).

## 2. 첫 배포

1. **`.env` 준비** — oracle 호스트에서 `.env.example`을 `/var/jenkins_home/workspace/sandcorp-auth/.env`로 복사해 1절대로 채운다(Jenkins 체크아웃은 추적하지 않는 파일을 지우지 않는다). `KIT_ENCRYPTION_KEYS`와 `.env` 전체는 바로 5절의 백업 자리에도 둔다.
2. **NPMplus 프록시 호스트** — 4절대로 만든다(Let's Encrypt).
3. **배포** — main에 병합하면 Actions가 production을 승격하고 Jenkins가 `deploy/deploy.sh`를 돈다. 마이그레이션도 여기서 된다(자원·스코프 시드 포함: `https://sandcorp.co.kr/mcp`의 `admin`·`login`, `https://news.sandcorp.co.kr/mcp`의 `admin`·`editor`·`login`). 콘솔 끝에 `{"status": "ok", "db": "ok", …}`가 나오면 된 것이다.
4. **서명 키 만들기**

   ```sh
   docker exec -it sandcorp-auth-web-1 python manage.py signing_keys create
   # → created active key <kid>
   ```

   활성 키가 이미 있으면 종료 코드 1로 거부한다(그대로 두면 된다).

   **RS256 기계 토큰이 필요할 때만(#223, ADR 0006 덧붙임)** — 서명 알고리즘이 RS/ES/PS뿐인 바깥 서비스가 우리 기계 토큰을 받는 경우. 순서를 지킨다:

   ```sh
   # 1) RS256 키(RSA 3072비트, 개인키는 봉인) — 활성 RS256 키가 없는데 지정 리소스 토큰을 요청하면 서버 오류(EdDSA로 대신 서명하지 않는다)
   docker exec -it sandcorp-auth-web-1 python manage.py signing_keys create --algorithm RS256
   # 2) 그 리소스의 기계 토큰을 RS256으로 지정(기본 EdDSA; 되돌리기 --alg EdDSA, 확인 resources list)
   docker exec -it sandcorp-auth-web-1 python manage.py resources machine-token-alg --resource <리소스 URL> --alg RS256
   # 3) 그 리소스에 묶인 기계 클라이언트 만들기(clients create-machine)
   ```

   회전은 `signing_keys rotate --algorithm RS256`(이전 RS256 키는 10분 동안 JWKS에 남는다).

   **0021 이전 판으로 되돌리기 전에(#223)**: 이미지만 되돌리면 안 된다. 활성 RS256 키가 남아 있으면 옛 `active_signing_key()`가 정렬 없는 `filter(active=True).first()`로 RSA 행을 집을 수 있고, 그 키를 Ed25519로 읽다 실패해 모든 토큰 발급이 500이 된다. 먼저 `docker exec -it sandcorp-auth-web-1 python manage.py migrate oauth 0020`을 돌려 RS256 키 행을 지운다(되돌림이 지운다. RS256 지정 리소스의 열도 함께 사라진다). 그 뒤 옛 이미지를 띄운다. 시험 `test_going_back_to_0020_after_a_rotation_leaves_one_active_eddsa_key`.
5. **대표 계정 만들기** — username은 `farrar142`(토큰 `sub`이자 사이트 설정 `AUTH_OWNER_SUB`).

   ```sh
   docker exec -it sandcorp-auth-web-1 python manage.py owner create --username farrar142
   # 비밀번호: / 비밀번호 확인: (12자 이상, 흔한 비밀번호 거부)
   ```

   셸 기록에 남지 않게 `--password`는 쓰지 않는다. 계정은 하나뿐이라 두 번째 `create`는 종료 코드 1.
6. **첫 로그인과 TOTP 등록** — 브라우저로 `https://auth.sandcorp.co.kr/login` → username·비밀번호 → 화면의 QR(또는 비밀 문자열)을 인증 앱에 등록하고 6자리 코드를 넣는다. 이후 로그인은 비밀번호 + TOTP 코드다.
7. **두 사이트의 기밀 클라이언트 만들기**(사이트 관리 화면 로그인용). portfolio의 admin 경로는 portfolio `.env`의 실제 값으로 바꿔 넣는다 — **끝 슬래시 포함**, 문자 하나까지 같아야 한다. 클라이언트는 사이트 리소스가 있어야 만들어진다. 대표만 쓰는 관리 화면이므로 AI 앱이 쓰는 리소스가 아니라 관리 화면용 리소스를 따로 만들고 닫힘 그대로 둔다(3절 「새 사이트 붙이기」).

   ```sh
   docker exec -it sandcorp-auth-web-1 python manage.py resources create --name "sandcorp.co.kr 관리 화면" --url "<portfolio 관리 화면 리소스 URL>"
   docker exec -it sandcorp-auth-web-1 python manage.py clients create-confidential --name "sandcorp.co.kr 관리" --redirect-uri "https://sandcorp.co.kr/<portfolio admin 경로>/oauth/callback/" --site-resource "<portfolio 관리 화면 리소스 URL>"
   docker exec -it sandcorp-auth-web-1 python manage.py resources create --name "뉴스 관리 화면" --url "<뉴스 관리 화면 리소스 URL>"
   docker exec -it sandcorp-auth-web-1 python manage.py clients create-confidential --name "뉴스 관리" --redirect-uri "https://news.sandcorp.co.kr/auth/callback" --site-resource "<뉴스 관리 화면 리소스 URL>"
   ```

   출력(시크릿은 **이때 한 번만** 보인다. DB에는 해시만 남는다):

   ```
   기밀 클라이언트를 만들었습니다.
   name: 뉴스 관리
   client_id: 5_uKwWLN72j9_e9N1U5ZAA
   client_secret: smP-7mzLaO3l…
   redirect_uris: https://news.sandcorp.co.kr/auth/callback
   site_resource: <뉴스 관리 화면 리소스 URL>
   시크릿은 지금 한 번만 보입니다(저장된 것은 해시뿐). 사이트 설정에 바로 넣으세요.
   ```

   `client_id`·`client_secret`을 바로 각 사이트의 운영 `.env`(그 사이트의 Jenkins 워크스페이스)에 넣고 그 사이트를 다시 배포한다. 사이트 쪽 변수 이름은 그 저장소의 `.env.example`을 따른다. 사이트가 쓰는 나머지 값:

   | 사이트 | 리다이렉트 URI | resource | scope | 토큰 인증 |
   | --- | --- | --- | --- | --- |
   | portfolio | `https://sandcorp.co.kr/<admin 경로>/oauth/callback/` | `https://sandcorp.co.kr/mcp` | `login` | `client_secret_basic` |
   | 뉴스 | `https://news.sandcorp.co.kr/auth/callback` | `https://news.sandcorp.co.kr/mcp` | `login` | `client_secret_basic` |

   그 밖에 두 사이트 공통: 발급자 `https://auth.sandcorp.co.kr`, JWKS `https://auth.sandcorp.co.kr/.well-known/jwks.json`, `AUTH_OWNER_SUB=farrar142`. admin(`/<DJANGO_ADMIN_PATH>/oauth/client/add/`)에서도 같은 것을 만들 수 있다(「사이트 리소스」 필수, 저장 뒤 메시지로 시크릿 한 번).
8. **확인**

   ```sh
   curl -s https://auth.sandcorp.co.kr/api/health
   # {"status": "ok", "db": "ok", "time": "…"}
   curl -s https://auth.sandcorp.co.kr/.well-known/oauth-authorization-server | python3 -m json.tool
   # "issuer": "https://auth.sandcorp.co.kr", endpoint들이 모두 https://auth.sandcorp.co.kr/…
   curl -s https://auth.sandcorp.co.kr/.well-known/jwks.json
   # {"keys": [{"kty": "OKP", "kid": "<4번의 kid>", …}]}
   curl -sI https://auth.sandcorp.co.kr/login | grep -iE 'strict-transport|x-frame|referrer'
   # Strict-Transport-Security: max-age=31536000 / X-Frame-Options: DENY / Referrer-Policy: same-origin
   docker exec sandcorp-auth-web-1 python manage.py clients list
   ```

   마지막으로 각 사이트의 관리 화면 로그인 버튼으로 한 번씩 들어가 본다(동의 화면 → 허락 → 사이트 관리 화면).

## 3. 운영 명령

`clients … --client-id`는 `--client-id=<id>`처럼 붙여 쓴다. #155 전에 만든 클라이언트 중 id가 `-`로 시작하는 것은 띄어 쓰면 옵션으로 읽혀 `expected one argument`로 끝난다(새로 만드는 id는 `-`로 시작하지 않는다).

| 할 일 | 명령 / 자리 | 설명 |
| --- | --- | --- |
| 서명 키 회전 | `manage signing_keys rotate [--algorithm RS256]` | 알고리즘(기본 EdDSA)마다 활성 키가 하나다. 새 활성 키를 만들고 이전 키는 **10분 동안** JWKS에 남긴다(그동안 이전 키로 서명된 액세스 토큰(수명 10분)이 검증된다). 사이트는 모르는 `kid`를 만나면 JWKS를 다시 받는다 |
| 서명 키 목록 | `manage signing_keys list` | `kid`·상태(active/retired)·만든 시각·은퇴 시각·알고리즘 |
| 비밀번호 초기화 | `docker exec -it sandcorp-auth-web-1 python manage.py owner set-password` | 프롬프트로 새 비밀번호 |
| TOTP 초기화(폰 분실) | `manage owner reset-totp` | 장치를 지운다. 다음 로그인에서 다시 등록한다 |
| 클라이언트 시크릿 재발급 | `manage clients rotate-secret --client-id=<id>`(기밀·기계) 또는 admin 클라이언트 변경 화면 「시크릿 재발급」 | 옛 시크릿은 **즉시** 무효. 새 시크릿을 사이트 `.env`에 넣고 사이트를 다시 배포할 때까지 그 사이트 관리 화면 로그인이 실패한다 |
| 기계 클라이언트 만들기(#76) | `manage clients create-machine --name <이름> --resource <리소스 URL> --scope "<스코프> [<스코프> …]"` (`--scope`는 여러 번 줘도 된다) | 사람 없이 `grant_type=client_credentials`로 토큰을 받는 서비스용(예: promptlab 스모크, 리소스 `https://promptlab.sandcorp.co.kr/api`). 리소스는 등록된 것, 스코프는 그 리소스의 것만(아니면 종료 코드 1). `client_id`·`client_secret`은 **한 번만** 출력(DB엔 해시). 토큰은 10분, refresh 없음, `sub=client:<client_id>`·`acct=machine`(`docs/resource-server-token-validation.md` 12절). 감사 `client.created`(kind=machine), 발급마다 `token.issued`. 재발급은 위 `rotate-secret`, 끄기는 admin 「비활성」 |
| PC 프로그램(loopback) 공개 클라이언트 만들기(#102, ADR 0007) | `manage clients create-public --name <이름> --redirect-uri http://127.0.0.1:<포트>/<경로> [--redirect-uri …] --site-resource <URL> [--login-info]` | 한 PC에 깔려 loopback에서 도는 프로그램용. 시크릿 없음·PKCE S256·`token_endpoint_auth_method=none`. redirect는 `127.0.0.1`·`[::1]`의 http, 포트를 꼭 적고 **포트까지 정확히 일치**(`localhost`·https는 종료 코드 1). `--login-info`면 `openid`·`profile`·`email`을 받고(없으면 `invalid_scope`), 로그인마다 동의 화면이 뜬다. 표시는 만들 때만 정한다(admin 읽기 전용, DCR·CIMD에는 켤 수 없다). `--site-resource`는 필수다(아래 「새 사이트 붙이기」). 일반 사용자는 그 리소스를 열었을 때만 받는다. 감사 `client.created`(kind=public, login_info, site_resource). 끄기는 admin 「비활성」. 예: `manage clients create-public --name "내 프로그램" --redirect-uri http://127.0.0.1:8090/auth/callback --site-resource "<사이트용 리소스 URL>" --login-info` |
| 앱 로그아웃 뒤 돌아갈 주소 등록(#225, ADR 0008) | `manage clients logout-uris --client-id=<id> --uri https://<앱>/<경로> [--uri …]`(주면 전부 바뀐다) / `--clear`(비움), 또는 admin 클라이언트 변경 화면 「로그아웃 후 돌아갈 URI」(JSON 목록) | 앱이 `post_logout_redirect_uri`로 보낼 값과 **글자 그대로**(끝 슬래시 포함) 같아야 한다. 기밀 클라이언트는 https만, 공개는 https 또는 loopback http. 등록 안 된 주소는 로그인 화면에서 끝난다. 감사 `client.logout_uris_changed`. 앱은 `end_session_endpoint`(discovery)로 `id_token_hint`(받아 둔 ID 토큰)·`client_id`·`post_logout_redirect_uri`·`state`를 GET/POST로 보낸다 |
| 클라이언트 목록 | `manage clients list` | `client_id  kind  registered_via  active|inactive  name  redirect_uris  webhook=…[  login_info=on][  site_resource=<URL>][  logout_uris=…]` (기계 클라이언트는 redirect_uris 자리에 `resource=<URL> scope=<스코프…>`) |
| 리소스의 일반 사용자 허용 켜기·보기·내리기(#231) | 켜기 `manage resources member-access --resource <url> --access all_apps`, 보기 `manage resources list`, 내리기 `manage resources member-access --resource <url> --access closed`, 또는 admin 리소스 변경 화면 「일반 사용자 허용」 | 값: `closed` 닫힘(기본) — 일반 사용자에게 열지 않음, `our_sites` 우리 사이트만 — 관리자가 등록한 클라이언트로만, `all_apps` 모든 AI 앱까지 — 스스로 등록한 AI 앱(DCR·CIMD)도 연 스코프를 받음. 관리자가 등록한 클라이언트는 사이트 리소스가 「우리 사이트만」 이상이고 요청한 리소스도 그럴 때 받는다(로그인 정보용 내부 리소스로 로그인하면 사이트 리소스의 값만 본다). 내리면 그 값으로 이어진 연결은 다음 갱신부터 `invalid_grant`. 로그인 정보용 내부 리소스는 열 수 없다(종료 코드 1). `list`는 `리소스 URL  기계 토큰 알고리즘  값`(탭 구분). 감사 `resource.member_access_changed`(새 값·옛 값) |
| 클라이언트의 사이트 리소스 정하기·바꾸기·보기(#235) | 정하기 `create-confidential … --site-resource <URL>`·`create-public … --site-resource <URL>`(필수), 바꾸기 `manage clients site-resource --client-id=<id> --resource <리소스 URL>`, 보기 `manage clients list`(`site_resource=<URL>`), 또는 admin 클라이언트 추가·변경 화면 「사이트 리소스」 | 사이트 리소스는 그 클라이언트가 사람을 로그인시키는 사이트의 리소스다. 관리자가 등록한 기밀·공개 클라이언트는 만들 때 반드시 정하고, **다른 리소스로 바꿀 수만 있고 비울 수 없다**(비활성이어도). 전에 만들어져 비어 있는 비활성 클라이언트는 다른 칸을 고칠 수 있고, 활성으로 돌리려면 이어야 한다. 리소스의 값을 내리면 다음 갱신부터 `invalid_grant`. 기밀·공개 클라이언트에 하나만 잇는다(기계·DCR·CIMD 클라이언트와 로그인 정보용 내부 리소스는 거절, 종료 코드 1). 이어진 리소스는 지울 수 없다. 어느 클라이언트를 어디에 이을지는 운영자가 정해 하나씩 넣는다. **대표만 쓰는 사이트의 클라이언트는 AI 앱과 함께 쓰는 리소스에 잇지 않는다. 사이트용 리소스를 따로 만들어 닫힘으로 두고 거기에 잇는다.** 함께 쓰는 리소스에 이으면 그 리소스를 일반 사용자에게 열 때 이 사이트의 로그인도 함께 열린다. 감사는 만들 때 `client.created`(`site_resource`), 바꿀 때 `client.site_resource_changed`(새 값·옛 값) |
| 스코프의 일반 사용자 허용 켜기·끄기(#47) | `manage scopes members --resource <url> --name <scope> --allow` / `--deny`, 또는 admin 리소스 변경 화면의 스코프 줄 「일반 사용자 허용」 | 기본 꺼짐. 켜진 스코프는 그 리소스를 요청한 일반 사용자도 받는다(리소스 기준 — 다른 리소스의 같은 이름은 상관없다). `admin`·`editor`는 켤 수 없다(종료 코드 1). **「모든 AI 앱까지」인 리소스의 스코프를 여는 일은 곧 모든 AI 앱(DCR·CIMD)에 여는 일이다** — 앱마다 켜는 표시 없이 받는다(#231). 막으려면 리소스의 값을 내리거나 스코프를 닫거나(`--deny`, 다음 갱신부터 `invalid_grant`) 클라이언트를 비활성으로 둔다(아래 「클라이언트 폐기」). 감사 `scope.members_changed`. Flow MCP: `manage scopes members --resource https://flow.sandcorp.co.kr/mcp --name flow.read --allow`, 같은 식으로 `--name flow.write` |
| 스코프 목록 | `manage scopes list [--resource <url>]` | `리소스 URL  스코프  members=on|off`(탭 구분) |
| 클라이언트 폐기 | admin → 클라이언트(`/<admin>/oauth/client/`) → 고르고 action 「선택한 클라이언트 폐기(비활성)」 | 이후 인가·토큰 요청이 거부된다 |
| CIMD 캐시 비우기 | 같은 목록 → action 「CIMD 캐시 비우기」 | 다음 요청 때 메타데이터 문서를 다시 가져온다 |
| 리다이렉트 URI 고치기 | admin 클라이언트 변경 화면의 `redirect_uris`(JSON 목록) | 기밀은 https만, 「로그인 정보 허용」 공개 클라이언트는 `127.0.0.1`·`[::1]`의 http(포트 포함 정확 일치), 그 밖의 공개는 https 또는 `localhost`·`127.0.0.1`·`[::1]`의 http. 정확히 일치 비교라 끝 슬래시도 값이다. 단 loopback http(`localhost`·`127.0.0.1`·`[::1]`)는 RFC 8252 §7.3대로 **포트를 무시**한다 — MCP 클라이언트가 로그인마다 새 포트를 잡기 때문. host(세 값은 서로 다르다)·path·query는 그대로 일치해야 하고, `/token`에는 `/authorize`에 보낸 URI(그 포트)를 그대로 보내야 한다. 규칙은 `services/redirect_uris.py`의 `redirect_uri_matches` |
| 동의 폐기 | admin → 동의(`/<admin>/oauth/consent/`) → action 「선택한 동의 폐기(리프레시 토큰 패밀리도 폐기)」 | 다음 인가 때 동의 화면이 다시 뜬다. loopback 주소로 코드를 받는 DCR·CIMD 앱은 RFC 8252 §8.6에 맞춰 폐기와 상관없이 인가 때마다 뜬다(#234) |
| 리프레시 토큰 패밀리 폐기 | admin → 리프레시 토큰 패밀리(`/<admin>/oauth/refreshtokenfamily/`) → action 「선택한 패밀리 폐기」 | 그 패밀리의 리프레시 토큰이 모두 무효. 이미 나간 액세스 토큰은 만료(10분)까지 산다 |
| 대표 이메일·이름(OIDC) | `manage owner set-email --email <주소>` · `manage owner set-name --name <이름>` | ID 토큰·userinfo의 `email`(+`email_verified`)·`name`. 비우면 클레임이 빠진다. oauth2-proxy는 email이 없으면 로그인을 막으므로 forward auth 전에 넣는다 |
| 자원·스코프 추가 | 자원 `manage resources create --name <이름> --url <URL>` 또는 admin → 자원(`/<admin>/oauth/resource/`), 스코프는 자원 변경 화면 아래 인라인 | 명령은 admin 추가 화면과 같은 검사를 하고 「닫힘」으로 만든다. 이미 있는 URL이면 아무것도 바꾸지 않고 종료 코드 1. 감사 `resource.created`(명령) |
| 약관 새 버전 등록 | `manage terms add --kind terms|privacy --doc-version <이름> --effective YYYY-MM-DD --url <공개 주소>` 또는 admin → 약관 문서(`/<admin>/accounts/termsdocument/`) 「추가」 | 시행일이 되면 그 버전이 현재 버전이 되고, 아직 동의하지 않은 일반 사용자는 다음 로그인·`/authorize`에서 동의 화면을 본다(그 전까지 `/token`·리프레시도 `invalid_grant`). 등록한 버전은 고치거나 지울 수 없다. 감사 `terms.registered`. 10절 |
| 웹훅 등록·비밀 재발급 | `manage clients webhook --client-id=<id> --url https://…`(처음이면 비밀도 발급) / `--rotate-secret` / `--remove`, 또는 admin 클라이언트 변경 화면 「웹훅 URL」·「웹훅 비밀 재발급」 | 탈퇴한 일반 사용자를 알리는 `user.deleted`를 받을 주소. 비밀은 한 번만 출력된다(DB엔 봉인된 값). 감사 `client.webhook_changed`. 11절 |
| 웹훅 전송·대기열 보기 | `manage webhooks deliver` / `manage webhooks list` / `manage webhooks rollback-export [--include-dead] [--dry-run]` | cron 5분마다(11절). 새 전송은 키트 Outbox(`auth.webhook`)이고 `deliver`가 옛 표 한 번 + 워커 한 바퀴를 돈다. `list`는 아직 못 보낸 것(옛 표 `legacy`·Outbox `outbox`)과 포기한 것(`gave_up`·`dead`·`unknown`)을 보인다. `rollback-export`는 코드를 되돌릴 때만(11절) |
| 보유 기간 정리 | `manage members purge [--dry-run]` | cron 하루 한 번(11절). 탈퇴 30일 지난 계정의 개인정보, 1년 지난 감사 기록, 30일 지난 끝난 웹훅 전송(옛 표·Outbox), 하루 넘게 쉰 요청 제한 카운터를 지운다(ADR 0004) |
| 일반 사용자 계정을 대표에 합치기 | `manage members merge --from <m_…> --into <대표 username> [--dry-run]` | 대장 몫. 소셜 로그인·앱 동의를 대표로 옮기고, 리프레시 토큰·세션을 끊고, `user.merged`를 보낸 뒤 계정을 지운다. 감사 `member.merged`. 11절 |
| 약관 버전 목록 | `manage terms list` | `*`가 시행 중인 현재 버전 |

`<admin>`은 `DJANGO_ADMIN_PATH` 값. admin은 이 서비스 로그인(비밀번호 + TOTP)을 거친다. `client_id`는 `-`로 시작할 수 있으므로 명령에는 `--client-id=<id>`처럼 `=`로 붙여 쓴다(띄우면 옵션으로 읽혀 「expected one argument」).

### 새 사이트 붙이기

```sh
# 1) 리소스 만들기(닫힘으로 시작한다)
docker exec -it sandcorp-auth-web-1 python manage.py resources create --name "<사이트 이름>" --url "<사이트 리소스 URL>"
# 2) 클라이언트를 만들며 잇기(출력의 client_id·client_secret을 사이트 설정에 넣는다)
docker exec -it sandcorp-auth-web-1 python manage.py clients create-confidential --name "<사이트 이름>" --redirect-uri https://shop.example.com/auth/callback --site-resource "<사이트 리소스 URL>"
# 3) 일반 사용자를 받는 사이트만: 「우리 사이트만」으로 올리기
docker exec -it sandcorp-auth-web-1 python manage.py resources member-access --resource "<사이트 리소스 URL>" --access our_sites
```

- 일반 사용자를 받으면: 약관 문서의 시행 중인 버전이 있어야 한다(`manage terms list`, 10절). 사이트가 로그인 정보 밖의 스코프를 주면 그 스코프를 연다(`manage scopes members --resource <URL> --name <스코프> --allow`). AI 앱에도 열 것이면 `all_apps`로 올린다. 사이트가 다른 리소스의 토큰도 요청하면 그 리소스도 올린다.
- 대표만 쓰는 사이트: 3을 하지 않는다. AI 앱과 함께 쓰는 리소스에 잇지 않는다.

### 이전 이미지로 되돌리기(일반 사용자 판정)

#238·#245의 배포(D, 마이그레이션 `oauth.0028`·`0029`) 뒤에는 #237·#244의 이미지(배포 C)보다 앞선 이미지로는 되돌리지 않는다. 앞선 이미지는 지운 `allows_members` 칸을 읽는다. 배포 C의 이미지로는 되돌릴 수 있다(`ROLLBACK_SHA`, `docs/ops/offhost-build.md`).

- `0028`이 `oauth_client_active_admin_has_site` 위반으로 멈춤: 이어지지 않은 활성 기밀·공개 클라이언트가 있다. 행과 칸은 그대로다. `manage clients site-resource`로 잇고 다시 배포한다.
- `0028`이 기록 전에 끊김(다시 돌리면 `Duplicate check constraint name`): `SHOW CREATE TABLE oauth_client`에 제약이 있으면 새 이미지의 일회용 컨테이너(`docker run --rm --env-file <.env> <새 이미지>`)에서 `python manage.py migrate oauth 0028 --fake`.
- `0029`가 기록 전에 끊김(다시 돌리면 `check that column/key exists`): 칸이 없으면 같은 방법으로 `migrate oauth 0029 --fake`.

### 감사 로그

admin → 감사 사건(`/<admin>/audit/auditevent/`). 읽기 전용(추가·수정·삭제 없음). 오른쪽 필터로 `kind`·`actor`·날짜, 위 검색, 날짜 계층으로 좁힌다. 열: 시각·kind·actor·client_id·ip(상세는 행을 연다).

**ip 열의 저장 형식(#173, ADR 0004)**: 행위자(`actor`)가 일반 사용자 `sub`(`m_…`)인 사건은 IPv4 /24(`203.0.113.0`)·IPv6 /48(`2001:db8:1234::`)로 줄여 저장하고(키트 `sandcorp_kit.audit.ip.store`, `SANDCORP_KIT["AUDIT"]["IP_STORAGE"] = "truncate"`), 대표·기계 클라이언트·행위자 없는 사건(로그인 실패·잠금, 소셜 로그인 실패, 클라이언트 등록)은 원본이다. 비밀번호 로그인 화면의 kind 6종(`login.password_failed`·`login.totp_failed`·`login.locked`·`login.delayed`·`login.succeeded`·`login.totp_enrolled`)은 입력한 이름과 상관없이 원본이다(회원 행위자의 `login.social_succeeded` 같은 소셜 로그인 kind는 줄여 저장한다). 회원 토큰의 재사용 탐지(`token.reuse_detected`·`token.code_reuse_detected`)도 행위자가 회원이므로 /24·/48이다. 이 변경 전에 쌓인 행은 그대로(원본)이고 1년 정책이나 탈퇴 때 지워진다. 새 운영 설정·마이그레이션은 없다.

| kind | 뜻 |
| --- | --- |
| `login.password_failed` | 비밀번호 틀림 |
| `login.totp_failed` | TOTP 코드 틀림(로그인 또는 등록) |
| `login.locked` | IP가 차단된 상태에서 시도(또는 이번 실패로 차단됨) |
| `login.delayed` | 계정 백오프 대기 중 시도 |
| `login.succeeded` | 로그인 성공 |
| `login.totp_enrolled` | TOTP 처음 등록 |
| `logout` | 로그아웃(앱에서 온 것이면 `client_id`가 있다, #225) |
| `client.logout_uris_changed` | 로그아웃 뒤 돌아갈 주소 등록·변경·비움 |
| `client.site_resource_changed` | 사이트 리소스를 바꿈(새 값·옛 값) |
| `resource.created` | `resources create`로 리소스를 만듦 |
| `client.registered` | DCR(`POST /register`)로 공개 클라이언트 등록 |
| `client.cimd_rejected` | CIMD 문서를 거부(가져오기 실패·규칙 위반) |
| `client.created` | 클라이언트 생성(명령·admin). 사람 로그인 클라이언트는 상세에 `site_resource` |
| `client.secret_rotated` | 기밀 클라이언트 시크릿 재발급 |
| `consent.granted` / `consent.denied` | 동의 화면에서 허락 / 거부 |
| `consent.revoked` | 동의 폐기(admin, 또는 새 동의가 대체) |
| `authorization_code.issued` | 인가 코드 발급 |
| `token.issued` | 코드 교환으로 토큰 발급 |
| `token.refreshed` | 리프레시로 토큰 재발급 |
| `token.refresh_grace` | 방금 회전된 리프레시 토큰이 유예 안에 같은 클라이언트에서 다시 옴(동시 갱신) → 같은 새 토큰을 다시 줌 |
| `token.revoked` | `/revoke` 또는 admin 패밀리 폐기 |
| `token.reuse_detected` | 이미 쓴 리프레시 토큰이 다시 옴(유예 밖, 또는 다른 클라이언트가 냄 — 유예 안이어도) → 패밀리 전체 폐기 |
| `token.code_reuse_detected` | 이미 쓴 인가 코드가 다시 옴 |

### 요청 제한

| 규칙 | 한도 | 잠기면 |
| --- | --- | --- |
| 로그인 실패(IP) | 15분 안에 5회 실패 → 그 IP 15분 차단 | 15분 지나면 풀림(차단 중엔 맞는 비밀번호도 거부). 성공하면 실패 횟수가 0으로 |
| 로그인 실패(계정) | 잠그지 않고 대기: 1·2·4…최대 60초, 15분 실패 없으면 잊음 | — |
| DCR `POST /register` | IP당 1시간에 10회(모든 요청) → 1시간 차단 | 1시간 뒤 |
| `POST /token`·`/revoke` | IP당 1분에 60회(모든 요청) → 60초 차단 | 60초 뒤 |

잠김을 푸는 관리 명령은 **없다**. 기다리면 풀린다. 당장 풀어야 하면 DB의 `core_throttlecounter` 행을 지운다(키 모양 `login:ip:<ip>`, `login_account:user:<username>`, `register:ip:<ip>`, `token:ip:<ip>`):

```sh
docker exec -it sandcorp-auth-web-1 python manage.py shell -c "from core.models import ThrottleCounter as T; print(T.objects.filter(key='login:ip:203.0.113.7').delete())"
# 전부 지우기: T.objects.all().delete()
```

## 4. 프록시·네트워크 전제

NPMplus 프록시 호스트:

| 항목 | 값 |
| --- | --- |
| Domain | `auth.sandcorp.co.kr` |
| Scheme / Forward Host / Port | `http` / `172.17.0.1` / `18093` |
| SSL | Let's Encrypt, Force SSL 켬, HTTP/2 켬, HSTS는 앱이 보내므로 NPMplus 쪽은 꺼도 된다 |
| 헤더 | `Host`(원래 값), `X-Forwarded-Proto: https`, `X-Forwarded-For`(프록시가 직접 본 호출자 IP를 맨 뒤에 덧붙인다) — NPMplus 기본 설정이 넘긴다 |
| 헬스 체크 | `GET /api/health` → 200 `{"status": "ok", "db": "ok", …}`, DB가 죽으면 503 |

전제와 그 이유:

- **`X-Forwarded-Proto: https`가 와야 한다.** settings `SECURE_PROXY_SSL_HEADER`가 이 헤더로 요청을 https로 본다. 없으면 authlib가 OAuth 요청을 http라며 거부하고, HSTS 헤더가 안 붙고, Secure 쿠키를 쓰는 로그인이 깨진다.
- **프록시가 `X-Forwarded-For` 맨 뒤에 자기가 본 호출자 IP를 덧붙여야 한다**(`TRUST_X_FORWARDED_FOR=1` = 프록시 한 단, 맨 오른쪽 값). 그보다 왼쪽 값은 호출자가 보낸 것이라 쓰지 않는다. 프록시를 한 단 더 두면 이 값을 그 수에 맞춘다. 요청 제한과 감사 로그 IP가 이 값이다. web 포트는 172.17.0.1에만 묶여 있어 바깥에서 이 헤더를 꾸며 직접 들어올 수 없다.
- **프록시 접근 로그에 `/end-session`의 쿼리를 남기지 않는다**(#225). 앱이 GET으로 보내면 요청줄에 `id_token_hint`(개인정보가 든 ID 토큰)가 실린다. 앱 컨테이너의 gunicorn 접근 로그는 메서드·경로만 남기게 해 뒀지만(Dockerfile `--access-logformat`) NPMplus 쪽은 이 저장소 밖이다. 응답에 CSP `form-action`을 두지 않는 것도 같은 이유다: 로그아웃 확인 POST 뒤 앱 주소로 가는 리다이렉트를 브라우저가 막는다.
- **`SECURE_SSL_REDIRECT`는 끈다.** TLS 종료와 http→https 리다이렉트는 NPMplus(Force SSL) 몫이다. 켜면 컨테이너 안 헬스 체크(compose healthcheck·`deploy.sh`가 `http://127.0.0.1:8000/api/health`를 부른다)가 301을 받아 배포가 실패한다.
- 앱이 보내는 보안 헤더(DEBUG 아님): `Strict-Transport-Security: max-age=31536000`(https 요청에만, 서브도메인 미포함·preload 없음 — `sandcorp.co.kr`의 다른 서브도메인에 영향을 주지 않으려고), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`. 세션·CSRF 쿠키는 `Secure`, `SameSite=Lax`(사이트에서 `/authorize`로 넘어오는 최상위 이동에 세션 쿠키가 실려야 하므로 Strict가 아니다).
- `python manage.py check --deploy`(운영 설정)는 의도한 경고 셋만 남긴다: `security.W005`(HSTS 서브도메인 미포함), `security.W008`(`SECURE_SSL_REDIRECT` 꺼짐 — NPMplus 몫), `security.W021`(HSTS preload 안 함).

### forward auth(oauth2-proxy)

sandcorp-auth는 OpenID Connect 제공자이기도 하다(discovery `/.well-known/openid-configuration`, `openid`·`profile`·`email`, ID 토큰 EdDSA, `/userinfo`; 결정은 `docs/adr/0001-oidc-layer-for-forward-auth.md`). NPMplus 호스트를 대표만 보게 하려면 oauth2-proxy를 forward auth 업스트림으로 둔다. 보호할 호스트마다 아래를 한 번씩 한다(예: `app.sandcorp.co.kr`).

1. 대표 이메일이 있어야 한다: `manage owner set-email --email <주소>`.
2. 기밀 클라이언트를 만든다. 출력의 `client_id`·`client_secret`을 바로 oauth2-proxy env에 넣는다(시크릿은 한 번만 보인다).

   ```bash
   docker exec -it sandcorp-auth-web-1 python manage.py resources create \
     --name "oauth2-proxy app.sandcorp.co.kr" --url "<사이트용 리소스 URL>"
   docker exec -it sandcorp-auth-web-1 python manage.py clients create-confidential \
     --name "oauth2-proxy app.sandcorp.co.kr" \
     --redirect-uri https://app.sandcorp.co.kr/oauth2/callback \
     --site-resource "<사이트용 리소스 URL>"
   ```

3. oracle에서 oauth2-proxy를 host network의 `127.0.0.1:3000`에 띄운다(compose 조각, 이미지 태그는 고정):

   ```yaml
   services:
     oauth2-proxy:
       image: quay.io/oauth2-proxy/oauth2-proxy:v7.12.0
       network_mode: host
       restart: unless-stopped
       environment:
         OAUTH2_PROXY_CLIENT_ID: ${OAUTH2_PROXY_CLIENT_ID}
         OAUTH2_PROXY_CLIENT_SECRET: ${OAUTH2_PROXY_CLIENT_SECRET}
         OAUTH2_PROXY_COOKIE_SECRET: ${OAUTH2_PROXY_COOKIE_SECRET}  # python -c 'import secrets;print(secrets.token_hex(16))'
       command:
         - --http-address=127.0.0.1:3000
         - --provider=oidc
         - --oidc-issuer-url=https://auth.sandcorp.co.kr
         - --scope=openid profile email
         - --code-challenge-method=S256
         - --redirect-url=https://app.sandcorp.co.kr/oauth2/callback
         - --cookie-domain=app.sandcorp.co.kr
         - --whitelist-domain=app.sandcorp.co.kr
         - --cookie-secure=true
         - --cookie-refresh=5m        # 액세스·ID 토큰 수명(10분)보다 짧게: 리프레시 토큰으로 세션을 잇는다
         - --reverse-proxy
         - --set-xauthrequest
         - --email-domain=*
         - --skip-provider-button
         - --upstream=static://202
   ```

   `--insecure-oidc-*` 플래그는 필요 없다(issuer가 https이고 ID 토큰에 `email_verified=true`가 있다).
4. NPMplus의 그 프록시 호스트에서 인증 업스트림(`AUTH_REQUEST_VOIDAUTH_UPSTREAM`)을 oauth2-proxy `http://127.0.0.1:3000`으로 고른다. oauth2-proxy 쪽 동작: `GET /oauth2/auth`가 202면 통과, 401이면 로그인(`/oauth2/start?rd=<원래 URL>`)으로 보내야 하고, `/oauth2/` 경로(콜백 포함)는 oauth2-proxy가 받아야 한다 — NPMplus가 이 둘을 해 주는지 첫 설정 때 확인한다. 통과한 요청에는 `X-Auth-Request-User`(대표 username)·`X-Auth-Request-Email`·`X-Auth-Request-Preferred-Username`이 붙는다.
5. 처음 들어가면 sandcorp-auth 로그인(비밀번호+TOTP) 뒤 동의 화면에 「로그인 정보(이름·이메일) 제공」이 뜬다. 허락하면 이후에는 묻지 않는다(동의는 admin 「동의」에서 폐기).

로컬에서 해 보려면: `make dev-backend` 대신 `SITE_URL=http://172.17.0.1:8000 DJANGO_ALLOWED_HOSTS=172.17.0.1,localhost AUTHLIB_INSECURE_TRANSPORT=1 DJANGO_DEBUG=1 uv run python manage.py runserver 0.0.0.0:8000`(컨테이너와 브라우저가 같은 issuer 주소를 보게), oauth2-proxy는 `--oidc-issuer-url=http://172.17.0.1:8000 --redirect-url=http://localhost:4180/oauth2/callback --cookie-secure=false -p 127.0.0.1:4180:4180`. 기밀 클라이언트는 https 리다이렉트만 받으므로 https로 만든 뒤 로컬 DB에서만 `redirect_uris`를 http로 고친다.

## 5. 백업

| 무엇 | 어디 | 잃으면 |
| --- | --- | --- |
| MySQL | OCI HeatWave의 `sandcorp_auth` 데이터베이스 | 계정·TOTP·클라이언트·동의·리프레시 토큰·서명 키·감사 로그가 다 사라진다 |
| `.env` | `/var/jenkins_home/workspace/sandcorp-auth/.env` | 특히 `KIT_ENCRYPTION_KEYS` — 아래 |

DB 백업은 HeatWave 관리형 자동 백업(OCI 콘솔의 DB 시스템 → 백업)에 맡긴다. 손으로 한 벌 더 뜨려면(oracle 호스트, 결과 파일은 호스트 밖에 보관) Django 덤프를 쓴다 — 서명 키(BLOB)도 base64로 들어간다:

```sh
docker exec sandcorp-auth-web-1 python manage.py dumpdata --natural-foreign --indent 0 \
  -e contenttypes -e auth.permission -e sessions -e admin.logentry > sandcorp-auth-$(date +%F).json
# 복원: 빈 DB에 migrate → loaddata (절차는 ops/db-migration.md 3절)
```

`.env`는 비밀 보관소(비밀번호 관리자 등)에 통째로 둔다. DB 덤프와 `.env`를 같은 곳에 두지 않는다(덤프 안의 서명 키는 이 키로만 풀린다).

**저장된 비밀의 봉인(#171, #186)**: 서명 개인 키(`oauth.SigningKey`)·TOTP 비밀(`accounts.TotpDevice`)·웹훅 비밀(`oauth.Client`)은 봉인 열(`…_sealed`, 키트 `EncryptedField`, 키 묶음 `KIT_ENCRYPTION_KEYS`) 하나에만 쓰고 읽는다. 봉인 열은 행을 읽을 때 풀지 않는다(키 묶음이 틀려도 JWKS·클라이언트 조회·로그인 화면은 멈추지 않고, 비밀 자체가 필요한 서명·TOTP 검사·웹훅 서명만 실패한다 — 틀린 것은 `secrets status`가 알린다). 옛 Fernet 열(`private_key_encrypted`·`secret_encrypted`·`webhook_secret_encrypted`)과 `SIGNING_KEY_ENCRYPTION_KEY`는 #186 단계 2(`accounts.0011`·`oauth.0019`)로 **없어졌다**. 봉인 열은 서명 키·TOTP는 NOT NULL, 웹훅은 NULL 허용(웹훅이 없는 클라이언트)이다. 그 마이그레이션은 봉인 열이 빈 행이 하나라도 있으면(옛 열에만 비밀이 있다는 뜻) 아무것도 바꾸기 전에 멈춘다. **옛 열은 비어 있지 않아도 지운다 — 되돌리려면 덤프 복원뿐이다**(되돌리면 빈 열만 다시 생긴다). 옛 키 `SIGNING_KEY_ENCRYPTION_KEY`는 봉인된 적 없는 옛 DB를 처음 migrate할 때(`accounts.0009`·`oauth.0017`)만 읽히고 운영에는 필요 없다 — `.env`에서 빼도 된다.

- **배포 전**: 운영 `.env`(web·worker)에 `KIT_ENCRYPTION_KEYS`·`KIT_BLIND_INDEX_KEY`가 있어야 한다(없으면 기동 실패). 병합 전에 DB 덤프를 받는다.
- **배포 뒤**: `docker exec -it sandcorp-auth-web-1 python manage.py secrets status` — **읽기만 한다.** 열마다 봉인된 행(`rows`)·비밀이 있어야 하는데 비어 있는 행(`empty`)·열 수 없는 행(`unopenable`)·옛 키로 봉인된 행(`stale_key`)과 키 id별 행 수를 본다. 비었거나 열 수 없는 행이 있으면 종료 코드 1이다. 은퇴한 서명 키 행이 못 열리는 것은 `retired_unopenable`로 따로 세고 종료 코드에 넣지 않는다(은퇴한 키의 개인 키는 아무도 읽지 않는다).
- `manage.py secrets reseal` — 옛 키로 봉인된 행을 현재 쓰기 키로 다시 봉인한다(키 회전). 열 수 없는 행은 다른 사본이 없어 세기만 한다(종료 코드 1). 몇 번 돌려도 같다.
- **키 회전**: 새 키를 `KIT_ENCRYPTION_KEYS` **맨 앞**에 두고(옛 키는 뒤에 남긴다) web·worker를 다시 띄운 뒤 `secrets reseal`. `secrets status`에서 옛 키 id의 행이 0이 되면 옛 키를 묶음에서 뺀다. **경고**: 아직 쓰이는 키 id를 빼거나 값을 잘못 넣으면 그 비밀은 열 수 없다(서명 키라면 토큰 발급이 멈춘다) — `secrets status`에서 그 키 id가 0일 때만 뺀다.
- **롤백**: 마이그레이션을 되돌려도 지워진 옛 열의 값은 돌아오지 않는다(빈 열만 다시 생긴다). 이미지는 단계 1 판(`75b1ed9`, 옛 열을 모델에서 뺀 판)까지는 돌릴 수 있고(그 모델은 옛 열을 읽지 않는다), 그 이전(#188)으로는 병합 전 DB 덤프 복원뿐이다.

**`KIT_ENCRYPTION_KEYS`를 잃었을 때**: 봉인된 서명 개인 키·TOTP 비밀·웹훅 비밀을 열 수 없다(`secrets status`가 `unopenable`로 센다). 서명 키는 토큰 발급이 실패하고 TOTP는 로그인이, 웹훅은 서명이 실패한다. JWKS(공개 키)·계정·클라이언트·동의·리프레시 토큰은 그대로이므로 새 키 묶음으로 비밀만 다시 만든다.

1. 새 키 묶음을 만들어 `.env`의 `KIT_ENCRYPTION_KEYS`를 바꾸고 web·worker를 다시 띄운다(Jenkins 재실행. 손으로 하려면 `ops/offhost-build.md`의 「이 저장소의 사정」대로 `AUTH_IMAGE`를 줘야 한다).
2. `manage signing_keys rotate` — 새 활성 키(새 묶음으로 봉인)가 생기고 잃은 키로 봉인된 옛 키는 은퇴한다. 은퇴한 키는 유예 시간(액세스 토큰 수명) 동안 JWKS에 공개 키가 남으므로 이미 나간 액세스 토큰은 만료까지 검증된다. 리프레시 토큰(DB 저장, 서명과 무관)은 그대로 쓸 수 있다. 사이트는 모르는 `kid`를 만나면 JWKS를 다시 받으므로 따로 할 일은 없다.
3. TOTP: `manage owner reset-totp`로 장치를 지우고 다음 로그인에 다시 등록한다. 웹훅: 클라이언트마다 `manage clients webhook --client-id=<id> --rotate-secret`으로 새 비밀을 만들어 사이트에 다시 전달한다.
4. `secrets status`로 확인한다. **은퇴한 옛 서명 키 행은 비밀을 열 수 없는 채로 남는다 — 지우지 않는다.** 이 행은 `retired_unopenable`로 따로 세고 종료 코드에 넣지 않는다(개인 키는 아무도 읽지 않고 JWKS는 공개 키만 쓴다). 서명 키 열의 `retired_unopenable`이 은퇴한 키 수와 같고 `unopenable`·`empty`가 0이며 종료 코드가 0이면 끝이다. TOTP·웹훅 열에 `unopenable`이 남으면 3단계가 덜 된 것이고, **활성 서명 키**의 `unopenable`은 2단계를 안 했다는 뜻이다.

**마이그레이션 `oauth.0019`·`accounts.0011`이 중간에 멈췄을 때**(배포 시간 초과·연결 끊김): MySQL은 DDL 문장을 하나씩 확정하므로 일부 열만 지워진 채 `django_migrations`에 기록되지 않을 수 있다. 두 마이그레이션은 열이 남아 있을 때만 지우므로 **같은 배포를 다시 돌리면 이어서 끝난다**(손으로 고칠 것 없음). 점검(봉인 열이 빈 행이 있으면 멈춤)에 걸렸다면 오류 메시지의 `empty` 행부터 처리한다 — 서명 키는 `signing_keys rotate`, TOTP는 `owner reset-totp`, 웹훅은 `clients webhook --client-id=<id> --rotate-secret`(또는 `--remove`)을 **돌고 있는 이전 판에서** 한 뒤 다시 배포한다. 값이 옛 열에만 있다면 병합 전 덤프에서 되살린다.

## 6. 클라이언트가 붙는 흐름과 문제 볼 곳

- **claude.ai 커넥터·Claude Code(공개 클라이언트)**: 리소스 서버(`https://sandcorp.co.kr/mcp` 등)가 401과 함께 이 서비스를 가리킨다 → 클라이언트가 `/.well-known/oauth-authorization-server`를 읽는다 → CIMD(`client_id`가 https URL, 문서를 가져와 검증) 또는 DCR(`POST /register`)로 등록 → 브라우저로 `/authorize`(PKCE S256과 `resource` 필수) → 대표 로그인(비밀번호 + TOTP) → 동의 화면(처음 한 번, 같은 클라이언트·자원·스코프면 다음부터 생략) → 코드 → `POST /token`으로 액세스 토큰(JWT, 10분)·리프레시 토큰(90일, 쓸 때마다 회전).
- **사이트 관리 화면(기밀 클라이언트)**: 위와 같고 `scope=login`, 토큰 교환에 `client_secret_basic`. 자세한 것은 `resource-server-token-validation.md` 7절.

문제가 생겼을 때 감사 로그에서 볼 kind:

| 증상 | 볼 곳 |
| --- | --- |
| 로그인이 안 된다 | `login.password_failed`·`login.totp_failed`·`login.locked`·`login.delayed`(IP 차단이면 3절 「요청 제한」). 소셜 로그인이면 `login.social_failed`의 `reason`(9절) |
| 커넥터 등록이 안 된다 | DCR이면 `client.registered`가 있는지(없으면 등록 요청 10회/시간 한도), CIMD면 `client.cimd_rejected`의 detail(이유) |
| 동의 뒤 사이트로 못 돌아간다 | `consent.granted`·`authorization_code.issued`가 있으면 사이트 쪽(리다이렉트 URI 일치, state) 문제 |
| 토큰 교환이 실패한다 | `token.issued`가 없다 → web 로그(`docker logs sandcorp-auth-web-1`)의 `/token` 응답 코드, 기밀 클라이언트면 시크릿(401 `invalid_client`), `token.code_reuse_detected` |
| 갑자기 다시 로그인하라 한다 | `token.reuse_detected`(리프레시 토큰이 유예(30초) 밖에서 두 번 쓰이거나, 이미 쓴 토큰을 **다른 클라이언트**가 내서 패밀리가 폐기됨 — 후자는 유예 안에서도 폐기이고 감사 기록의 `client_id`가 낸 쪽(패밀리 클라이언트가 아닌 쪽)이다. 아직 안 쓴 토큰을 다른 클라이언트가 낸 것은 거절만 하고 폐기·알람이 없다. 바로 앞에 `token.refresh_grace`가 많으면 클라이언트가 갱신을 동시에 오래 끌고 있다), `consent.revoked`, `token.revoked` |
| 사이트가 토큰을 거부한다 | `signing_keys list`(활성 키), 메타데이터의 `issuer`가 `https://auth.sandcorp.co.kr`인지(`SITE_URL`), 토큰 `aud`가 사이트의 resource URL인지 |

## 7. 알려진 제약

- 다른 앱에 알리는 로그아웃(front/back-channel)은 없다. 앱이 `end_session_endpoint`(`/end-session`, ADR 0008)로 보내야 이 서비스의 세션도 끝난다. 그렇지 않으면 `/logout`(로그인 후 첫 화면 버튼)이나 만료(로그인 후 7일)로 끝난다. 비밀번호 변경·TOTP 재설정도 열린 세션을 끝낸다.
- 계정은 대표 한 명뿐이다(`owner create`는 두 번 되지 않는다). OIDC 클레임은 `sub`·`name`·`preferred_username`·`email`·`email_verified`뿐이고 그룹·권한 클레임은 없다.
- DCR은 IP당 10회/시간, 토큰 엔드포인트(`/token`·`/revoke`)는 IP당 60회/분, 로그인은 IP당 실패 5회/15분이면 15분 차단, 계정 실패는 최대 60초 백오프.
- 액세스 토큰은 폐기할 수 없다(JWT, 10분 만료). 폐기는 리프레시 토큰·패밀리·동의 단위다.

## 8. 운영 compose를 로컬에서 끝까지 돌려 보기

배포 전 점검용. 이 저장소 루트에서:

```sh
cp .env.example .env
# 고칠 값: DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1
#          DJANGO_CSRF_TRUSTED_ORIGINS=http://127.0.0.1:18093
#          SITE_URL=http://127.0.0.1:18093
#          TRUST_X_FORWARDED_FOR=0
#          KIT_ENCRYPTION_KEYS·KIT_BLIND_INDEX_KEY=<새 키 묶음>, DJANGO_SECRET_KEY·DB_PASSWORD 아무 값(DB_HOST는 무시된다 — 로컬 MySQL로 덮인다)
#          AUTHLIB_INSECURE_TRANSPORT=1   ← 로컬 확인 때만(http로 /authorize·/token을 받게 한다). 운영 .env에는 절대 넣지 않는다
make prod-local                      # = COMPOSE_PROJECT_NAME=sandcorp-auth-local COMPOSE_FILE=docker-compose.prod.yml:docker-compose.prod-local.yml bash deploy/deploy.sh (로컬 MySQL 포함)
X="docker compose -p sandcorp-auth-local -f docker-compose.prod.yml exec web python manage.py"
$X signing_keys create
$X owner create --username farrar142 --password '<12자 이상>'
$X resources create --name 시험 --url https://example.com/site
$X clients create-confidential --name 시험 --redirect-uri https://example.com/cb --site-resource https://example.com/site
curl -s http://127.0.0.1:18093/.well-known/oauth-authorization-server   # issuer = http://127.0.0.1:18093
# 브라우저로 http://127.0.0.1:18093/login (127.0.0.1은 브라우저가 안전한 출처로 보므로 Secure 쿠키가 http에서도 붙는다)
# 워커 확인(#170): worker가 healthy이고 /readyz가 200이며 Outbox를 비우는지
docker compose -p sandcorp-auth-local -f docker-compose.prod.yml ps worker                  # healthy
docker compose -p sandcorp-auth-local -f docker-compose.prod.yml exec worker python manage.py worker_health && echo heartbeat-ok
curl -s -H 'Host: localhost' http://127.0.0.1:18093/readyz                                  # {"status":"ok","checks":{"db":"ok","outbox":"ok","worker":"ok","ops":"ok"}}
#   웹훅 소비: clients webhook으로 https://… 주소를 걸고 탈퇴를 시키면 Outbox 행이 pending → done으로 바뀐다
$X webhooks list                                                                              # outbox 줄(없으면 다 보냈거나 dead는 id= 로 보인다)
make prod-local-down                 # 볼륨까지 지운다
rm .env
```

이 절차를 처음 통과시킨 기록(DCR → 인가 → 동의 → 교환 → 리프레시 → 폐기 → admin 감사 로그)은 #12의 PR에 있다.

## 9. 소셜 로그인(Google·Kakao·GitHub) 콘솔 등록

일반 사용자(ADR 0003)는 Google·Kakao·GitHub로만 들어온다(#36, GitHub #91). 콘솔 등록과 `.env` 값은 조율자가 넣고, 넣은 뒤 재배포한다. 키가 비어 있는 제공자는 버튼이 숨겨질 뿐 나머지는 그대로 돈다. 지금 운영은 Kakao만 켠다(Google 보류, GitHub는 OAuth App 등록 뒤 켠다).

콜백(Redirect) URI는 `SITE_URL` + 아래 경로다. 운영은 이 경로를 그대로 등록한다.

- Google: `https://auth.sandcorp.co.kr/login/google/callback`
- Kakao: `https://auth.sandcorp.co.kr/login/kakao/callback`
- GitHub: `https://auth.sandcorp.co.kr/login/github/callback`

서비스는 세 제공자 모두 `state`(세션에 묶음, 10분·1회)와 PKCE S256을 쓰고, Google에는 `nonce`도 보낸다. Google `id_token`은 Google JWKS로 RS256 서명·`aud`(= `GOOGLE_CLIENT_ID`)·`azp`(있으면 `GOOGLE_CLIENT_ID`와 같아야 한다)·`iss`(`accounts.google.com`)·`exp`(시계 오차 30초까지 허용, 접근 토큰 규칙 T10과 같다)·`nonce`를 검사한다. 세 제공자 모두 토큰 응답에 `token_type`이 있으면 `bearer`(대소문자 무시)만 받는다(없으면 받는다). Kakao는 액세스 토큰으로 `/v2/user/me`를 읽는다(OIDC 아님). GitHub는 액세스 토큰으로 `api.github.com/user`(제공자 `sub` = 숫자 `id` — `login` 이름은 바뀔 수 있다)와 `/user/emails`(primary이면서 verified인 주소만 이메일로 쓰고, 없으면 이메일 없음)를 읽는다(OIDC 아님). 콜백 실패는 로그인 실패와 같은 IP 제한(`login`, 15분 5회)에 세고, 감사 로그 `login.social_failed`의 `reason`에 까닭이 남는다(`state_mismatch`·`id_token_nonce`·`id_token_aud`·`id_token_azp`·`id_token_expired`·`id_token_exp`(`exp`가 숫자가 아님)·`google_token_status_400`·`<제공자>_token_type`(`google_token_type`·`kakao_token_type`·`github_token_type` — 토큰 응답의 `token_type`이 bearer가 아님) 등). 사용자가 제공자 화면에서 취소한 것(`cancelled`)은 세지 않는다.

### Google — 보류

보류(2026-10-24 사용자 결정, Kakao 먼저). 어댑터·시험은 구현돼 있으나 `GOOGLE_CLIENT_ID`·`GOOGLE_CLIENT_SECRET`을 비워 두어 버튼·경로(`/login/google*` 404)가 꺼져 있다. 켤 때 콘솔 절차를 이 자리에 적는다(콜백 `https://auth.sandcorp.co.kr/login/google/callback`).

### Kakao (Kakao Developers) — codemit과 같은 비즈 앱을 쓴다

auth는 새 앱을 만들지 않고 codemit이 쓰는 **기존 카카오 비즈 앱**(표시 이름·아이콘 Sandcorp)을 공유한다. 카카오 회원번호(`id`)는 앱마다 다르므로, 같은 앱을 써야 나중에 codemit 회원을 auth로 옮길 때 같은 회원번호로 외부 신원을 이어 붙일 수 있다(외부 신원의 제공자 `sub` = 회원번호 10진 문자열). 기존 설정은 지우지 않고 더하기만 한다.

1. (완료, 2026-10-24) **카카오 로그인 → Redirect URI**에 `https://auth.sandcorp.co.kr/login/kakao/callback` 추가. 이 경로는 코드에 고정돼 있으니 바꾸지 않는다(`SITE_URL` + `/login/kakao/callback`).
2. (완료) **동의항목**: 닉네임·카카오계정(이메일) 「필수 동의」 확인. auth는 이 둘 말고는 읽지 않는다. 이메일이 없는 카카오 계정처럼 이메일이 오지 않아도 계정은 만들어진다(이메일 없음).
3. Web 플랫폼 사이트 도메인 등록은 **필요 없다**(지금 카카오는 Redirect URI만으로 된다).
4. 키는 **기존 비즈 앱 것을 재사용**한다: 앱 키의 **REST API 키** → `KAKAO_CLIENT_ID`, 보안의 **Client Secret** 코드 → `KAKAO_CLIENT_SECRET`. Client Secret은 **재발급하지 않는다**(재발급하면 codemit도 함께 바꿔야 한다).

### GitHub (GitHub OAuth App) — #91

1. GitHub → Settings(조직 앱이면 조직 Settings) → Developer settings → **OAuth Apps** → New OAuth App. Application name `Sandcorp`, Homepage URL `https://auth.sandcorp.co.kr`, **Authorization callback URL** `https://auth.sandcorp.co.kr/login/github/callback`(코드에 고정 — `SITE_URL` + `/login/github/callback`). Device Flow는 켜지 않는다.
2. 만든 앱의 **Client ID** → `GITHUB_CLIENT_ID`, **Generate a new client secret** → `GITHUB_CLIENT_SECRET`(한 번만 보인다).
3. 권한은 앱 설정이 아니라 요청 scope로 정해진다: `read:user user:email`. auth는 `/user`와 `/user/emails`만 읽는다.
4. GitHub App이 아니라 OAuth App이다(사용자 신원만 필요하고 저장소 권한이 없다). PKCE S256은 OAuth App에서도 받는다 — 콘솔에서 따로 켤 것은 없다.

### 넣은 뒤 확인

1. `.env`에 `KAKAO_CLIENT_ID`·`KAKAO_CLIENT_SECRET`(GitHub를 켤 때는 `GITHUB_CLIENT_ID`·`GITHUB_CLIENT_SECRET`도)을 넣고 재배포한다(Google 두 값은 비워 둔다).
2. 일반 사용자를 받는 사이트의 클라이언트(3절 「새 사이트 붙이기」)나 「모든 AI 앱까지」인 리소스의 연 스코프를 요청한 AI 앱(3절, #231)의 `/authorize`로 가면 로그인 화면에 「Kakao로 계속하기」가 보인다(Google은 보류라 없다). 일반 사용자를 받지 않는 요청이나 `/login`을 바로 열면 비밀번호 폼만 보인다.
3. 각 버튼으로 끝까지 로그인해 본 뒤 admin의 감사 로그에 `member.created`·`login.social_succeeded`가 남는지 본다. 실패하면 `login.social_failed`의 `reason`을 본다(`google_token_status_400`·`kakao_token_status_401`·`github_no_access_token`이면 대개 Redirect URI나 시크릿 불일치).

## 10. 약관 문서(#37)

일반 사용자는 「Sandcorp 계정 이용약관」(`terms`)과 「개인정보 수집·이용」(`privacy`) 현재 버전에 모두 동의하고 만 14세 이상을 확인해야 「활성」이 되어 코드·토큰을 받는다(대표는 대상 아님). 동의는 사용자·문서 버전·시각·14세 확인으로 `accounts.TermsAgreement`에 남고, admin 「약관 동의」에서 읽기만 한다. 감사 `terms.agreed`.

**종류마다 시행 중인 버전이 하나도 없으면 아무도 동의할 수 없어 일반 사용자 가입이 막힌다**(동의 화면이 503 「지금은 가입을 받을 수 없습니다」). 그래서 일반 사용자를 받는 사이트를 잇거나 리소스를 열기 전에 첫 버전을 넣는다. 데이터 마이그레이션으로 넣지 않는 까닭: 문서 주소와 시행일은 privacy-and-terms에 본문이 게시된 뒤에야 정해지고, 운영자가 정하는 값이기 때문이다.

본문은 `sandcorporation/privacy-and-terms`(GitHub Pages, 앱별 폴더 + 문서 이름 폴더, 같은 주소를 덮어쓰고 게시일은 본문에 적는다)에 먼저 게시한다. 이 서비스는 주소만 갖는다. 주소 형식은 그 저장소 관례대로 `https://sandcorporation.github.io/privacy-and-terms/account/terms/`·`…/account/privacy/`로 한다.

```sh
docker exec -it sandcorp-auth-web-1 python manage.py terms add --kind terms \
  --doc-version 2026-11 --effective 2026-11-01 \
  --url https://sandcorporation.github.io/privacy-and-terms/account/terms/
docker exec -it sandcorp-auth-web-1 python manage.py terms add --kind privacy \
  --doc-version 2026-11 --effective 2026-11-01 \
  --url https://sandcorporation.github.io/privacy-and-terms/account/privacy/
docker exec -it sandcorp-auth-web-1 python manage.py terms list   # 두 줄 모두 * 이면 된 것
```

- 버전 이름은 자유 문자열(종류마다 유일). 게시일과 맞춰 `YYYY-MM`을 권한다.
- 약관을 바꿀 때: privacy-and-terms 본문(같은 주소)을 고치고 게시일을 바꾼 뒤, 새 버전을 시행일과 함께 등록한다. 시행일 전에는 옛 버전이 현재 버전이다. 시행일(Asia/Seoul 날짜)부터 기존 일반 사용자는 다시 동의할 때까지 새 토큰·리프레시를 받지 못한다 — 앱은 로그인으로 돌아오고, 로그인·`/authorize`가 동의 화면을 먼저 보인다.
- 같은 주소를 덮어쓰므로 옛 버전의 본문은 privacy-and-terms의 git 기록이 원본이다.

## 11. 탈퇴·웹훅·보유 기간(#39, ADR 0004)

일반 사용자가 「내 계정 → 계정 탈퇴」에서 「탈퇴합니다」를 입력하면 그 즉시 비활성(로그인·`/authorize`·`/token`·`/userinfo` 거절)되고, 모든 세션·동의·리프레시 토큰이 끝나며, 소셜 로그인 연결이 풀리고(같은 소셜 계정으로 오면 새 계정이 된다) 등록한 패스키가 지워진다. 그 사용자의 감사 기록 IP는 지워진다. 감사 `member.withdrawn`. 복구 절차는 없다.

### 주기 실행(cron)

키트 워커(`worker` 컨테이너, #170)가 뜨기 전까지 주기 실행은 운영 호스트의 crontab이 맡는다(Jenkins는 main push 때 배포만). 워커 전환 뒤에는 아래 「워커 전환 뒤 cron 줄 지우기」대로 줄을 지운다. 컨테이너 이름은 0절의 것.

```cron
# sandcorp-auth: 웹훅 전송(5분마다), 보유 기간 정리(매일 04:10 KST)
*/5 * * * * docker exec sandcorp-auth-web-1 python manage.py webhooks deliver >> /var/log/sandcorp-auth-cron.log 2>&1
10 4 * * *  docker exec sandcorp-auth-web-1 python manage.py members purge >> /var/log/sandcorp-auth-cron.log 2>&1
```

- 웹훅(`user.deleted`·`user.merged`)은 키트 Outbox(topic `auth.webhook`, #169)에 쓰이고 키트 워커가 보낸다. `webhooks deliver`는 「옛 표(`WebhookDelivery`)의 보낼 때가 된 전송 한 번(최대 `--limit` 100건) + 키트 워커 한 바퀴(`kit_worker --once`와 같은 일 — Outbox 뒤에 등록된 주기 작업(`auth.members_purge`)도 due면 같이 돈다, 멱등; 박동은 쓰지 않는다)」를 돈다 — 워커 컨테이너가 뜨기 전(#170)에는 이 cron 줄이 전송 주체다. 겹쳐 돌아도 한 전송을 두 번 보내지 않는다(행 잠금·임대).
- 재시도 간격은 키트 표다: 실패하면 1분·5분·15분·1시간·3시간·6시간·12시간 뒤 다시 보내고 8번째도 실패하면 `dead`(옛 표는 5분~24시간이었다). 사설망·443 아닌 포트·https 아닌 URL은 관문이 거절해 **다시 시도하지 않고 곧바로 `dead`**다. 임대가 끝난 `sending` 행(보내다 죽은 워커)은 같은 `event_id`로 다시 보낸다(받는 쪽이 멱등). `dead`·`unknown`은 `webhooks list`에 보이고, 사이트 쪽을 고친 뒤 `webhooks list`의 `id=…`로 키트 `kit_outbox requeue <id>`를 돌려 다시 큐에 넣을 수 있다. 끝난 행은 30일 뒤 `members purge`가 지운다.
- **옛 표 비우기**: 옛 표는 새 행이 안 생기고 `deliver`가 남은 행만 보내 줄다가 0이 된다. 확인은 `webhooks list`에서 `legacy`로 시작하는 줄이 없는 것. 다음 티켓에서 옛 코드를 지운다.
- **되돌리기(#169·#170 이전 판으로) 순서**: 이전 이미지에는 `auth.webhook` 처리기가 없어서, 그 이미지로 워커가 뜨면 Outbox의 대기 행을 곧바로 `dead`(`처리기 없음`)로 끝낸다. 그래서 워커를 먼저 내린다.
  1. 워커·cron 정지: `docker compose -p sandcorp-auth -f docker-compose.prod.yml -f docker-compose.oracle.yml stop worker`(Jenkins 워크스페이스에서)와 `webhooks deliver` cron 줄 주석.
  2. 이전 판 배포. ⓐ `ROLLBACK_SHA`(production의 새 `deploy.sh`): 이미지에 `worker_health`가 없으면 스크립트가 알아서 `worker`를 내리고 건너뛴다(`== 이 이미지에는 worker가 없다` 줄). ⓑ main에 revert PR(옛 `deploy.sh`·compose): 옛 스크립트는 워커를 모르므로 남은 컨테이너를 직접 내린다 — `docker rm -f sandcorp-auth-worker-1`.
  3. **새 이미지로 일회용 컨테이너**를 띄워 `docker run --rm --env-file <.env> <새 이미지> python manage.py webhooks rollback-export`(먼저 `--dry-run`). Outbox의 대기·전송 중·`unknown` 행과, 이전 이미지가 처리기가 없어 `dead`로 끝낸 행(`처리기 없음`)을 한 트랜잭션에서 옛 표로 옮기고(`event_id`가 이미 있으면 건너뜀, `done`은 안 옮김) 옮긴 행은 Outbox에서 지워 두 번 보내지 않게 한다. 보내려다 실제로 실패해 `dead`가 된 행은 `--include-dead`를 줄 때만 옮긴다. 일회용 컨테이너는 DB 접속용 `.env`만 필요하고 포트를 열지 않는다.
  4. cron 줄 복구 — 이전 코드의 `webhooks deliver`가 옛 표를 보낸다.
- `members purge`는 키트 주기 작업 `auth.members_purge`(매일 04:10 KST, `core/jobs.py`)로도 등록돼 있다(#167). 그 작업은 키트 워커(`kit_worker`)가 돌리므로 **워커 컨테이너가 뜨기 전에는 안 돌고 위 호스트 cron이 그대로 정리한다**. 둘이 같이 돌아도 같은 함수라 나중 쪽은 지울 것이 없다. 등록·이력 보기: `python manage.py kit_jobs list|history`, 지금 한 회차: `kit_jobs run auth.members_purge`. 요 줄의 호스트 cron은 워커가 뜨고 확인된 뒤 지운다.
- 지우는 대상·기간은 코드의 정책 표(`services/withdrawal.py` `POLICIES`)가 정한다. `members purge`의 출력 줄과 주기 작업 결과(`members=… audit_events=…`)가 그 표의 정책마다 한 줄·한 항목이다 — 기간을 바꾸려면 표의 기간(과 위 보유 표·ADR 0004)을 함께 고친다.
- `members purge`는 몇 번 돌려도 같다. 먼저 `--dry-run`으로 대상(`sub` 목록·건수)을 볼 수 있다. cron을 며칠 놓쳐도 다음 실행이 밀린 것을 지운다 — 다만 약관이 「30일 뒤 삭제」라 하루 넘게 놓치지 않게 로그를 본다.

### 워커 전환 뒤 cron 줄 지우기(#170, 운영 담당)

`deploy.sh`는 워커를 web과 같은 이미지로 교체하고 `/readyz`를 확인한다. 첫 배포 뒤 이 순서로 호스트 crontab을 정리한다. 그 사이 cron과 워커가 같이 도는 것은 안전하다(전송은 행 잠금·임대와 `event_id` 멱등, `members purge`는 같은 함수라 멱등).

1. 박동 확인: `docker ps`에서 `sandcorp-auth-worker-1`이 `healthy`이고, `curl -s -H 'Host: <DJANGO_ALLOWED_HOSTS 첫 값>' http://172.17.0.1:18093/readyz`(또는 `docker exec sandcorp-auth-web-1 python …`)가 200·`"worker":"ok"`다. 몇 분 뒤에도 같다.
2. `members purge` 줄은 그 뒤 바로 지운다(`auth.members_purge` 주기 작업이 04:10 KST에 돈다; 첫 실행 뒤 `kit_jobs history`로 확인).
3. `webhooks deliver` 줄은 **`webhooks list`에 `legacy`로 시작하는 줄이 하나도 없을 때만** 지운다 — 옛 표를 비우는 주체가 이 줄이다(전송은 약 2일이면 끝난다). `outbox` 줄은 워커가 보내므로 상관없다. 옛 표가 비면 지우고, 그동안 `deliver`가 워커 한 바퀴도 같이 돈다.
4. 되돌릴 때(워커가 죽어 있을 때 포함)는 위 줄을 다시 켜면 된다.

### 웹훅 붙이기(사이트마다)

1. 사이트가 받는 엔드포인트를 만든다(검증 규칙 `docs/resource-server-token-validation.md` 11절).
2. `docker exec -it sandcorp-auth-web-1 python manage.py clients webhook --client-id=<id> --url https://<사이트>/…` → 출력된 `webhook_secret`을 사이트 env에 넣는다(다시 볼 수 없다).
3. `clients list`의 마지막 열이 `webhook=<주소>`인지 본다.
4. 비밀이 샜으면 `--rotate-secret`(옛 비밀 즉시 무효), 웹훅을 끄려면 `--remove`.

웹훅은 그 사용자가 **한 번이라도 동의한** 클라이언트에만 간다. `KIT_ENCRYPTION_KEYS`에서 아직 쓰이는 키를 빼면 웹훅 비밀을 열 수 없어 모두 다시 발급해야 한다(`secrets status`로 먼저 확인).

### 계정 합치기(#100)

같은 사람의 일반 사용자 계정을 대표 계정에 합친다(대장이 실행한다). 하위 서비스 데이터는 지우지 않고 옮긴다.

1. `docker exec sandcorp-auth-web-1 python manage.py members merge --from <m_…> --into farrar142 --dry-run` — 옮길 소셜 로그인·패스키·앱 동의·폐기할 패밀리·세션·약관 동의 기록·`user.merged` 웹훅 건수만 찍는다. 아무것도 바꾸지 않는다.
2. 대표에 **같은 제공자**의 소셜 로그인이 이미 있으면 「합치지 않았습니다: … already has a login of kakao」로 멈춘다(종료 코드 1, 바뀐 것 없음). 대표 쪽 연결을 「내 계정」에서 해제한 뒤 다시 돈다.
3. `--dry-run`을 빼고 실행한다. 한 트랜잭션: 소셜 로그인·패스키 → 대표(패스키는 합쳐 10개를 넘으면 멈춘다 — 아래 「패스키」), 앱 동의 → 대표(대표에 같은 앱·리소스 동의가 있으면 스코프를 합침), 그 계정의 리프레시 토큰 패밀리 폐기(`account_merged`)·세션 삭제, 동의했던 클라이언트 중 웹훅이 있는 곳에 `user.merged {from_sub, to_sub}` 대기열(`user.deleted`는 보내지 않는다), 계정 삭제.
4. 약관 동의 기록은 계정과 함께 지워진다(대표는 약관 대상이 아니다). 무엇에 언제 동의했는지는 감사 `member.merged`의 `terms_agreed`에 남아 감사 기록 보유 기간(1년)을 따른다. 그 계정의 옛 감사 기록(`actor`=옛 `sub`)도 그대로 1년.
5. 워커(또는 5분 안에 cron의 `webhooks deliver`)가 보낸다. `webhooks list`로 확인. 받는 쪽 규격은 `docs/resource-server-token-validation.md` 11절 「계정 합치기」.

### 패스키(#210)

- 설정은 `WEBAUTHN_RP_ID`·`WEBAUTHN_ORIGIN`(1절)뿐이고 둘 다 비워 두면 `SITE_URL`에서 나온다. 패스키는 등록된 rp id에만 쓰인다: **운영에서 `SITE_URL`의 호스트나 `WEBAUTHN_RP_ID`를 바꾸면 등록된 패스키가 모두 못 쓰게 된다**(대표는 비밀번호+TOTP로, 일반 사용자는 소셜 로그인으로 들어와 다시 등록한다 — 복구 코드는 없다). 도메인을 옮기는 일이 아니면 바꾸지 않는다.
- 로컬 확인(8절)에서 `SITE_URL`이 IP 주소(`127.0.0.1`·`172.17.0.1` …)이면 rp id가 IP라 브라우저가 패스키를 받지 않는다. 패스키까지 보려면 `localhost`로 띄운다(`SITE_URL=http://localhost:18093`, `DJANGO_ALLOWED_HOSTS`·`DJANGO_CSRF_TRUSTED_ORIGINS`도 그에 맞춘다).
- 계정 합치기(위 「계정 합치기」)는 일반 사용자의 패스키를 대표 계정으로 옮긴다(각 패스키는 제 `user_handle` 그대로). 합쳐 10개를 넘으면 「합치지 않았습니다」로 멈추고 아무것도 바꾸지 않는다(`--dry-run`도 같은 판정) — 대표나 그 계정 쪽을 「내 계정」에서 지워 개수를 줄인 뒤 다시 돈다. **옮겨진 패스키는 대표 로그인과 step-up(앱의 `패스키로 step-up 대신`이 켜진 곳)을 대신하게 된다**: 합치기 전에 그 일반 사용자 계정의 패스키가 본인 기기의 것인지 확인하고, 모르는 것이 있으면 합친 뒤 대표 「내 계정」에서 지운다.
- 탈퇴(11절)는 그 일반 사용자의 패스키를 곧바로 지운다(외부 신원과 같은 때). `user.merged`·`user.deleted` 웹훅의 모양은 그대로다.
- 감사 기록: `passkey.added`·`passkey.renamed`·`passkey.removed`·`login.passkey_succeeded`·`login.passkey_failed`(상세는 pk·사유만, 이름·credential id 원문은 없다). `member.merged`의 상세에 옮긴 패스키 개수 `passkeys`가 더해진다.

### 보유 기간

| 무엇 | 언제 지우나 |
|---|---|
| 탈퇴 계정의 이메일·이름·약관 동의·앱 동의 | 탈퇴 30일 뒤 `members purge` (`sub`·탈퇴 시각·상태는 묘비로 남는다) |
| 탈퇴 계정의 소셜 로그인 연결·패스키 | 탈퇴 즉시 |
| 탈퇴 계정의 감사 기록 IP | 탈퇴 즉시(기록은 남는다) |
| 감사 기록 | 생성 1년 뒤 `members purge`(대표 포함 전체) |
| 끝난 웹훅 전송 | 옛 표는 만든 지 30일 뒤, Outbox 행은 끝난 지(`done`·`dead`·`unknown`) 30일 뒤 `members purge`. 대기·전송 중 행은 남는다 |
| 요청 제한 카운터(IP) | 하루 넘게 쉬면 `members purge` |

## 12. 오류 수집(GlitchTip, #78)

운영 오류(5xx·처리되지 않은 예외)는 자체 GlitchTip(주소는 DSN에 들어 있다 — `<glitchtip-host>`, 프로젝트 `auth-backend`)으로 간다. 코드는 `backend/core/observability.py`.

- **DSN**: 운영 `.env`의 `SENTRY_DSN_BACKEND=` 줄(값은 work의 `~/.cache/sandcorp-briefs/glitchtip-dsn/auth.env`의 `GLITCHTIP_DSN_BACKEND`). compose가 컨테이너 env `SENTRY_DSN`으로 넘긴다. 비어 있으면 SDK가 꺼진다(dev·시험·`make prod-local`은 비운다). 운영 `.env` 쓰기는 대장 몫이다. 값을 화면·로그·이슈에 적지 않는다.
- **release**: Jenkins 배포가 이미지 태그의 커밋 sha(40자)를 `SENTRY_RELEASE`로 넘긴다(`Jenkinsfile`, compose `SENTRY_RELEASE: ${SENTRY_RELEASE:-}`). 되돌리기(`ROLLBACK_SHA`)면 그 sha다.
- **environment**: 늘 `production`.
- **보내지 않는 것**: 요청 본문, 쿠키, `Authorization`·`Cookie`·`X-CSRFToken`·`X-Forwarded-For` 헤더, 프레임 지역 변수, 사용자 정보(id 말고), 쿼리 값(`response_type`·`client_id`·`scope`·`resource`·`grant_type`·`prompt` 말고 — `code`·`state`·`nonce`·`next`는 가린다). 예외·로그 메시지 속 JWT·`Bearer`/`Basic` 값·이메일·긴 토큰 모양은 `[Filtered]`가 된다.
- **버리는 것**: 404·403·`SuspiciousOperation`(`DisallowedHost` 포함)·4xx 상태 예외, `django.security.*` 로그, `manage.py shell`에서 손으로 친 명령의 예외.
- **연동 확인**: 배포 뒤 `docker exec sandcorp-auth-web-1 python manage.py glitchtip_test` → `GlitchTipOnboardingTest("연동 시험 auth <날짜>")` 한 건과 이벤트 id를 찍는다. DSN이 없으면 종료 코드 1. GlitchTip에서 release가 배포 sha, 환경이 `production`인지 본다. 확인 뒤 그 이슈는 해결로 표시한다.
- **진단 자동화**: work의 Orca 자동화 「GlitchTip prod 오류 진단 — auth」가 1분마다 `~/workspace/ops-shared/glitchtip/pick.py --service auth --projects auth-backend`로 미해결 production 오류를 하나 집어 진단만 해 대장 메일함에 `[운영] auth …`로 보낸다(고치지 않는다).

## 13. 대표 소셜 로그인과 관리 step-up(#100)

대표 계정도 「내 계정」(`/account`)에서 카카오·GitHub·Google 로그인을 연결·해제할 수 있다(비밀번호+TOTP로 들어온 세션에서만; 대표는 마지막 연결도 해제할 수 있다). 다른 계정(일반 사용자)에 이미 연결된 소셜 로그인은 연결되지 않는다 — 그때는 11절 「계정 합치기」.

- 소셜 로그인으로 들어온 대표 세션은 `sub`=대표(`farrar142`)로 **일반 사용자가 받을 수 있는 요청만** 받는다: 관리자가 등록한 클라이언트에서 일반 사용자가 받을 수 있고(사이트 리소스와 요청한 리소스가 열려 있음) 스코프가 그 리소스의 일반 사용자 스코프 안(스스로 등록한 AI 앱(#231)은 늘 step-up이다). 그런 코드·토큰에는 `amr: ["fed"]`가 실린다(사이트 규칙 `docs/resource-server-token-validation.md` T12·A4).
- 관리 화면(`/<DJANGO_ADMIN_PATH>`), 대표 전용 클라이언트·스코프(`admin`·`editor`, 일반 사용자를 받지 않는 클라이언트의 `login` 등), 「내 계정」의 연결·해제는 **최근 비밀번호+TOTP**가 있어야 열린다. 소셜 세션이면 비밀번호+TOTP 화면(`/login?next=…`)으로 보낸 뒤 원래 곳으로 돌아온다.
- 「최근」은 그 세션이 비밀번호+TOTP를 거친 뒤 `SESSION_AGE_SECONDS`(기본 7일) 안. 소셜 로그인은 이 표시를 지운다. 배포 직후에는 기존 세션에 표시가 없으므로 관리 화면에서 한 번 더 비밀번호+TOTP를 묻는다.
- 소셜 세션 코드로 받은 리프레시 토큰은 갱신해도 `amr: ["fed"]`이고, 그 사이 일반 사용자를 받지 않는 사이트 리소스로 바꾸거나 리소스의 값을 내리면 `/token`에서 `invalid_grant`.


## 14. sandcorp-kit(공용 Django 키트, #163)

인프라 조각(시각·난수·외부 호출 관문·주기 작업)만 키트 `sandcorp-kit`이 맡는다. 인가 서버·계정·토큰·서명·요청 제한은 이 앱 것 그대로다.

- **의존**: `backend/pyproject.toml`의 `[tool.uv.sources]`가 공개 저장소 `sandcorporation/sandcorp-kit`의 `django/` 하위 패키지를 https git으로 받는다(자격증명·build-args 없음). 판은 키트 태그 `django-vX.Y.Z`(지금 `django-v0.5.0`)로 고정한다. 이미지 build 단계에만 `git`이 들어간다(runtime 이미지에는 없다).
- **켜진 모듈**: `sandcorp_kit.core`·`sandcorp_kit.jobs`(주기 작업, 새 테이블 `kit_jobs_*`; 웹훅 전송은 jobs에 없다)(단일 테넌트, `SANDCORP_KIT = {"TENANCY": "single"}`). 새 테이블은 앱 라벨 `kit_core`로 추가된다(기존 테이블 무변경). `default` 테넌트 한 행은 키트가 처음 필요로 할 때 만든다.
- **0.4.0(#185)**: 켠 모듈(core·jobs)에는 새 마이그레이션이 없다(0.4.0의 새 마이그레이션은 storage·documents·payments·privacy·notify·auth 앱 것이고 이 앱은 그 앱을 켜지 않는다). 새 설정·키도 필요 없다 — 웹훅 비밀·암호화 키(`KIT_ENCRYPTION_KEYS` 등)는 `kit_notify`를 쓸 때만이고, 이 앱의 웹훅은 jobs Outbox다. 시스템 점검은 `check`가 이슈 없음, `check --deploy`는 위 의도한 셋(W005·W008·W021)뿐이다.
- **0.5.0(#163 #174–#177)**: core·jobs에는 새 마이그레이션이 없고 운영 `.env`에 바뀔 것도 없다. 0.5.0의 새 설정(`AUTH["REFRESH_REUSE_GRACE"]`·`TRUSTED_ISSUERS[…]["typ"]`·`["check_nbf"]`)과 점검 `kit_auth.E006`–`E008`은 키트 `auth` 앱의 것이고 이 앱은 그 앱을 켜지 않는다(인가 서버·토큰 검증은 키트로 바꾸지 않는다) — 리프레시 유예는 앱 자신의 `REFRESH_TOKEN_REUSE_GRACE_SECONDS`(기본 30)가 그대로 맡는다. `check`·`check --deploy` 결과는 0.4.0과 같다.
- **되돌리기**: 코드만 옛 이미지로 돌리면 된다(옛 코드는 새 테이블을 쓰지 않는다). 테이블까지 지우려면 `manage.py migrate kit_core zero` — Outbox 행이 없을 때만.
- 키트 `/healthz`(프로세스)·`/readyz`(DB·Outbox 적체·워커 박동 90초·운영 설정)는 라우팅돼 있다(#170). `/readyz`는 **배포 뒤 확인 전용**이라 `deploy.sh`가 워커 교체 뒤에 한 번 부르고, 워커가 아직 안 뜬 상태에서는 503(`worker: stale`)이 정상이다. web 컨테이너의 healthcheck는 `/api/health`(DB 왕복만) 그대로다 — 워커가 먼저 안 뜬 배포에서 web이 영원히 unhealthy가 되지 않게 한다. 호스트 헤더는 `DJANGO_ALLOWED_HOSTS` 첫 값.

### 웹훅 URL 점검(`webhooks check-urls`)

웹훅 송신은 키트 외부 호출 관문(#169)을 지나므로 **https·443 포트·공인 주소**가 아닌 URL은 막힌다(사설망·루프백·443 아닌 포트는 새로 막히는 것; `clients webhook`·admin도 443이 아닌 포트는 거절한다). 막힌 URL로 가는 전송은 재시도 없이 곧바로 `dead`가 되므로 URL을 옮긴 뒤 점검한다.

```sh
docker exec sandcorp-auth-web-1 python manage.py webhooks check-urls
# <client_id>	OK
# <client_id>	BLOCKED(port)        ← 이유: scheme · port · host · userinfo · private_address · dns
```

막히는 URL이 하나라도 있으면 종료 코드 1이다. 그 사이트의 웹훅 URL을 443 공인 주소로 옮긴 뒤(`clients webhook --client-id=<id> --url …`) 모두 `OK`가 될 때까지 다시 돌린다. 이 명령은 DNS 이름만 풀고 요청은 보내지 않는다.
