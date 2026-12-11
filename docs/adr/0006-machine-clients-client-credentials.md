# 0006. 서비스 간 호출은 client_credentials 기계 클라이언트로, 표시는 `acct=machine`

- 상태: 채택 (2026-11-06, #76)

## 배경

promptlab의 Windows 끝에서 끝 스모크(Jenkins Windows 노드)가 사람 로그인 없이 운영 promptlab(리소스 `https://promptlab.sandcorp.co.kr/api`)에 응시·제출해야 한다. 지금까지 `/token`은 사람(대표·일반 사용자)의 동의에서 나온 코드·refresh token만 받았고 `client_credentials`는 거절했다. 대표 결정(2026-11-06): client_credentials 기계 클라이언트, 스모크는 운영의 시험 전용 조직에서만 제출.

## 결정

1. **클라이언트 종류 `machine`을 더한다.** 관리 명령 `clients create-machine`으로만 만들고(DCR·CIMD·admin 추가 화면 없음), 리소스 하나(`machine_resource`)와 그 리소스의 스코프 이름 목록(`machine_scopes`)에 묶는다. 시크릿 규칙은 기밀 클라이언트와 같다(한 번만 출력, 해시 저장, `rotate-secret`).
2. **`grant_type=client_credentials`는 기계 클라이언트에만 연다**(`Client.check_grant_type`). 기계 클라이언트는 그 밖의 그랜트와 `/authorize`를 쓰지 못한다. 공개·동적·CIMD·기밀 클라이언트의 거절은 그대로다. 발급은 묶인 리소스·스코프 안에서만, 사용자 없음, refresh token 없음, 수명은 다른 액세스 토큰과 같은 10분.
3. **사람과 기계의 구분은 기존 계정 종류 클레임 `acct`에 값 `"machine"`을 더해서 한다.** `sub`는 `client:<client_id>`(대표 username·`m_` + ULID와 겹치지 않는다). 새 클레임(`client_kind` 등)을 만들지 않은 까닭: 지금 사이트들의 검증 규칙이 이 토큰을 **고치지 않아도** 거부한다 — 대표 전용 사이트는 T11(`sub` ≠ 대표), 일반 사용자를 받는 사이트는 A2(`acct` ≠ `"member"`)에 걸린다. 새 클레임이면 그것을 모르는 사이트가 `sub`만 보고 판단할 여지가 남는다.
4. 기계 토큰을 받는 자리는 검증 규칙 M1~M3(`docs/resource-server-token-validation.md` 12절)을 따르고, 받을 `client_id` 목록을 사이트 설정으로 둔다. 그 클라이언트가 무엇을 할 수 있는지는 사이트가 정한다.

## 검토한 대안

- **대표 계정의 장기 refresh token을 스모크에 심기**: 사람의 권한 전체가 CI 노드에 놓인다. 기계 클라이언트는 리소스·스코프 하나로 좁고, 끊어도 대표 로그인에 영향이 없다.
- **`client_kind` 같은 새 클레임**: 3번의 까닭으로 고르지 않았다.
- **기밀 클라이언트에 client_credentials를 함께 열기**: 사이트 관리 화면 로그인용 시크릿이 사람 없이 토큰을 받는 데까지 쓰이게 된다. 용도를 갈라 둔다.

## 결과

- 리소스 서버 쪽 공용 패키지 `sandcorp-authkit`에는 아직 기계 토큰 검증 함수가 없다. 처음 쓰는 사이트(promptlab) 쪽 티켓에서 더한다.

## 덧붙임: 지정한 리소스의 기계 토큰은 RS256으로 서명한다 (#223, 2026-12-12)

바깥 서비스(워크로드 신원 연합)가 우리 기계 토큰을 신원으로 받으려 하는데, 그쪽은 RS/ES/PS 서명만 받고 EdDSA를 받지 않는다. 그쪽이 요구하는 것(머리 `kid`, `sub`·`iat`·`exp`, `exp-iat` ≤ 1시간, `iss` 바이트 일치, `jti` 한 번)은 우리 기계 토큰이 이미 맞다. 서명 알고리즘만 다르다.

1. **서명 키에 알고리즘을 둔다**(`SigningKey.algorithm`: EdDSA·RS256, 기존 행 EdDSA). 알고리즘마다 활성 키가 하나다(유일 제약의 표지 칼럼이 알고리즘별 값). RS256 키는 RSA 3072비트, 개인키는 PKCS#8 DER을 지금 seed와 같은 봉인(`pack`/`open_sealed`)으로 둔다. `signing_keys create|rotate --algorithm RS256`, 기본은 EdDSA라 옛 사용법은 그대로다. JWKS에는 활성 키와 회전 유예 안의 옛 키가 알고리즘 상관없이 함께 실린다.
2. **리소스마다 기계 토큰 알고리즘을 정한다**(`Resource.machine_token_alg`, 기본 EdDSA, `resources machine-token-alg`). RS256으로 정한 리소스의 `client_credentials` 토큰만 RS256 키로 서명한다. 사람 토큰·refresh·ID 토큰·userinfo 검증은 EdDSA 그대로다. RS256 활성 키가 없으면 `NoActiveSigningKey`(서버 오류)이고 조용히 EdDSA로 서명하지 않는다 — 받는 쪽이 EdDSA를 못 받는 것이 이 기능의 까닭이라 대신 서명하면 실패가 먼 곳에서 터진다.
3. **디스커버리 문서는 바꾸지 않는다.** `id_token_signing_alg_values_supported`는 OIDC Discovery에서 ID 토큰의 알고리즘 목록이고, ID 토큰은 계속 EdDSA뿐이다. RFC 8414에는 액세스 토큰 서명 알고리즘을 알리는 필드가 없고(액세스 토큰은 자원 서버와 JWKS로 약속한 값이다) 거기에 RS256을 더하면 사람 로그인 클라이언트가 ID 토큰을 RS256으로 기대하게 된다. 그래서 사람 로그인 클라이언트가 보는 값은 그대로다.
4. **EdDSA 검증기는 고치지 않는다.** 사이트 검증 규칙 J3은 `kty=OKP`·`crv=Ed25519`가 아닌 JWKS 키를 버린다(참조 구현 `reference_validator`, 키트 벡터가 같다). `/userinfo`의 검증도 `kty=RSA` 키를 버린다.

운영 순서: RS256 키 만들기 → 리소스 지정 → 기계 클라이언트 만들기(`docs/operations.md` 2절). 마이그레이션 `oauth.0021`은 `oauth_signingkey`·`oauth_resource`만 바꾸고(사용자·동의·토큰 표는 그대로), 되돌리면 RS256 키 행을 지운다. **코드(이미지)만 0021 이전으로 되돌리면 안 된다** — 활성 RS256 키가 남은 채 옛 이미지가 뜨면 옛 `active_signing_key()`(정렬 없는 `filter(active=True).first()`)가 RSA 행을 집어 `Ed25519PrivateKey.from_private_bytes`가 실패하고 모든 토큰 발급이 500이 된다. 이전 판으로 돌리기 전에 `migrate oauth 0020`으로 RS256 행을 먼저 지운다(`docs/operations.md` 2절). `resources machine-token-alg --alg RS256`은 활성 RS256 키가 없으면 거절한다.
