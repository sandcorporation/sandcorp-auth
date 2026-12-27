# 0003. 단일 대표 → 대표 + 일반 사용자, 소셜 로그인 전용

- 상태: 채택 (2026-10-24, #35, 스펙 #34)

## 배경

sandcorp-auth는 대표 한 명만 쓰는 인증 서비스였고, 사이트(portfolio, Foresight, metrics, MCP)는 검증 규칙 T11(`sub == AUTH_OWNER_SUB`)로 대표만 받는다. Sandcorp Flow(셀프 가입 SaaS)를 시작으로 일반 사용자를 받는 앱이 늘어나므로, 앱마다 계정을 두지 않고 auth가 하나의 「Sandcorp 계정」으로 통합 인증한다(사용자 결정 10개, #34). 가입은 Google·Kakao 소셜 로그인만 받고 비밀번호와 메일은 다루지 않는다. 앱별 권한(테넌트·역할·초대)은 각 앱이 `sub`를 키로 관리한다.

## 결정

1. **계정 종류는 둘이다.** 대표(owner)는 지금 그대로(비밀번호+TOTP, `sub=farrar142`, `manage.py owner`). 일반 사용자(member)는 Django `User` + `accounts.Member` 행이다. `Member` 행이 없는 유일한 `User`가 대표이고, `Member` 행이 있는 `User`는 몇이든 된다(「계정 하나뿐」 신호는 대표에게만 건다). member는 쓸 수 있는 비밀번호가 없고 staff·superuser가 아니며 TOTP를 거치지 않는다.
2. **member `sub`는 `m_` + ULID 26자**(Crockford base32 대문자, 정규식 `m_[0-7][0-9A-HJKMNP-TV-Z]{25}`, 앞 48비트 가입 시각 ms + 80비트 난수). `User.username`이 곧 `sub`이고 바뀌지 않는다. 이름·이메일·제공자 ID로 만들지 않는다. 대표 username은 `m_`로 시작할 수 없다. 접두사 덕에 대표 `sub`와 겹칠 수 없고, 사이트가 형식만으로 member 토큰의 `sub`를 거를 수 있다.
3. **외부 신원 `accounts.ExternalIdentity`**: `provider`(google|kakao)·제공자 `sub`·이메일(선택)·이메일 검증 여부·표시 이름·연결 시각. (provider, 제공자 sub)는 유일하고 한 계정에 여러 신원이 붙을 수 있다. 자동 병합은 없다 — 처음 들어온 수단마다 새 계정이다(`services.members.create_member`, 이미 연결된 신원이면 `IdentityTaken`).
4. **계정 종류 클레임 `acct`**: member의 액세스 토큰·ID 토큰·userinfo에 `"acct": "member"`. **대표 토큰에는 `acct`가 없다.** 대표 토큰을 한 글자도 바꾸지 않아 기존 사이트와 기존 시험이 그대로 서고, member를 받는 사이트는 「`acct` 없음 = 대표」로 읽는다(`docs/resource-server-token-validation.md` 10절). discovery `claims_supported`에는 올리지 않는다(Sandcorp 전용 클레임, 계약은 그 문서).
5. **member가 받을 수 있는 스코프는 `login`·`openid`·`profile`·`email`뿐**(`services.members.MEMBER_SCOPES`). `admin`·`editor`를 비롯한 다른 리소스 스코프를 요청하면 빼지 않고 **거부**한다(`/authorize`가 `error=invalid_scope`로 돌려보냄). 조용히 빼면 클라이언트가 기대와 다른 토큰을 받는다.
   - **보충(#47, 2026-10-24)**: 리소스가 자기 스코프 일부를 member에게 열 수 있다. `Scope.members_allowed`(기본 꺼짐)가 켜진 스코프는 **그 리소스를 요청했을 때만** member 허용 집합에 들어간다(`services.members.member_scopes`; 다른 리소스의 같은 이름은 세지 않는다). `admin`·`editor`는 모델 `clean`·DB 체크 제약·`scopes members` 명령에서 켤 수 없다. 첫 사례는 Flow 테넌트용 MCP의 `flow.read`·`flow.write` — 실제 쓰기 권한(테넌트 Admin)은 Flow가 멤버십으로 판정하므로, auth는 「서명해 줄 수 있다」만 안다. 코드 상수로 두면 사이트가 늘 때마다 auth 배포가 필요해 데이터 표시로 옮겼다. 세 겹(7)은 그대로 이 집합으로 판정한다.
6. **클라이언트 「일반 사용자 허용」(`Client.allows_members`, 기본 꺼짐) — #237에서 없앴다(아래 보충).** 꺼진 클라이언트의 `/authorize`에 member 세션이 오면 동의·코드 없이 `error=access_denied`로 돌려보냈다(리다이렉트 URI가 검증된 뒤라 클라이언트로 돌아간다). admin 클라이언트 화면과 `manage.py clients members`로 켜고 껐다(감사 `client.members_changed`). 지금 어떤 클라이언트가 member를 받는지는 #236 보충이 정한다.
   - **보충(#231, 2026-12-28)**: 리소스마다 「일반 사용자 허용」(`Resource.member_access`)을 둔다 — 닫힘(`closed`, 기본), 우리 사이트만(`our_sites`, 관리자가 등록한 클라이언트로만. #231 때에는 판정에 쓰지 않았고 #236부터 쓴다), 모든 AI 앱까지(`all_apps`). 「모든 AI 앱까지」인 리소스에 DCR·CIMD로 스스로 등록한 공개 클라이언트가 그 리소스가 연 스코프만(하나 이상) 요청할 때는 `allows_members`를 보지 않았다. AI 앱은 저마다 스스로 등록해 새 `client_id`를 받으므로 앱마다 표시를 켤 수 없어 허용을 리소스의 성질로 두고, 무엇을 열지는 리소스의 값과 스코프 표시(5의 보충)가 정한다. 주소의 경로는 보지 않는다. 값은 `manage.py resources member-access`나 admin에서 바꾸고 옛 값과 새 값을 감사에 남긴다(`resource.member_access_changed`). 로그인 정보용 내부 리소스는 여러 사이트가 함께 쓰므로 열 수 없다. 판정은 `services.members.client_accepts_members` 하나이고 `/authorize`·`/token`·토큰 생성기·로그인 화면이 함께 본다. #231 때에는 열린 스코프가 아닌 것이 하나라도 섞이면(`login`만 요청해도), 그리고 관리자가 만든 클라이언트(기밀·공개·기계)와 닫힘·「우리 사이트만」 리소스는 `allows_members`를 따랐다. 스스로 등록한 클라이언트의 연결은 리소스의 값을 내리거나 스코프를 닫거나 클라이언트를 비활성으로 두어 막는다. 대표의 소셜 세션은 이 조건으로 넓어지지 않는다(`services.step_up.member_level`).
   - **보충(#233·#235, 2026-12-28)**: 일반 사용자를 받는지가 클라이언트의 표시와 리소스의 값 두 곳에 나뉘어, 리소스가 닫힘이어도 표시가 켜진 클라이언트는 그 리소스의 토큰을 받는다. 리소스의 「일반 사용자 허용」 하나로 정하고 `allows_members`를 없애기로 했다. 관리자가 등록한 사람 로그인 클라이언트는 자기 사이트의 리소스(「사이트 리소스」, `Client.site_resource`)에 잇는다. 로그인 정보용 내부 리소스는 일반 사용자를 받는 사이트와 대표 전용 사이트가 함께 쓰므로 그 값으로는 가를 수 없고, 이어진 사이트 리소스의 값으로 가른다. 배포를 넷으로 나눴고, 첫 단계(A)에서는 칸·명령·화면과 견주기(`manage.py compare_member_rules`)만 두었다.
   - **보충(#236, 2026-12-28)**: 배포 B에서 모든 로그인이 새 판정을 쓴다. 판정은 `services.members.client_accepts_members`(대표의 약한 세션은 `services.step_up.member_level`)이고 `/authorize`·`/token`·토큰 생성기·로그인 화면이 함께 본다. 관리자가 등록한 클라이언트는 사이트 리소스가 「우리 사이트만」 이상이고 요청한 리소스도 그럴 때 받는다(내부 리소스는 따지지 않고, 스코프는 판정에 들지 않는다). 스스로 등록한 클라이언트는 위 #231의 조건만 보고, 조건에 맞지 않으면 거절한다. 대표의 약한 세션은 관리자가 등록한 클라이언트에서 일반 사용자가 받을 수 있는 것만 받고, 스스로 등록한 클라이언트에서는 늘 step-up이다. `allows_members`는 견주기 명령의 옛 판정만 읽게 했고, 이전 이미지로 되돌릴 때를 위해 표시를 켜고 끄는 명령과 화면은 배포 C까지 두었다.
   - **보충(#237, 2026-12-28)**: 배포 C에서 `allows_members`를 모델·명령·관리 화면에서 없애고 견주기 명령을 지웠다. DB의 칸은 배포 D까지 남는다(이전 이미지가 읽는다). 같은 배포부터 사람 로그인 클라이언트는 만들 때 사이트 리소스를 반드시 정하고 비울 수 없다(#244). DB 제약은 배포 D다.
   - **보충(#238·#245, 2026-12-28)**: 배포 D에서 관리자가 등록한 활성 기밀·공개 클라이언트의 사이트 리소스를 DB CHECK 제약으로 지키고(`oauth.0028`) `allows_members` 칸을 지웠다(`oauth.0029`).
7. **세 겹으로 막는다.** `/authorize`(5·6), `/token`(코드 교환·리프레시 때 같은 규칙을 다시 — 그 사이 일반 사용자를 받지 않는 사이트 리소스로 바꾸거나 스코프를 닫거나 리소스의 값을 내리면 `invalid_grant`), 토큰 생성기(`SandcorpTokenGenerator`, 어겨지면 서명하지 않고 예외). 그리고 기존 사이트는 T11로 member를 또 거른다.
8. **member userinfo·ID 토큰**: `sub`, `acct`, `name`(표시 이름이 있을 때, `profile`), `email`·`email_verified`(이메일이 있을 때만, `email`; `email_verified`는 member 자신의 값 — 이메일이 없으면 두 클레임 모두 없다 — Kakao는 codemit과 같은 비즈 앱을 공유해 이메일을 필수 동의로 받지만(2026-10-24 결정, `docs/operations.md` 9절), 이메일이 없는 카카오 계정은 여전히 이메일 없이 들어온다). `preferred_username`은 주지 않는다(username이 불투명한 `sub`라서).

## 결과

- 기존 사이트 3곳과 MCP의 토큰·규칙·클라이언트는 그대로다. 그 클라이언트들은 일반 사용자를 여는 리소스에 이어지지 않아 member 토큰을 받을 길이 없다(#236 전에는 표시가 꺼져 있어서였다). 스스로 등록한 AI 앱은 「모든 AI 앱까지」로 올린 리소스에서만 6의 보충(#231)을 따르고, 있는 리소스는 모두 닫힘에서 시작한다.
- 로그인 흐름(Google·Kakao 어댑터, 같은 이메일 안내)은 #36, 약관은 #38, 화면·내 계정은 #37, 탈퇴(`is_active=False`, 웹훅, 30일 삭제)는 #39가 이 모델 위에 얹는다.
- 대표가 소셜 신원을 붙이는 일은 정하지 않았다(지금은 member만 신원을 가진다).
