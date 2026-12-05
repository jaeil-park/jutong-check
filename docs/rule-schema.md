# 규칙 스키마 (schema 1)

규칙 하나는 `rules/<플랫폼>/<ID>.yaml` 파일 하나다. 판정은 **선언형 연산자만** 쓴다 — 임의 코드를 실행하지 않는다.
Python 엔진(`engine/python`)과 HTML 엔진(`engine/html/judge.js`)이 이 문서를 똑같이 구현하며,
`tests/test_engine_parity.py` 가 모든 픽스처에서 두 엔진 결과가 같은지 확인한다.

## 필드

| 필드 | 필수 | 설명 |
|---|---|---|
| `id` | ✔ | 가이드 항목 번호 (`U-01`). 파일 이름과 같아야 한다 |
| `guide_version` | ✔ | 기준 가이드 게시일 (`2025-12-24`). 재개정 시 규칙 세트를 버전별로 공존시킬 수 있게 |
| `title` | ✔ | 짧은 제목 (가이드 항목명 인용은 제목까지만) |
| `category` | ✔ | 분류 (`계정 관리` 등) |
| `severity` | ✔ | `상` / `중` / `하` |
| `platform` | ✔ | `[linux]`, `[windows]` — 수집 결과의 `platform` 이 여기 없으면 N/A |
| `collect` | ✔ | 판정에 쓰는 사실(fact) 키 목록. 보고서의 근거 칸에 이 값들이 그대로 실린다 |
| `judge` | ✔ | 아래 판정 블록 |
| `rationale` | ✔ | 판정 근거 — **직접 쓴 문장**. 해석이 갈리면 여기에 적고 결과를 인터뷰로 |
| `remediation` | ✔ | 조치 안내문 — **직접 쓴 문장** (가이드 문장 복사 금지). 자동 조치 코드는 두지 않는다 |

## 판정 순서

```yaml
judge:
  na_if: <조건>          # 선택
  vulnerable_if: <조건>  # 선택
  interview_if: <조건>   # 선택
```

1. 플랫폼 불일치 → `N/A`
2. `na_if` 참 → `N/A`
3. `vulnerable_if` 참 → `취약`
4. `interview_if` 참 → `인터뷰`
5. 그 외 → `양호`

결과에는 어느 단계에서 정해졌는지(`matched`: `platform`/`na_if`/`vulnerable_if`/`interview_if`/`default`)가 함께 남는다.

## 조건

조건은 **잎(leaf)** 하나이거나 조합이다.

```yaml
all: [<조건>, ...]       # 모두 참
any: [<조건>, ...]       # 하나라도 참
not: <조건>
any_item:  { key: <목록 키>, where: <항목 조건> }   # 목록 항목 중 하나라도 where 를 만족
all_items: { key: <목록 키>, where: <항목 조건> }   # 모든 항목이 만족 (빈 목록은 참)
```

잎은 `key`(사실 키) 또는 `field`(any_item/all_items 안에서 항목 객체의 필드, `.` 은 항목 자체) 하나와 **연산자 정확히 하나**를 가진다.

| 연산자 | 값 | 참이 되는 경우 |
|---|---|---|
| `missing` | `true`/`false` | 값이 없거나 `null` 이면 `missing: true` 가 참 |
| `equals` / `not_equals` | 스칼라 | 정규화한 문자열이 같음 / 다름 |
| `in` / `not_in` | 스칼라 목록 | 목록에 있음 / 없음 |
| `regex` / `not_regex` | 문자열 | 정규식 검색(부분 일치) 성공 / 실패 |
| `gt` `ge` `lt` `le` | 숫자 | 값이 숫자로 읽힐 때만 비교, 아니면 거짓 |
| `perm_exceeds` | 8진 문자열 (`"644"`) | 값(8진 권한)에 허용 권한 밖의 비트가 하나라도 있음 |
| `count_gt` / `count_lt` | 정수 | 목록 길이 비교 |
| `contains` / `not_contains` | 스칼라 | 목록에 그 값이 있음 / 없음 |
| `has_duplicates` | 필드 이름 또는 `.` | 목록에서 그 필드 값이 겹치는 항목이 있음 |

보조 옵션: `ignore_case: true` — `equals`/`not_equals`/`in`/`not_in`/`regex`/`not_regex`/`contains`/`not_contains` 비교를 대소문자 무시로.

### 두 엔진이 같게 동작하기 위한 약속

- **값이 없으면(키 없음 또는 `null`) `missing` 외의 모든 연산자는 거짓**이다. `not_in`, `not_equals` 도 거짓이다
  — "값을 못 읽었는데 취약" 같은 판정을 막는다. 값을 못 읽은 경우는 `interview_if: {key: …, missing: true}` 로 처리한다.
- 스칼라 정규화: 불리언 → `true`/`false`, 정수(또는 정수인 실수) → 10진 문자열, 그 외 → 문자열 그대로.
- 숫자 읽기: 정규화한 문자열이 `^-?[0-9]+(\.[0-9]+)?$` 일 때만 숫자.
- 스칼라 연산자(`equals`, `regex`, `gt` …)를 목록 값에 쓰면 거짓, 목록 연산자를 스칼라에 쓰면 거짓.
- 정규식은 Python `re` 와 JavaScript `RegExp` 가 똑같이 해석하는 부분만 쓴다 (문자 클래스, `^$`, `|`, `?*+{n,m}`, 그룹).
  역참조·전방/후방 탐색·이름 있는 그룹·인라인 플래그는 쓰지 않는다 — 규칙 검사기가 거부한다.

## 수집 결과 형식 (collector schema 1)

```json
{
  "schema": 1,
  "collector": {"name": "collect.sh", "version": "0.1.0"},
  "platform": "linux",
  "collected_at": "2026-12-05T09:00:00Z",
  "host": {"hostname": "web01"},
  "facts": {
    "sshd.permitrootlogin": "no",
    "passwd.entries": [{"name": "root", "uid": 0, "gid": 0, "shell": "/bin/bash", "pw": "x"}]
  }
}
```

`facts` 의 키는 점이 들어간 **평평한 문자열**이다 (중첩 경로가 아니다). 사실 키 목록은 [facts.md](facts.md).

## 예외 사유

판정 뒤에 담당자가 적은 예외를 적용한다 (두 엔진 공통 함수, 패리티 테스트 대상).

```yaml
- id: U-07           # 필수
  host: web01        # 선택 — 없으면 모든 서버
  result: 양호        # 필수: 양호/취약/인터뷰/N/A
  reason: "..."      # 필수, 빈 문자열 불가
```

적용되면 결과에 `original_result` 와 `exception_reason` 이 남는다.
