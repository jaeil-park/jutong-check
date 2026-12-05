# jutong-check

> **KISA 공식 도구가 아닙니다.** 결과는 담당자가 검토하기 위한 참고 자료이며, 공식 취약점 분석·평가를 대체하지 않습니다.
> KISA 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2025-12-24 게시)를 참고해 **독자적으로 작성**했고, KISA와 무관합니다.

리눅스·윈도우 서버를 **읽기만 해서** 설정을 모으고, 점검자 PC에서 항목별로 양호·취약·인터뷰·N/A 를 판정합니다.

```
[대상 서버]                          [점검자 PC]
collect.sh / collect.ps1  ──JSON──▶  판정 엔진 A: Python (CLI)
 · 읽기 전용                          판정 엔진 B: 단일 HTML (브라우저, 오프라인)
 · 설치·의존성 없음                    └─ 같은 rules/*.yaml, 같은 결과여야 CI 통과
```

## 하지 않는 것

- **자동 조치를 하지 않습니다.** 조치 방법은 안내문으로만 보여 줍니다. 수집기에 쓰기·삭제·서비스 제어 명령이 들어오면 CI가 실패합니다.
- **비밀값을 모으지 않습니다.** `/etc/shadow` 는 해시 알고리즘 종류와 파일 존재 여부만 봅니다. 해시·비밀번호 값은 결과 파일에 들어가지 않습니다.
- **관리적·물리적 점검은 다루지 않습니다.** 기술적 점검 항목만 대상입니다.
- **가이드 본문을 싣지 않습니다.** 항목 번호와 짧은 제목만 쓰고, 판정 로직과 안내문은 직접 작성했습니다. 가이드 원문은 [KISA 가이드라인 게시판](https://www.kisa.or.kr/2060204/form?postSeq=22&page=1)에서 받으세요.

## 현재 상태 (M0)

| 영역 | 구현 | 비고 |
|---|---|---|
| Unix 서버 (리눅스) | U-01 ~ U-10 | 나머지 U-11 ~ U-67 은 기여 환영 |
| Windows 서버 | 수집기 골격만 | W 규칙은 M2 |

## 사용법

### 1. 대상 서버에서 수집 (읽기 전용)

```bash
sudo bash collect.sh -o result.json     # 결과 파일 권한은 600
```

```powershell
powershell -ExecutionPolicy Bypass -File collect.ps1 -OutFile result.json
```

root/관리자가 아니어도 돌지만, 읽을 수 없는 항목은 값이 `null` 이 되어 "인터뷰" 로 판정될 수 있습니다.

### 2. 점검자 PC에서 판정

```bash
pip install -e engine/python
jutong-check judge result.json --rules rules/            # 표 출력
jutong-check judge result.json --rules rules/ --format json
jutong-check judge result.json --rules rules/ --exceptions exceptions.yaml
```

설치가 어려운 폐쇄망이면 `python engine/html/build.py` 로 만든 `dist/jutong-check.html` 하나를 브라우저로 열고 결과 JSON 을 끌어다 놓으면 됩니다.

### 예외 사유 기록

기계 판정이 "취약" 이어도 합당한 보완 조치가 있으면 담당자가 사유를 적어 양호로 처리할 수 있습니다.

```yaml
# exceptions.yaml
- id: U-07
  result: 양호
  reason: "lp 계정은 인쇄 서버 운영에 필요 — 2026-12 보안담당 확인"
```

보고서에는 원래 판정과 사유가 함께 남습니다.

## 판정 결과

| 결과 | 뜻 |
|---|---|
| 양호 | 규칙의 취약 조건에 해당하지 않음 |
| 취약 | 취약 조건에 해당함 |
| 인터뷰 | 기계로 판단할 수 없음 (필요한 계정인지 등) — 담당자 확인 필요 |
| N/A | 대상 플랫폼이 아니거나 해당 서비스가 없음 |

## 기여

항목 하나 = YAML 파일 하나 = PR 하나입니다. [CONTRIBUTING.md](CONTRIBUTING.md) 와 [규칙 스키마](docs/rule-schema.md)를 보세요.

## 라이선스

[MIT](LICENSE)
