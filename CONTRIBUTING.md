# 기여 안내

항목 하나 = 규칙 파일 하나 = PR 하나입니다. 코드를 몰라도 할 수 있는 기여부터 적었습니다.

## 1. 실서버 픽스처 추가 (가장 쉬움)

자기 서버에서 `collect.sh` 를 돌린 결과 중 필요한 키만 잘라 `tests/fixtures/<항목>/` 에 넣습니다.

- 파일 이름 접두사가 기대 결과입니다: `good-`(양호) `vuln-`(취약) `interview-`(인터뷰) `na-`(N/A)
- `host.hostname` 은 `fixture-…` 로 바꾸고, 계정 이름·경로 등 회사·개인 정보를 지우거나 바꿔 주세요. **회사 실데이터는 넣지 않습니다.**
- 비밀값 검사(`tests/check_secrets.py`)가 해시 같은 값을 막습니다.

## 2. 배포판 지원 추가

경로·명령이 다른 배포판(SUSE, Debian 등)에서 수집기가 값을 못 읽는 경우입니다. `collectors/collect.sh` 를 고치되:

- **읽기 명령만** 쓸 수 있습니다. `tests/readonly_scan.py` 가 쓰기·삭제·서비스 제어 명령을 막습니다. 검사를 느슨하게 하는 PR 은 받지 않습니다.
- CI 컨테이너 행렬(`.github/workflows/ci.yml`)에 그 배포판을 추가해 주세요.

## 3. 새 항목 규칙

1. `docs/items-2026.csv` 에서 항목 번호·제목·중요도를 확인합니다 (제목·중요도·분류는 이 표와 같아야 테스트가 통과).
2. `rules/linux/U-xx.yaml` 을 [규칙 스키마](docs/rule-schema.md)대로 씁니다. 판정은 선언형 연산자만 씁니다.
3. 필요한 사실 키가 없으면 수집기에 추가하고 [facts.md](docs/facts.md) 에 적습니다.
4. 픽스처: `good-` 하나 이상, 그리고 규칙에 있는 조건마다(`vuln-`/`interview-`/`na-`) 하나 이상.
5. `python -m pytest -q` — 두 엔진(Python·HTML)이 모든 픽스처에서 같은 결과를 내야 합니다.

### 저작권 — 꼭 지켜 주세요

- 가이드 **본문·판단 기준 문장·조치 방법 문장을 복사하지 않습니다.** 항목 번호와 짧은 제목만 인용하고,
  `rationale`·`remediation` 은 자기 말로 씁니다.
- 가이드 PDF 를 저장소에 올리지 않습니다.

### 판정 기준이 애매하면

억지로 양호/취약을 내지 말고 `interview_if` 로 돌린 뒤 `rationale` 에 이유를 적어 주세요.
기준 해석에 이견이 있으면 "판정 기준 이견" 이슈로 이야기합니다.

## 로컬 실행

```bash
pip install "PyYAML>=6" pytest
python -m pytest -q                      # node 가 있으면 엔진 B 비교까지
python tests/readonly_scan.py collectors/collect.sh collectors/collect.ps1
docker run --rm -v "$PWD:/w:ro" ubuntu:24.04 bash /w/collectors/collect.sh -o - > out.json
python tests/ci/judge_and_compare.py out.json
```
