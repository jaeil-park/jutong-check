# 사실(fact) 키 목록

수집기가 `facts` 에 남기는 키. 값을 읽지 못하면 `null` 이다 (규칙에서는 "값 없음"으로 취급 → 보통 인터뷰).
**비밀값은 남기지 않는다** — 비밀번호 칸은 표시(marker)만, 해시는 알고리즘 종류만.

## Linux (collect.sh)

| 키 | 형 | 내용 |
|---|---|---|
| `os.id` · `os.version_id` · `os.pretty_name` | 문자열 | /etc/os-release (셸로 실행하지 않고 grep 으로만 읽음) |
| `collector.is_root` | 불리언 | root 로 실행했는지 |
| `sshd.installed` | 불리언 | sshd 실행 파일이 있는지 |
| `sshd.permitrootlogin` | 문자열 | 실제 적용값. root 면 `sshd -T`, 아니면 sshd_config(Include 펼침, Match 아래 무시)의 첫 값, 없으면 OpenSSH 기본값 `prohibit-password` |
| `sshd.permitrootlogin_source` | 문자열 | `sshd -T` / `config` / `default` |
| `telnet.listening` | 불리언 | /proc/net/tcp(6) 에서 23번 포트 LISTEN 여부 |
| `securetty.pts` | 불리언 | /etc/securetty 에 pts 항목이 있으면 true. **파일이 없으면 true** (제한 없음) |
| `pwquality.minlen` · `pwquality.minclass` | 정수 | PAM 인자(pam_pwquality/pam_cracklib)가 우선, 없으면 pwquality.conf(+conf.d) 마지막 값 |
| `login_defs.pass_max_days` · `login_defs.pass_min_days` | 정수 | /etc/login.defs |
| `pam.lockout_module` | 불리언 | system-auth/password-auth/common-auth 에 pam_faillock 또는 pam_tally2 가 있는지 |
| `faillock.deny` | 정수 | PAM 인자 deny= 가 우선, 없으면 /etc/security/faillock.conf |
| `shadow.exists` · `shadow.readable` | 불리언 | /etc/shadow |
| `shadow.hash_algorithms` | 문자열 목록 | 계정별 해시의 알고리즘 id 종류만 (`6`, `y`, `locked`, `empty`, `des` …). 해시·계정 이름 없음 |
| `passwd.entries` | 객체 목록 | `{name, uid, gid, home, shell, pw}` — GECOS 는 모으지 않음. `pw` 는 `x`/`hash`/`empty`/`other` 표시만 |
| `group.entries` | 객체 목록 | `{name, gid, members[]}` |
| `group.unused` | 문자열 목록 | GID 1000 이상(65534 제외)이면서 구성원도 없고 누구의 기본 그룹도 아닌 그룹 이름 |
| `pam_su.wheel_required` | 불리언 | /etc/pam.d/su 에 `auth required pam_wheel.so` 가 켜져 있는지 |
| `su.mode` · `su.group` | 문자열 | su 실행 파일의 8진 권한(`4755`)과 그룹 |

## Windows (collect.ps1)

| 키 | 형 | 내용 |
|---|---|---|
| `os.caption` · `os.version` · `os.build` · `os.product_type` | | Win32_OperatingSystem |
| `collector.is_admin` | 불리언 | 관리자 권한 실행 여부 |
| `accounts.local` | 객체 목록 | `{name, sid_rid, enabled, password_required, password_expires}` |
| `group.administrators` | 문자열 목록 | SID S-1-5-32-544 구성원 |
| `net_accounts.*` | 정수 | `net accounts` 출력(줄 순서로 읽어 OS 언어와 무관): 최소/최대 사용 기간, 최소 길이, 기록 개수, 잠금 임계값(사용 안 함=0) |
