#!/usr/bin/env bash
# jutong-check 리눅스 수집기 — 읽기 전용
#
# KISA 공식 도구 아님. 결과는 담당자 검토용.
# 이 스크립트는 서버 설정을 바꾸지 않는다. 쓰는 파일은 결과 JSON 하나뿐이며(권한 600),
# 쓰기·삭제·서비스 제어 명령이 들어오면 CI(tests/test_collector_readonly.py)가 실패한다.
# 비밀값은 모으지 않는다: /etc/shadow 와 /etc/passwd 의 비밀번호 칸은 종류 표시만 남긴다.
#
# 사용법: sudo bash collect.sh [-o 결과.json | -o -]
#   -o -   결과를 표준출력으로 (CI·파이프용)

set -u
export LC_ALL=C
umask 077

COLLECTOR_VERSION="0.1.0"
OUT=""

usage() {
  printf '사용법: bash %s [-o 결과.json | -o -]\n' "$0" >&2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) [ "$#" -ge 2 ] || { usage; exit 2; }; OUT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done

HOST="$(uname -n 2>/dev/null)"
if [ -z "$OUT" ]; then
  OUT="jutong-${HOST:-host}-$(date +%Y%m%d%H%M%S).json"
fi
if [ "$OUT" != "-" ] && [ -e "$OUT" ]; then
  printf '이미 있는 파일은 덮어쓰지 않습니다: %s\n' "$OUT" >&2
  exit 2
fi

# ---------- JSON 도우미 ----------

# 문자열 하나를 JSON 문자열로 (제어문자 제거, 줄바꿈은 \n)
jstr() {
  printf '"'
  printf '%s' "$1" | tr -d '\000-\010\013\014\016-\037' | awk 'BEGIN { ORS = "" }
    { gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); gsub(/\t/, "\\t"); gsub(/\r/, "");
      if (NR != 1) printf "\\n"; print }'
  printf '"'
}

# 비어 있으면 null
jstr_or_null() {
  if [ -z "${1:-}" ]; then printf 'null'; else jstr "$1"; fi
}

# 정수면 숫자, 아니면 null
jnum() {
  case "${1:-}" in
    ''|*[!0-9-]*|-|*-*-*) printf 'null' ;;
    *) printf '%s' "$1" ;;
  esac
}

FACTS=""
fact() { # fact <키> <JSON 값>
  if [ -n "$FACTS" ]; then FACTS="${FACTS},"; fi
  FACTS="${FACTS}$(jstr "$1"):$2"
}

bool() { if "$@"; then printf 'true'; else printf 'false'; fi; }

readable() { [ -r "$1" ]; }

# 주석·빈 줄을 뺀 내용 (읽을 수 없으면 아무것도 출력하지 않음)
active_lines() {
  [ -r "$1" ] || return 1
  grep -v -E '^[[:space:]]*(#|$)' "$1" 2>/dev/null
  return 0
}

# ---------- 기본 정보 ----------

os_field() {
  [ -r /etc/os-release ] || return 0
  grep -E "^$1=" /etc/os-release 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d '"'
}

fact "os.id" "$(jstr_or_null "$(os_field ID)")"
fact "os.version_id" "$(jstr_or_null "$(os_field VERSION_ID)")"
fact "os.pretty_name" "$(jstr_or_null "$(os_field PRETTY_NAME)")"
fact "collector.is_root" "$(bool [ "$(id -u)" -eq 0 ])"

# ---------- U-01 원격 root 로그인 ----------

SSHD_BIN="$(command -v sshd 2>/dev/null)"
[ -z "$SSHD_BIN" ] && [ -x /usr/sbin/sshd ] && SSHD_BIN=/usr/sbin/sshd

# sshd_config 를 Include 까지 펼쳐서 첫 번째 값을 찾는다 (sshd 는 처음 나온 값을 쓴다).
# Match 블록 아래 설정은 조건부라 보지 않는다.
sshd_config_lines() {
  local f="$1" depth="$2" line kw rest inc
  [ "$depth" -gt 4 ] && return 0
  [ -r "$f" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in ''|'#'*) continue ;; esac
    kw="${line%%[[:space:]=]*}"
    rest="${line#"$kw"}"
    rest="${rest#"${rest%%[![:space:]=]*}"}"
    case "$(printf '%s' "$kw" | tr 'A-Z' 'a-z')" in
      match) return 0 ;;
      include)
        for inc in $rest; do
          case "$inc" in /*) ;; *) inc="/etc/ssh/$inc" ;; esac
          for g in $inc; do sshd_config_lines "$g" $((depth + 1)); done
        done
        ;;
      *) printf '%s %s\n' "$kw" "$rest" ;;
    esac
  done < "$f"
}

PRL=""
PRL_SRC=""
if [ -n "$SSHD_BIN" ]; then
  if [ "$(id -u)" -eq 0 ]; then
    PRL="$("$SSHD_BIN" -T 2>/dev/null | awk '$1 == "permitrootlogin" { print $2; exit }')"
    [ -n "$PRL" ] && PRL_SRC="sshd -T"
  fi
  if [ -z "$PRL" ] && [ -r /etc/ssh/sshd_config ]; then
    PRL="$(sshd_config_lines /etc/ssh/sshd_config 0 | awk 'tolower($1) == "permitrootlogin" { print $2; exit }')"
    if [ -n "$PRL" ]; then
      PRL_SRC="config"
    else
      PRL="prohibit-password"   # OpenSSH 7.0 이후 기본값
      PRL_SRC="default"
    fi
  fi
fi
fact "sshd.installed" "$(bool [ -n "$SSHD_BIN" ])"
fact "sshd.permitrootlogin" "$(jstr_or_null "$PRL")"
fact "sshd.permitrootlogin_source" "$(jstr_or_null "$PRL_SRC")"

# 23번 포트 대기 여부 — /proc 만 읽는다 (ss·netstat 이 없는 최소 이미지 대응)
telnet_listening() {
  local f found=1 any=1
  for f in /proc/net/tcp /proc/net/tcp6; do
    [ -r "$f" ] || continue
    any=0
    if awk 'NR != 1 && $4 == "0A" && $2 ~ /:0017$/ { hit = 1 } END { exit hit ? 0 : 1 }' "$f"; then
      found=0
    fi
  done
  [ "$any" -eq 0 ] || return 2
  return "$found"
}
telnet_listening
case "$?" in
  0) fact "telnet.listening" "true" ;;
  1) fact "telnet.listening" "false" ;;
  *) fact "telnet.listening" "null" ;;
esac

# /etc/securetty 가 없으면 pts 제한도 없는 것으로 본다
if [ -e /etc/securetty ]; then
  if readable /etc/securetty; then
    fact "securetty.pts" "$(bool grep -q -E '^[[:space:]]*pts' /etc/securetty)"
  else
    fact "securetty.pts" "null"
  fi
else
  fact "securetty.pts" "true"
fi

# ---------- U-02 비밀번호 정책 ----------

PAM_PASSWORD_FILES="/etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/common-password"
PAM_AUTH_FILES="/etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/common-auth"

# 설정 파일의 'key = value' 마지막 값
conf_value() { # conf_value <키> <파일>...
  local key="$1"; shift
  local f v="" x
  for f in "$@"; do
    [ -r "$f" ] || continue
    x="$(active_lines "$f" | awk -F= -v k="$key" '{ gsub(/[[:space:]]/, "", $1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2) } $1 == k { v = $2 } END { print v }')"
    [ -n "$x" ] && v="$x"
  done
  printf '%s' "$v"
}

# PAM 모듈 줄의 key=N 인자 (마지막 값)
pam_arg() { # pam_arg <모듈 정규식> <키> <파일>...
  local mod="$1" key="$2"; shift 2
  local f v="" x
  for f in "$@"; do
    [ -r "$f" ] || continue
    x="$(active_lines "$f" | grep -E "$mod" | tr ' \t' '\n\n' | awk -F= -v k="$key" '$1 == k { v = $2 } END { print v }')"
    [ -n "$x" ] && v="$x"
  done
  printf '%s' "$v"
}

PWQ_FILES="/etc/security/pwquality.conf"
for f in /etc/security/pwquality.conf.d/*.conf; do [ -r "$f" ] && PWQ_FILES="$PWQ_FILES $f"; done

# shellcheck disable=SC2086
MINLEN="$(pam_arg 'pam_(pwquality|cracklib)\.so' minlen $PAM_PASSWORD_FILES)"
# shellcheck disable=SC2086
[ -z "$MINLEN" ] && MINLEN="$(conf_value minlen $PWQ_FILES)"
# shellcheck disable=SC2086
MINCLASS="$(pam_arg 'pam_(pwquality|cracklib)\.so' minclass $PAM_PASSWORD_FILES)"
# shellcheck disable=SC2086
[ -z "$MINCLASS" ] && MINCLASS="$(conf_value minclass $PWQ_FILES)"
fact "pwquality.minlen" "$(jnum "$MINLEN")"
fact "pwquality.minclass" "$(jnum "$MINCLASS")"

login_defs() {
  [ -r /etc/login.defs ] || return 0
  active_lines /etc/login.defs | awk -v k="$1" '$1 == k { v = $2 } END { print v }'
}
fact "login_defs.pass_max_days" "$(jnum "$(login_defs PASS_MAX_DAYS)")"
fact "login_defs.pass_min_days" "$(jnum "$(login_defs PASS_MIN_DAYS)")"

# ---------- U-03 계정 잠금 ----------

LOCK_READ=1
LOCK_FOUND=1
for f in $PAM_AUTH_FILES; do
  [ -r "$f" ] || continue
  LOCK_READ=0
  if active_lines "$f" | grep -q -E 'pam_(faillock|tally2)\.so'; then LOCK_FOUND=0; fi
done
if [ "$LOCK_READ" -ne 0 ]; then
  fact "pam.lockout_module" "null"
else
  fact "pam.lockout_module" "$(bool [ "$LOCK_FOUND" -eq 0 ])"
fi
# shellcheck disable=SC2086
DENY="$(pam_arg 'pam_(faillock|tally2)\.so' deny $PAM_AUTH_FILES)"
[ -z "$DENY" ] && DENY="$(conf_value deny /etc/security/faillock.conf)"
fact "faillock.deny" "$(jnum "$DENY")"

# ---------- U-04 비밀번호 파일 ----------

fact "shadow.exists" "$(bool [ -e /etc/shadow ])"
fact "shadow.readable" "$(bool readable /etc/shadow)"
if readable /etc/shadow; then
  # 해시는 awk 안에서 종류만 가려내고 버린다 — 결과에 해시·계정 이름을 남기지 않는다
  ALGOS="$(awk -F: '{
      p = $2
      if (p == "") a = "empty"
      else if (p ~ /^!*\$[^$]+\$/) { sub(/^!*\$/, "", p); sub(/\$.*/, "", p); a = p }
      else if (p ~ /^[!*]/) a = "locked"
      else a = "des"
      print a
    }' /etc/shadow 2>/dev/null | sort -u | tr '\n' ' ')"
  LIST=""
  for a in $ALGOS; do
    [ -n "$LIST" ] && LIST="$LIST,"
    LIST="$LIST$(jstr "$a")"
  done
  fact "shadow.hash_algorithms" "[$LIST]"
else
  fact "shadow.hash_algorithms" "null"
fi

# /etc/passwd 항목 — GECOS(이름·연락처)는 모으지 않는다. 비밀번호 칸은 x/hash/empty/other 표시만.
if readable /etc/passwd; then
  fact "passwd.entries" "$(awk -F: '
    function esc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/[[:cntrl:]]/, "", s); return s }
    function num(s) { return (s ~ /^[0-9]+$/) ? s : "null" }
    BEGIN { printf "[" }
    $0 !~ /^[[:space:]]*(#|$)/ {
      pw = ($2 == "x") ? "x" : ($2 == "") ? "empty" : ($2 ~ /^[!*]+$/) ? "other" : "hash"
      if (n++) printf ","
      printf "{\"name\":\"%s\",\"uid\":%s,\"gid\":%s,\"home\":\"%s\",\"shell\":\"%s\",\"pw\":\"%s\"}", esc($1), num($3), num($4), esc($6), esc($7), pw
    }
    END { printf "]" }' /etc/passwd)"
else
  fact "passwd.entries" "null"
fi

# ---------- U-08 / U-09 그룹 ----------

if readable /etc/group; then
  fact "group.entries" "$(awk -F: '
    function esc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/[[:cntrl:]]/, "", s); return s }
    BEGIN { printf "[" }
    $0 !~ /^[[:space:]]*(#|$)/ {
      if (n++) printf ","
      printf "{\"name\":\"%s\",\"gid\":%s,\"members\":[", esc($1), ($3 ~ /^[0-9]+$/) ? $3 : "null"
      m = split($4, mem, ",")
      k = 0
      for (i = 1; i <= m; i++) if (mem[i] != "") { if (k++) printf ","; printf "\"%s\"", esc(mem[i]) }
      printf "]}"
    }
    END { printf "]" }' /etc/group)"
else
  fact "group.entries" "null"
fi

# 구성원이 없고 누구의 기본 그룹도 아닌 GID 1000 이상 그룹 (65534 nogroup 제외)
if readable /etc/group && readable /etc/passwd; then
  UNUSED="$(awk -F: '
      FNR == NR { if ($4 ~ /^[0-9]+$/) primary[$4] = 1; next }
      $3 ~ /^[0-9]+$/ && $3 + 0 >= 1000 && $3 + 0 != 65534 && $4 == "" && !($3 in primary) { print $1 }
    ' /etc/passwd /etc/group)"
  LIST=""
  for g in $UNUSED; do
    [ -n "$LIST" ] && LIST="$LIST,"
    LIST="$LIST$(jstr "$g")"
  done
  fact "group.unused" "[$LIST]"
else
  fact "group.unused" "null"
fi

# ---------- U-06 su 제한 ----------

su_wheel_required() {
  active_lines /etc/pam.d/su | grep -q -E '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so'
}
if readable /etc/pam.d/su; then
  fact "pam_su.wheel_required" "$(bool su_wheel_required)"
else
  fact "pam_su.wheel_required" "null"
fi
SU_BIN="$(command -v su 2>/dev/null)"
if [ -n "$SU_BIN" ]; then
  fact "su.mode" "$(jstr_or_null "$(stat -c '%a' "$SU_BIN" 2>/dev/null)")"
  fact "su.group" "$(jstr_or_null "$(stat -c '%G' "$SU_BIN" 2>/dev/null)")"
else
  fact "su.mode" "null"
  fact "su.group" "null"
fi

# ---------- 출력 ----------

JSON="{\"schema\":1,\"collector\":{\"name\":\"collect.sh\",\"version\":$(jstr "$COLLECTOR_VERSION")},\"platform\":\"linux\",\"collected_at\":$(jstr "$(date -u +%Y-%m-%dT%H:%M:%SZ)"),\"host\":{\"hostname\":$(jstr_or_null "$HOST")},\"facts\":{${FACTS}}}"

if [ "$OUT" = "-" ]; then
  printf '%s\n' "$JSON"
else
  printf '%s\n' "$JSON" > "$OUT"
  printf '저장: %s (권한 600)\n' "$OUT" >&2
fi
