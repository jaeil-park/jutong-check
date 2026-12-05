#!/usr/bin/env bash
# CI 전용: 일회용 컨테이너를 U-01~U-10 기준 양호 상태로 만든다. 실서버에서 실행하지 말 것.
set -eu
[ -f /.dockerenv ] || [ -n "${JUTONG_CI:-}" ] || { echo "컨테이너 밖에서는 실행하지 않음" >&2; exit 1; }

mkdir -p /etc/ssh /etc/ssh/sshd_config.d /usr/sbin /etc/security
printf '#!/bin/sh\nexit 1\n' > /usr/sbin/sshd; chmod 755 /usr/sbin/sshd
printf 'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n' > /etc/ssh/sshd_config
printf 'PermitRootLogin no\n' > /etc/ssh/sshd_config.d/00-hardening.conf   # Include 가 먼저 → no 가 이김
printf 'minlen = 12\nminclass = 3\n' > /etc/security/pwquality.conf
sed -i -e 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 90/' -e 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS 1/' /etc/login.defs
if [ -e /etc/pam.d/system-auth ]; then PAM_AUTH=/etc/pam.d/system-auth; else PAM_AUTH=/etc/pam.d/common-auth; fi
printf 'auth required pam_faillock.so preauth deny=5
' >> "$PAM_AUTH"
printf 'auth required pam_wheel.so use_uid\n' >> /etc/pam.d/su
# 컨테이너 기본 계정 중 로그인 셸이 남은 기본 계정 정리 (U-07)
for u in lp uucp nuucp games news ftp; do
  if id "$u" >/dev/null 2>&1; then usermod -s /sbin/nologin "$u"; fi
done
