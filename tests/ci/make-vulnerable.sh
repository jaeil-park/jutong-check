#!/usr/bin/env bash
# CI 전용: 일회용 컨테이너를 일부러 취약하게 만든다. 수집기가 아니므로 읽기 전용 검사 대상이 아니다.
# 실서버에서 실행하지 말 것.
set -eu
[ -f /.dockerenv ] || [ -n "${JUTONG_CI:-}" ] || { echo "컨테이너 밖에서는 실행하지 않음" >&2; exit 1; }

# U-01: sshd 바이너리 흉내(-T 실패 → 설정 파일 파싱 경로) + root 로그인 허용
mkdir -p /etc/ssh /usr/sbin
printf '#!/bin/sh\nexit 1\n' > /usr/sbin/sshd; chmod 755 /usr/sbin/sshd
printf 'Port 22\nPermitRootLogin yes\nMatch User nobody\n  PermitRootLogin no\n' > /etc/ssh/sshd_config
# U-02: 짧은 최소 길이, 긴 사용 기간
mkdir -p /etc/security
printf 'minlen = 6\nminclass = 1\n' > /etc/security/pwquality.conf
sed -i -e 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 99999/' -e 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS 0/' /etc/login.defs
# U-04·U-05·U-10: passwd 에 해시가 남은 계정, UID 0 계정, UID 중복
useradd -m alice
useradd -o -u 0 -g 0 -M -d /root -s /bin/bash toor
useradd -o -u "$(id -u alice)" -M bob
sed -i 's/^alice:x:/alice:$6$ci$fakehashfakehash:/' /etc/passwd   # CI 가짜 값
# U-07: 기본 계정에 로그인 셸
usermod -s /bin/bash lp
# U-08: 관리자 그룹에 보조 구성원
usermod -a -G root alice
# U-09: 아무도 안 쓰는 그룹
groupadd -g 2345 orphan
