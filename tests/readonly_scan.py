"""수집기 읽기 전용 검사기.

collectors/ 의 스크립트에 서버를 바꿀 수 있는 명령이 있으면 위반을 돌려준다.
허용 목록 방식: 파일 쓰기는 결과 파일 변수($OUT / $OutFile)로만, 서비스 조회는 조회 하위명령만.
오탐이 나면 검사를 느슨하게 하지 말고 수집기를 다른 방식(읽기 명령)으로 바꿀 것.

    python tests/readonly_scan.py collectors/collect.sh collectors/collect.ps1
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

# ---------- bash ----------

BASH_FORBIDDEN_CMDS = [
    "rm", "rmdir", "mv", "cp", "dd", "tee", "truncate", "shred", "touch", "mkdir", "ln", "install",
    "chmod", "chown", "chgrp", "chattr", "setfacl", "chcon", "restorecon",
    "useradd", "userdel", "usermod", "groupadd", "groupdel", "groupmod", "gpasswd", "passwd", "chpasswd",
    "chage", "pwconv", "pwunconv", "authselect", "authconfig", "pam-auth-update",
    "service", "chkconfig", "update-rc.d", "kill", "pkill", "killall", "reboot", "shutdown", "halt",
    "poweroff", "init", "telinit", "mount", "umount", "swapoff", "swapon", "sysctl", "modprobe", "rmmod",
    "insmod", "iptables", "ip6tables", "nft", "firewall-cmd", "ufw", "setenforce",
    "apt", "apt-get", "dpkg", "yum", "dnf", "rpm", "zypper", "snap", "pip", "pip3",
    "crontab", "at", "visudo", "sudo", "su", "eval", "exec", "source", "curl", "wget", "nc", "ncat",
    "scp", "rsync", "ssh", "python", "python3", "perl", "ruby", "php", "node",
]
SYSTEMCTL_ALLOWED = {"is-active", "is-enabled", "is-failed", "show", "list-units", "list-unit-files", "cat"}
# su 는 실행 금지지만 `command -v su` 로 위치를 찾는 것은 허용
BASH_LOOKUP_OK = re.compile(r"command\s+-v\s+\S+")
BASH_ALLOWED_REDIRECT_TARGETS = re.compile(r'^(/dev/null|&[12]|"\$OUT")$')


NL = chr(10)
BS = chr(92)
WORD_BREAK = (" ", chr(9), ";")


def _bash_segments(text: str) -> list[tuple[str, list[str]]]:
    """줄마다 (따옴표 밖 코드, 작은따옴표 안 글자들) 로 나눈다.

    작은따옴표 문자열(awk 프로그램 등)은 여러 줄에 걸칠 수 있고, "$( ... )" 안에서는 다시
    따옴표 밖 문맥이 되므로 문맥 스택으로 파일 전체를 한 번에 훑는다. 따옴표 밖의 # 주석은 지운다.
    문맥: "code"(따옴표 밖), "dq"(큰따옴표 안), "sq"(작은따옴표 안), "sub"($( ) 안 — code 처럼 동작)
    """
    lines: list[tuple[str, list[str]]] = []
    outside: list[str] = []
    quoted: list[str] = []
    buf: list[str] = []
    stack = ["code"]
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        top = stack[-1]
        if ch == NL:
            if top == "sq":
                quoted.append("".join(buf))
                buf = []
            lines.append(("".join(outside), quoted))
            outside, quoted = [], []
            i += 1
            continue
        if top == "sq":
            if ch == "'":
                quoted.append("".join(buf))
                buf = []
                stack.pop()
                outside.append(" ")
            else:
                buf.append(ch)
        elif top == "dq":
            outside.append(ch)
            if ch == BS and i + 1 < n:
                outside.append(text[i + 1])
                i += 1
            elif ch == "$" and i + 1 < n and text[i + 1] == "(":
                outside.append("(")
                i += 1
                stack.append("sub")
            elif ch == '"':
                stack.pop()
        else:  # code / sub
            if ch == "'":
                stack.append("sq")
            elif ch == '"':
                stack.append("dq")
                outside.append(ch)
            elif ch == "#" and (not outside or outside[-1] in WORD_BREAK):
                while i < n and text[i] != NL:
                    i += 1
                continue
            elif ch == BS and i + 1 < n:
                outside.append(ch)
                outside.append(text[i + 1])
                i += 1
            elif ch == "$" and i + 1 < n and text[i + 1] == "(":
                outside.append("$(")
                i += 1
                stack.append("sub")
            elif ch == "(" and top == "sub":
                outside.append(ch)
                stack.append("sub")
            elif ch == ")" and top == "sub":
                outside.append(ch)
                stack.pop()
            else:
                outside.append(ch)
        i += 1
    if buf:
        quoted.append("".join(buf))
    if outside or quoted:
        lines.append(("".join(outside), quoted))
    return lines


def scan_bash(text: str, name: str = "<bash>") -> list[str]:
    errors: list[str] = []
    raw_lines = text.splitlines()
    for no, (outside, quoted) in enumerate(_bash_segments(text), 1):
        raw = raw_lines[no - 1] if no <= len(raw_lines) else ""
        if no == 1 and raw.startswith("#!"):
            continue
        if not outside.strip() and not quoted:
            continue
        # 큰따옴표 안의 글자는 명령이 아니므로 명령 검사에서는 뺀다 ($( ) 치환은 남긴다)
        cmd_text = re.sub(r'"(?:[^"\\$]|\\.)*"', '""', outside)
        cmd_text = BASH_LOOKUP_OK.sub(" ", cmd_text)
        where = f"{name}:{no}"

        for cmd in BASH_FORBIDDEN_CMDS:
            # 명령 위치: 줄 처음, ; | & ( ` $( 뒤, 또는 then/do/else 뒤
            pat = rf"(^|[;&|(`]|\$\(|\bthen\b|\bdo\b|\belse\b|\|\|)\s*{re.escape(cmd)}(\s|$|;|\))"
            if re.search(pat, cmd_text):
                errors.append(f"{where}: 금지 명령 '{cmd}': {raw.strip()}")
        if re.search(r"(^|[;&|(]|\$\()\s*\.\s+\S", cmd_text):
            errors.append(f"{where}: 다른 파일을 셸로 읽어 실행(.) 금지: {raw.strip()}")
        for m in re.finditer(r"\bsystemctl\s+(\S+)", cmd_text):
            if m.group(1) not in SYSTEMCTL_ALLOWED:
                errors.append(f"{where}: systemctl {m.group(1)} 는 조회 명령이 아님")
        if re.search(r"\bsed\b[^|;]*\s-i", cmd_text):
            errors.append(f"{where}: sed -i (파일 수정) 금지")
        # 리다이렉션: 결과 파일·/dev/null·표준출력/오류로만
        for m in re.finditer(r'(?<![<>&0-9-])([0-9]?)(>>?|&>)\s*("[^"]*"|[^\s;|&)"]+)', outside):
            target = m.group(3)
            if target.startswith("&") or target == "&2" or target == "&1":
                continue
            if not BASH_ALLOWED_REDIRECT_TARGETS.match(target):
                errors.append(f"{where}: 허용되지 않은 쓰기 대상 '{target}': {raw.strip()}")
        # 작은따옴표 안(awk 프로그램): 파일로 출력·명령 실행 금지
        for q in quoted:
            if re.search(r"\bsystem\s*\(", q) or re.search(r"\b(print|printf)\b[^;}]*>\s*[\"$a-zA-Z]", q) \
                    or re.search(r"\|\s*\"", q) or re.search(r"\b(print|printf)\b[^;}]*\|", q):
                errors.append(f"{where}: awk 안에서 파일 쓰기·명령 실행 금지: {raw.strip()}")
    return errors


# ---------- PowerShell ----------

PS_FORBIDDEN_VERBS = ("Set", "New", "Remove", "Stop", "Start", "Restart", "Suspend", "Resume", "Disable",
                      "Enable", "Clear", "Add", "Install", "Uninstall", "Register", "Unregister", "Rename",
                      "Move", "Copy", "Export", "Import", "Invoke", "Update", "Reset", "Grant", "Revoke",
                      "Out", "Write", "Mount", "Dismount", "Lock", "Unlock", "Protect", "Unprotect",
                      "Publish", "Send", "Push", "Save", "Initialize", "Format", "Repair", "Rename")
PS_ALLOWED_CMDLETS = {"Set-StrictMode", "New-Object", "Write-Verbose", "Write-Debug"}
PS_FORBIDDEN_WORDS = [r"\biex\b", r"\bAdd-Content\b", r"\bsc(\.exe)?\s+(config|stop|start|delete|create)\b",
                      r"\breg(\.exe)?\s+(add|delete|import|load|unload|restore|copy)\b",
                      r"\bnet(\.exe)?\s+(user|localgroup|share|stop|start)\b.*\s/(add|delete|active)",
                      r"\bsecedit(\.exe)?\s+/(configure|import)\b", r"\bauditpol(\.exe)?\s+/set\b",
                      r"\bschtasks(\.exe)?\s+/(create|delete|change|run|end)\b", r"\bwmic\b.*\b(call|delete|set)\b",
                      r"\bbcdedit\b", r"\bnetsh\b.*\b(set|add|delete)\b", r"\bicacls\b", r"\btakeown\b",
                      r"\bcmd(\.exe)?\s+/c\b", r"\bStart-Process\b", r"\.Delete\(", r"\.Kill\(",
                      r"\[(System\.)?IO\.(File|Directory)\]::(Delete|Move|Copy|Create|Append|Replace|SetAttributes|Open)"]
PS_ALLOWED_WRITE = re.compile(r"\[System\.IO\.File\]::WriteAllText\(\$full,")


def _strip_ps_comments(text: str) -> str:
    text = re.sub(r"<#.*?#>", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    lines = []
    for line in text.splitlines():
        out, q = [], None
        for ch in line:
            if q:
                out.append(ch)
                if ch == q:
                    q = None
                continue
            if ch in ("'", '"'):
                q = ch
            elif ch == "#":
                break
            out.append(ch)
        lines.append("".join(out))
    return "\n".join(lines)


def scan_ps(text: str, name: str = "<ps1>") -> list[str]:
    errors: list[str] = []
    code = _strip_ps_comments(text.lstrip("﻿"))
    for no, line in enumerate(code.splitlines(), 1):
        if not line.strip():
            continue
        where = f"{name}:{no}"
        # 따옴표 안 글자는 명령이 아님
        bare = re.sub(r"'[^']*'|\"[^\"]*\"", "''", line)
        for m in re.finditer(r"\b([A-Z][a-z]+)-([A-Z][A-Za-z]+)\b", bare):
            cmdlet = m.group(0)
            if m.group(1) in PS_FORBIDDEN_VERBS and cmdlet not in PS_ALLOWED_CMDLETS:
                errors.append(f"{where}: 금지 cmdlet '{cmdlet}': {line.strip()}")
        for pat in PS_FORBIDDEN_WORDS:
            if re.search(pat, bare, flags=re.I):
                errors.append(f"{where}: 금지 패턴 {pat}: {line.strip()}")
        if re.search(r"\[(System\.)?IO\.File\]::Write", bare) and not PS_ALLOWED_WRITE.search(bare):
            errors.append(f"{where}: 결과 파일($full) 밖으로 쓰기 금지: {line.strip()}")
        for m in re.finditer(r"(?<![0-9])([0-9*]?)>>?\s*([^\s)]+)", bare):
            if m.group(2) != "$null" and not m.group(2).startswith("&"):
                errors.append(f"{where}: 리다이렉션 쓰기 금지 '{m.group(0)}': {line.strip()}")
    return errors


def scan_file(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix == ".sh":
        return scan_bash(text, str(path))
    if path.suffix == ".ps1":
        return scan_ps(text, str(path))
    return [f"{path}: 수집기 확장자는 .sh 또는 .ps1 만 허용"]


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):  # 영문 Windows(cp1252) 콘솔에서 한글 출력이 죽지 않게
        try:
            "판정".encode(getattr(stream, "encoding", None) or "ascii")
        except (UnicodeEncodeError, LookupError):
            stream.reconfigure(encoding="utf-8", errors="replace")
    errors = [e for p in argv for e in scan_file(Path(p))]
    for e in errors:
        print(e)
    print(f"읽기 전용 검사: 파일 {len(argv)}개, 위반 {len(errors)}건")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
