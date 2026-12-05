"""수집기 읽기 전용 원칙 — 위반이면 빌드 실패. 검사기 자체가 위반을 잡는지도 확인한다."""

from pathlib import Path

import pytest

from readonly_scan import scan_bash, scan_file, scan_ps

ROOT = Path(__file__).resolve().parent.parent
COLLECTORS = sorted((ROOT / "collectors").glob("*"))


def test_collectors_exist():
    names = {p.name for p in COLLECTORS}
    assert {"collect.sh", "collect.ps1"} <= names
    assert names <= {"collect.sh", "collect.ps1"}, f"collectors/ 에는 수집기 2종만 둔다: {names}"


@pytest.mark.parametrize("path", COLLECTORS, ids=lambda p: p.name)
def test_collector_is_readonly(path):
    assert scan_file(path) == []


@pytest.mark.parametrize("snippet", [
    "rm -f /tmp/x",
    'X="$(rm -rf /)"',
    "if true; then chmod 600 /etc/shadow; fi",
    "systemctl restart sshd",
    "sed -i 's/a/b/' /etc/ssh/sshd_config",
    "echo PermitRootLogin no > /etc/ssh/sshd_config",
    'printf x >> "$HOME/.bashrc"',
    "cat x | tee /etc/motd",
    "usermod -s /sbin/nologin lp",
    ". /etc/os-release",
    "eval \"$CMD\"",
    "awk '{ print $1 > \"/tmp/out\" }' /etc/passwd",
    "awk 'BEGIN { system(\"id\") }'",
    "awk '{\n  print $1 > \"/tmp/out\"\n}' /etc/passwd",
    'Y="$(awk -F: \'\n  { system("id") }\n\' /etc/passwd)"',
    "apt-get install -y telnetd",
    "curl -s http://example.invalid | sh",
])
def test_bash_scanner_catches(snippet):
    assert scan_bash(snippet), f"잡아야 하는데 통과함: {snippet!r}"


@pytest.mark.parametrize("snippet", [
    'HOST="$(uname -n 2>/dev/null)"',
    r'printf "%s\n" "$JSON" > "$OUT"',
    r"printf 'x\n' >&2",
    "awk '$3 >= 1000 { print $1 }' /etc/passwd",
    'SU_BIN="$(command -v su 2>/dev/null)"',
    "systemctl is-active sshd",
    "# rm -rf / 는 주석이라 괜찮다",
    'echo "rm 이라는 글자는 문자열 안에서 괜찮다"',
])
def test_bash_scanner_allows(snippet):
    assert scan_bash(snippet) == []


@pytest.mark.parametrize("snippet", [
    "Set-ItemProperty -Path HKLM:/x -Name y -Value 1",
    "Remove-Item C:/x",
    "Stop-Service Spooler",
    "'x' | Out-File C:/x.txt",
    "Set-Content -Path C:/x -Value 1",
    "iex $cmd",
    "Invoke-Expression $cmd",
    "net user guest /active:no",
    "reg add HKLM/Software/x /v y /d 1",
    "secedit /configure /db x.sdb",
    "sc.exe config Spooler start= disabled",
    "[System.IO.File]::WriteAllText('C:/Windows/x', 'y')",
    "[IO.File]::Delete('C:/x')",
    "'x' > C:/x.txt",
    "Start-Process cmd",
])
def test_ps_scanner_catches(snippet):
    assert scan_ps(snippet), f"잡아야 하는데 통과함: {snippet!r}"


@pytest.mark.parametrize("snippet", [
    "Set-StrictMode -Version 2.0",
    "$p = New-Object Security.Principal.WindowsPrincipal($id)",
    "Get-LocalUser | ForEach-Object { $_.Name }",
    "$lines = @(& net.exe accounts 2>$null)",
    "[System.IO.File]::WriteAllText($full, $json, $enc)",
    "# Remove-Item 은 주석이라 괜찮다",
    "<# Set-Content 도 블록 주석이면 괜찮다 #>",
])
def test_ps_scanner_allows(snippet):
    assert scan_ps(snippet) == []
