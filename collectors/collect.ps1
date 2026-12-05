<#
  jutong-check Windows 수집기 — 읽기 전용 (PowerShell 5.1)

  KISA 공식 도구 아님. 결과는 담당자 검토용.
  이 스크립트는 서버 설정을 바꾸지 않는다. 쓰는 파일은 결과 JSON 하나뿐이며,
  쓰기·삭제·서비스 제어 명령이 들어오면 CI(tests/test_collector_readonly.py)가 실패한다.
  비밀번호·해시 같은 비밀값은 모으지 않는다.

  사용법: powershell -ExecutionPolicy Bypass -File collect.ps1 [-OutFile 결과.json | -OutFile -]
  M0 단계: W 항목 규칙은 아직 없고, 계정·비밀번호 정책 사실만 모은다.
#>
[CmdletBinding()]
param(
    [string]$OutFile = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'
$CollectorVersion = '0.1.0'

$hostName = $env:COMPUTERNAME
if (-not $OutFile) {
    $OutFile = 'jutong-{0}-{1}.json' -f $hostName, (Get-Date -Format 'yyyyMMddHHmmss')
}
if ($OutFile -ne '-' -and (Test-Path -LiteralPath $OutFile)) {
    [Console]::Error.WriteLine("이미 있는 파일은 덮어쓰지 않습니다: $OutFile")
    exit 2
}

$facts = [ordered]@{}

function Get-IntOrNull([string]$s) {
    if ($s -match '^\s*(-?[0-9]+)\s*$') { return [int]$Matches[1] }
    return $null
}

# ---------- 기본 정보 ----------
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $facts['os.caption'] = [string]$os.Caption
    $facts['os.version'] = [string]$os.Version
    $facts['os.build'] = [string]$os.BuildNumber
    $facts['os.product_type'] = [int]$os.ProductType   # 1 워크스테이션, 2 DC, 3 서버
} catch {
    $facts['os.caption'] = $null; $facts['os.version'] = $null
    $facts['os.build'] = $null; $facts['os.product_type'] = $null
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$facts['collector.is_admin'] = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ---------- 로컬 계정 ----------
try {
    $users = @(Get-LocalUser -ErrorAction Stop | ForEach-Object {
        [ordered]@{
            name              = [string]$_.Name
            sid_rid           = [int]($_.SID.Value -replace '^.*-', '')
            enabled           = [bool]$_.Enabled
            password_required = [bool]$_.PasswordRequired
            password_expires  = ($null -ne $_.PasswordExpires)
        }
    })
    $facts['accounts.local'] = $users
} catch {
    $facts['accounts.local'] = $null
}

# Administrators 그룹 (SID S-1-5-32-544, 언어와 무관)
try {
    $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { [string]$_.Name })
    $facts['group.administrators'] = $members
} catch {
    $facts['group.administrators'] = $null
}

# ---------- 비밀번호·잠금 정책 (net accounts, 읽기 전용) ----------
# 출력 문구는 OS 언어에 따라 달라지므로 줄 순서로 읽는다.
# 1 강제 로그오프, 2 최소 사용 기간, 3 최대 사용 기간, 4 최소 길이, 5 기록 개수, 6 잠금 임계값, 7 잠금 기간, 8 잠금 관찰 창
try {
    $lines = @(& net.exe accounts 2>$null | Where-Object { $_ -match ':' })
    function Get-NetValue([int]$i) {
        if ($lines.Count -lt $i) { return $null }
        return ($lines[$i - 1] -replace '^[^:]*:\s*', '').Trim()
    }
    $facts['net_accounts.min_password_age_days'] = Get-IntOrNull (Get-NetValue 2)
    $facts['net_accounts.max_password_age_days'] = Get-IntOrNull (Get-NetValue 3)
    $facts['net_accounts.min_password_length'] = Get-IntOrNull (Get-NetValue 4)
    $facts['net_accounts.password_history'] = Get-IntOrNull (Get-NetValue 5)
    $threshold = Get-NetValue 6
    $t = Get-IntOrNull $threshold
    if ($null -eq $t -and $threshold) { $t = 0 }   # "Never"/"사용 안 함" → 잠그지 않음
    $facts['net_accounts.lockout_threshold'] = $t
} catch {
    foreach ($k in 'min_password_age_days', 'max_password_age_days', 'min_password_length', 'password_history', 'lockout_threshold') {
        $facts["net_accounts.$k"] = $null
    }
}

# ---------- 출력 ----------
$doc = [ordered]@{
    schema       = 1
    collector    = [ordered]@{ name = 'collect.ps1'; version = $CollectorVersion }
    platform     = 'windows'
    collected_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    host         = [ordered]@{ hostname = $hostName }
    facts        = $facts
}
$json = $doc | ConvertTo-Json -Depth 6 -Compress

if ($OutFile -eq '-') {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    [Console]::Out.WriteLine($json)
} else {
    if ([System.IO.Path]::IsPathRooted($OutFile)) { $full = $OutFile } else { $full = Join-Path (Get-Location).Path $OutFile }
    [System.IO.File]::WriteAllText($full, $json, (New-Object System.Text.UTF8Encoding($false)))
    [Console]::Error.WriteLine("저장: $full")
}
