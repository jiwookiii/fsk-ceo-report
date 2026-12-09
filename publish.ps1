# 대표님 보고 판 교체 + 계정 맞추기(한 번에)
#   계정·비밀번호의 원본은 fsk-report(..\site). 매번 그 keys.json·u.enc.json을 복사한 뒤 새 판을 만들고 예전 판을 지움
#   → 판이 지금 계정으로 다시 잠기므로 관리자 초기화·계정 추가도 이 스크립트 한 번이면 이 사이트에 반영됨
#   관리 도구도 fsk-report의 tools/site.mjs를 그대로 씀(사본 없음)
# 사용: fsk-report\ceo-site에서  .\publish.ps1 [-Html ..\build-nov\11월_대표님보고_초안.html] [-Month 2026-11] [-Date 2026-12-09]
param(
  [string]$Html = '..\build-nov\11월_대표님보고_초안.html',
  [string]$Month = '2026-11',
  [string]$Label = '대표님 보고',
  [string]$Date = (Get-Date -Format 'yyyy-MM-dd'),
  [string]$Summary = '2026년 11월 경영실적 대표님 보고',
  [string]$Message = '대표님 보고 판 교체(계정은 fsk-report와 같게)'
)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$fsk = (Resolve-Path '..\site').Path; $tool = Join-Path $fsk 'tools\site.mjs'
function Run { & node $tool @args; if ($LASTEXITCODE -ne 0) { throw "site.mjs $($args[0]) 실패" } }

git -C $fsk pull -q --ff-only; if ($LASTEXITCODE -ne 0) { throw 'fsk-report 저장소를 최신으로 받지 못함' }
git pull -q --ff-only; if ($LASTEXITCODE -ne 0) { throw '이 저장소를 최신으로 받지 못함' }
Copy-Item -LiteralPath "$fsk\data\keys.json", "$fsk\data\u.enc.json" -Destination 'data' -Force
$env:FSK_SITE = $PWD.Path
$old = @((& node $tool list) | ForEach-Object { if ($_ -match '^\s+(v[0-9a-f]{12})\s') { $Matches[1] } })
Run add --html $Html --month $Month --label $Label --date $Date --summary $Summary
foreach ($v in $old) { Run drop $v }
Run verify
if ((Get-FileHash "$fsk\data\keys.json").Hash -ne (Get-FileHash 'data\keys.json').Hash) { throw 'keys.json이 fsk-report와 다름' }
# u.enc.json은 저장할 때마다 새 무작위 값으로 다시 잠겨 바이트가 달라짐 → 풀어 본 계정 목록(아이디·이름·워터마크)으로 비교
$acct = { param($s) $env:FSK_SITE = $s; @(& node $tool list) | Where-Object { $_ -notmatch '^\s+v[0-9a-f]{12}\s' -and $_ -notmatch '^판 ' } }
$mine = & $acct $PWD.Path; $theirs = & $acct $fsk; $env:FSK_SITE = $PWD.Path
if (($mine -join "`n") -ne ($theirs -join "`n")) { throw '계정 목록이 fsk-report와 다름' }
.\deploy.ps1 -Message $Message -VercelUrl '' -SiteUrl 'https://jiwookiii.github.io/fsk-dashboard-summary/'
