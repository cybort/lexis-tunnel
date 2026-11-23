$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$dest = Join-Path $env:LOCALAPPDATA "Lexis"
$app = Join-Path $dest "public\agent"
$scriptDest = Join-Path $dest "scripts"
New-Item -ItemType Directory -Force -Path $app, $scriptDest | Out-Null
$agentNames = @(
  "lexis-agent.mjs", "lexis-frame.mjs", "lexis-http.mjs", "lexis-tun.mjs", "lexis-dns-local.mjs",
  "lexis-udp-flow.mjs", "lexis-dns6.mjs", "lexis-ip.mjs", "lexis-ip6.mjs", "lexis-attribution.mjs",
  "zstd.wasm", "lexis.config.json"
)
foreach ($name in $agentNames) {
  $src = Join-Path $here $name
  if (-not (Test-Path $src)) { $src = Join-Path (Split-Path $here) $name }
  Copy-Item $src $app -Force
}
$runtime = @("lexis-status-auth.mjs", "lexis-readiness.mjs", "lexis-readiness-events.mjs", "lexis-readiness-static.mjs", "lexis-diag-synth.mjs")
foreach ($name in $runtime) {
  $src = Join-Path (Join-Path $here "scripts") $name
  if (-not (Test-Path $src)) { $src = Join-Path (Join-Path (Split-Path (Split-Path (Split-Path $here))) "scripts") $name }
  Copy-Item $src $scriptDest -Force
}
foreach ($name in @("windivert-redirect.c", "lexis-tls.crt", "lexis-tls.key", "lexis.seal.json", "lexis.passphrase")) {
  $src = Join-Path $here $name
  if (Test-Path $src) { Copy-Item $src $app -Force }
}
$wintunDir = Join-Path $app "windows"
New-Item -ItemType Directory -Force -Path $wintunDir | Out-Null
$androidDir = Join-Path $app "android"
New-Item -ItemType Directory -Force -Path $androidDir | Out-Null
$capture = Join-Path $here "android\lexis-android-capture.mjs"
if (-not (Test-Path $capture)) { $capture = Join-Path (Split-Path $here) "android\lexis-android-capture.mjs" }
if (Test-Path $capture) { Copy-Item $capture $androidDir -Force }
foreach ($name in @("lexis-wintun.mjs", "lexis-wintun-bridge.mjs", "lexis-wintun-ipc.mjs", "lexis-wintun-route.mjs", "lexis-wintun-startup.mjs", "wintun-probe.c", "wintun-loader.c", "wintun-loader.h", "wintun-verify.c", "wintun-verify.h", "wintun-sha256.c", "wintun-sha256.h", "wintun-api.h", "wintun-session.c", "wintun-session.h", "wintun-ipc.c", "wintun-ipc.h", "wintun-signature.c", "wintun-signature.h", "wintun-host-ops.c", "wintun-host-ops.h", "wintun-native-ops.c", "wintun-native-ops.h", "lexis-wintun-bind.c", "lexis-wintun-helper.c", "WINTUN.md", "AUTHENTICODE-PUBLISHER-POLICY.md")) {
  $src = Join-Path $here $name
  if (-not (Test-Path $src)) { $src = Join-Path (Join-Path $here "windows") $name }
  if (Test-Path $src) { Copy-Item $src (Join-Path $wintunDir $name) -Force }
}
$headerDest = Join-Path $wintunDir "wintun"
New-Item -ItemType Directory -Force -Path (Join-Path $headerDest "include") | Out-Null
foreach ($rel in @("wintun/include/wintun.h", "wintun/LICENSE.txt", "wintun/PIN.json", "wintun/ORIGIN.md")) {
  $src = Join-Path $here $rel
  if (-not (Test-Path $src)) { $src = Join-Path (Join-Path $here "windows") $rel }
  if (Test-Path $src) {
    $destFile = Join-Path $wintunDir $rel
    New-Item -ItemType Directory -Force -Path (Split-Path $destFile) | Out-Null
    Copy-Item $src $destFile -Force
  }
}
function Lock-Lexis([string]$path) {
  if (-not (Test-Path $path)) { return }
  $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  icacls $path /inheritance:r | Out-Null
  icacls $path /grant:r "${me}:(R,W)" | Out-Null
}
foreach ($name in @("lexis.config.json", "lexis.seal.json", "lexis.passphrase", "lexis-tls.key")) {
  Lock-Lexis (Join-Path $app $name)
}
$node = (Get-Command node -ErrorAction SilentlyContinue).Source
if (-not $node) { throw "需要 Node.js 22。安装后再运行本脚本。" }
$arg = "`"$app\lexis-agent.mjs`""
$action = New-ScheduledTaskAction -Execute $node -Argument $arg -WorkingDirectory $app
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "LexisAgent" -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName "LexisAgent"
Write-Output "词隙已在登录时后台常驻。状态页 http://127.0.0.1:17890/"
