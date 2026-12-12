# Installs the scanners used by Sential AI into .tools (nothing is installed system-wide).
# Every archive is pinned to a version and checked against its published SHA-256 before it is unpacked.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\install-tools.ps1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$root = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $root '.tools'
$cache = Join-Path $dest '_downloads'
New-Item -ItemType Directory -Force $cache | Out-Null
$gh = 'https://github.com'

$tools = @(
  @{ name='nuclei';      url="$gh/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_windows_amd64.zip"; sha='bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2' }
  @{ name='katana';      url="$gh/projectdiscovery/katana/releases/download/v1.9.0/katana_1.9.0_windows_amd64.zip"; sha='9e74ba15955c6dcff1548d027f0b2bbad9addffba2c6817cc2a237754d6e62bd' }
  @{ name='httpx';       url="$gh/projectdiscovery/httpx/releases/download/v1.13.1/httpx_1.13.1_windows_amd64.zip"; sha='fcc86df0f8d72e98c9e14f2c43f8022f947edf08e90885124b1af04add69605e' }
  @{ name='gitleaks';    url="$gh/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip"; sha='d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e' }
  @{ name='trivy';       url="$gh/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_windows-64bit.zip"; sha='a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb' }
  @{ name='osv-scanner'; url="$gh/google/osv-scanner/releases/download/v2.7.1/osv-scanner_windows_amd64.exe"; sha='7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800' }
  @{ name='uv';          url="$gh/astral-sh/uv/releases/download/0.13.15/uv-x86_64-pc-windows-msvc.zip"; sha='acd56d3aa1f34368c52f7f5d3230abdf3e17f43247c396c0096821f5219b5c6c' }
  @{ name='jre';         url="$gh/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jre_x64_windows_hotspot_21.0.13.1_2.zip"; sha='e15ee1e54a5a3b38027a09cedfa87bc3348d7dd3ce50866dd3d9671d7fffc6c1' }
  @{ name='zap';         url="$gh/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Crossplatform.zip"; sha='128968bed4afebc7bc4d6170d34d31927f69e2b52913b164450c8567eef7100e' }
)

foreach ($t in $tools) {
  $dir = Join-Path $dest $t.name
  $marker = Join-Path $dir '.installed'
  if ((Test-Path $marker) -and ((Get-Content $marker -TotalCount 1) -eq $t.sha)) { Write-Output "$($t.name): already installed"; continue }
  $file = Join-Path $cache ([Uri]::UnescapeDataString(([Uri]$t.url).Segments[-1]))
  if (-not (Test-Path $file) -or (Get-FileHash $file -Algorithm SHA256).Hash.ToLower() -ne $t.sha) {
    Write-Output "$($t.name): downloading"
    # Resumes after a dropped connection or a short DNS outage instead of starting over.
    $ok = $false
    for ($try = 1; $try -le 20 -and -not $ok; $try++) {
      & cmd.exe /c "curl.exe -sSfL -C - --connect-timeout 20 -o `"$file`" `"$($t.url)`" 2>nul"
      $ok = $LASTEXITCODE -eq 0
      if (-not $ok) { Start-Sleep -Seconds 8 }
    }
    if (-not $ok) { throw "Download failed for $($t.name)" }
  }
  $actual = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
  if ($actual -ne $t.sha) { Remove-Item $file -Force; throw "$($t.name): checksum mismatch, file removed" }
  New-Item -ItemType Directory -Force $dir | Out-Null
  if ($file.EndsWith('.zip')) { & tar.exe -xf $file -C $dir; if ($LASTEXITCODE -ne 0) { throw "Unpack failed for $($t.name)" } }
  else { Copy-Item $file (Join-Path $dir "$($t.name).exe") -Force }
  Set-Content -Path $marker -Value $t.sha -Encoding ascii
  Write-Output "$($t.name): checksum ok, installed"
}

# Python scanners (Semgrep, Checkov) run in their own virtual environments.
$uv = (Get-ChildItem (Join-Path $dest 'uv') -Recurse -Filter uv.exe | Select-Object -First 1).FullName
$env:UV_PYTHON_INSTALL_DIR = Join-Path $dest 'python'
$env:UV_CACHE_DIR = Join-Path $dest '_uv-cache'

# Prefer a Python already installed on the machine. On systems with Application Control (Smart App
# Control / WDAC) the interpreter uv downloads is often blocked (os error 4551); a signed Python
# from python.org or the Microsoft Store is allowed. Install one with:
#   winget install -e --id Python.Python.3.12 --source winget --scope user
$sysPython = $null
foreach ($cand in @(
  (Get-Command python.exe -ErrorAction SilentlyContinue | Where-Object { $_.Source -notmatch 'WindowsApps|\.tools' } | Select-Object -First 1 -ExpandProperty Source),
  (Get-ChildItem "$env:LOCALAPPDATA\Programs\Python","$env:APPDATA\Python" -Recurse -Filter python.exe -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch 'venv|\.tools' } | Select-Object -First 1 -ExpandProperty FullName)
)) { if ($cand -and (Test-Path $cand)) { $sysPython = $cand; break } }

$ErrorActionPreference = 'Continue'
foreach ($p in @(@{n='semgrep';v='1.189.0'}, @{n='checkov';v='3.4.14'})) {
  $venv = Join-Path $dest $p.n
  if (-not (Test-Path (Join-Path $venv 'Scripts\python.exe'))) {
    if ($sysPython) { & $uv venv --quiet --no-config --python $sysPython $venv }
    else { & $uv venv --quiet --no-config --python 3.12 $venv }
  }
  if (-not (Test-Path (Join-Path $venv 'Scripts\python.exe'))) {
    Write-Output "$($p.n): SKIPPED - no usable Python. Install one (see note above) and re-run."
    continue
  }
  & $uv pip install --quiet --no-config --python (Join-Path $venv 'Scripts\python.exe') "$($p.n)==$($p.v)"
  if ($LASTEXITCODE -ne 0) { Write-Output "$($p.n): INSTALL FAILED (the scanner will report itself as not installed)."; continue }
  Write-Output "$($p.n): $($p.v) installed"
}
# Pre-download the Trivy vulnerability database so offline/air-gapped scans still work. Best effort:
# if the network is down the scan simply reports the DB as unavailable instead of inventing results.
$trivyExe = (Get-ChildItem (Join-Path $dest 'trivy') -Recurse -Filter trivy.exe -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
if ($trivyExe) {
  $trivyCache = Join-Path $PWD 'storage\tool-results\trivy\cache'
  New-Item -ItemType Directory -Force $trivyCache | Out-Null
  & $trivyExe image --download-db-only --timeout 30m --cache-dir $trivyCache
  if ($LASTEXITCODE -eq 0) { Write-Output 'trivy: vulnerability DB downloaded' }
  else { Write-Output 'trivy: DB download skipped (no network). Re-run this script when online.' }
}

# Nuclei needs its template library; without it the scanner cannot run. Download into .tools so the
# tool-locator finds it. Best effort: if offline, Nuclei reports itself as "templates not downloaded".
$nucleiExe = (Get-ChildItem (Join-Path $dest 'nuclei') -Recurse -Filter nuclei.exe -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
if ($nucleiExe) {
  $tplDir = Join-Path $dest 'nuclei-templates'
  & $nucleiExe -update-templates -update-template-dir $tplDir -disable-update-check
  $tplCount = (Get-ChildItem $tplDir -Recurse -Filter *.yaml -ErrorAction SilentlyContinue | Measure-Object).Count
  if ($tplCount -gt 0) { Write-Output "nuclei: $tplCount templates downloaded" }
  else { Write-Output 'nuclei: templates NOT downloaded (no network). Re-run this script when online.' }
}

Write-Output 'Tool setup finished.'
