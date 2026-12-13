# Install or update AREI as an isolated uv tool (native Windows).
#   .\scripts\install.ps1             install from this checkout
#   .\scripts\install.ps1 -Source X   install from a path, wheel or git URL
param([string]$Source = (Resolve-Path "$PSScriptRoot\..").Path,
      [string]$Python = $(if ($env:AREI_PYTHON) { $env:AREI_PYTHON } else { "3.12" }))
$ErrorActionPreference = "Stop"
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Error "uv is required (https://docs.astral.sh/uv/getting-started/installation/)"
    exit 5
}
# --reinstall rebuilds even when the version number is unchanged (uv caches built wheels).
uv tool install --python $Python --force --reinstall $Source
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$areiBin = Get-Command arei -ErrorAction SilentlyContinue
if ($areiBin) {
    & $areiBin.Source version
} elseif (Test-Path "$HOME\.local\bin\arei.exe") {
    & "$HOME\.local\bin\arei.exe" version
    Write-Host "note: add '$HOME\.local\bin' to PATH (or run 'uv tool update-shell') and open a new terminal"
}
foreach ($tool in "sops", "age") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        Write-Host "note: '$tool' not found; it is needed only for the SOPS+age vault"
    }
}
Write-Host "Next: 'arei init' (new setup) or 'arei migrate --dry-run' (existing v2 setup), then 'arei doctor'."
