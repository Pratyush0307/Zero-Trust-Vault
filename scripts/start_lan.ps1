<#
.SYNOPSIS
    Start Zero-Trust Vault in Wi-Fi / LAN mode on 0.0.0.0:5000 (debug disabled).
#>

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

$VenvActivate = Join-Path $ProjectRoot "venv\Scripts\Activate.ps1"
$VenvPython = Join-Path $ProjectRoot "venv\Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    Write-Host "[ERROR] Virtual environment not found at: $VenvPython" -ForegroundColor Red
    Write-Host "Create it first with: python -m venv venv" -ForegroundColor Yellow
    exit 1
}

if (Test-Path $VenvActivate) {
    & $VenvActivate
}

# Dynamically detect active IPv4 address (prefer adapter with default gateway, excluding VPN/virtual if possible)
$NetConfig = Get-NetIPConfiguration | Where-Object {
    $_.IPv4DefaultGateway -ne $null -and
    $_.NetAdapter.Status -eq "Up" -and
    $_.InterfaceAlias -notmatch "Loopback|CloudflareWARP|VirtualBox|VMware"
} | Select-Object -First 1

if (-not $NetConfig) {
    $NetConfig = Get-NetIPConfiguration | Where-Object {
        $_.IPv4Address -ne $null -and $_.NetAdapter.Status -eq "Up"
    } | Select-Object -First 1
}

$LanIP = if ($NetConfig -and $NetConfig.IPv4Address) {
    $NetConfig.IPv4Address.IPAddress
} else {
    $null
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Zero-Trust Vault - LAN Deployment Mode (Debug Disabled)" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Local URL : http://127.0.0.1:5000" -ForegroundColor Green
if ($LanIP) {
    Write-Host "  LAN URL   : http://${LanIP}:5000" -ForegroundColor Green
    Write-Host "  Adapter   : $($NetConfig.InterfaceAlias)" -ForegroundColor Gray
} else {
    Write-Host "  LAN URL   : [Could not detect active LAN IPv4 address]" -ForegroundColor Yellow
}
Write-Host ""
Write-Host "  Instructions for client devices:" -ForegroundColor White
Write-Host "  1. Connect your phone/laptop to the SAME Wi-Fi or mobile hotspot." -ForegroundColor Gray
Write-Host "  2. Open the LAN URL above in a browser (use HTTP, not HTTPS)." -ForegroundColor Gray
Write-Host "  3. Ensure Windows Firewall allows TCP 5000 (run scripts\setup_lan_firewall.ps1 as Admin)." -ForegroundColor Gray
Write-Host "  4. Press Ctrl+C in this window to stop the server." -ForegroundColor Gray
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

$env:FLASK_RUN_HOST = "0.0.0.0"
$env:FLASK_RUN_PORT = "5000"
$env:FLASK_DEBUG = "0"

try {
    & $VenvPython run.py
} catch {
    Write-Host "[ERROR] Failed to start Zero-Trust Vault: $_" -ForegroundColor Red
    exit 1
}
