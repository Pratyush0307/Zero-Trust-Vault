<#
.SYNOPSIS
    Diagnose Wi-Fi / LAN readiness for Zero-Trust Vault on TCP port 5000.
#>

$ErrorActionPreference = "Continue"
$RuleName = "Zero Trust Vault LAN"

Write-Host ""
Write-Host "=== Zero-Trust Vault LAN Diagnostics ===" -ForegroundColor Cyan

# 1. Active Network Adapter, IPv4, Default Gateway
$NetConfig = Get-NetIPConfiguration | Where-Object {
    $_.IPv4DefaultGateway -ne $null -and
    $_.NetAdapter.Status -eq "Up" -and
    $_.InterfaceAlias -notmatch "Loopback|CloudflareWARP|VirtualBox|VMware"
} | Select-Object -First 1

if ($NetConfig) {
    $LanIP = $NetConfig.IPv4Address.IPAddress
    $Gateway = $NetConfig.IPv4DefaultGateway.NextHop
    Write-Host "[OK] Active Adapter   : $($NetConfig.InterfaceAlias)" -ForegroundColor Green
    Write-Host "[OK] IPv4 Address     : $LanIP" -ForegroundColor Green
    Write-Host "[OK] Default Gateway  : $Gateway" -ForegroundColor Green
} else {
    $LanIP = $null
    Write-Host "[WARN] No active non-virtual IPv4 adapter with a default gateway detected." -ForegroundColor Yellow
}

# 2. Port 5000 Listening Check
$Listeners = Get-NetTCPConnection -LocalPort 5000 -State Listen -ErrorAction SilentlyContinue
if ($Listeners) {
    $BindAddrs = ($Listeners | Select-Object -ExpandProperty LocalAddress -Unique) -join ", "
    Write-Host "[OK] Port 5000 Listen : $BindAddrs" -ForegroundColor Green
    if ($BindAddrs -eq "127.0.0.1") {
        Write-Host "[WARN] Flask is bound ONLY to 127.0.0.1 (localhost). Run .\scripts\start_lan.ps1 for 0.0.0.0:5000." -ForegroundColor Yellow
    }
} else {
    Write-Host "[FAIL] Nothing is listening on TCP port 5000. Start server with .\scripts\start_lan.ps1." -ForegroundColor Red
}

# 3. Flask Process Check
$PyProcs = Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match "run\.py|flask" }
if ($PyProcs) {
    Write-Host "[OK] Flask Process    : Running (PID: $(($PyProcs.ProcessId) -join ', '))" -ForegroundColor Green
} else {
    Write-Host "[WARN] No Flask python.exe process detected." -ForegroundColor Yellow
}

# 4. Firewall Rule Check
$FwRule = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
if ($FwRule) {
    Write-Host "[OK] Firewall Rule    : '$RuleName' present (Enabled=$($FwRule.Enabled))" -ForegroundColor Green
} else {
    Write-Host "[WARN] Firewall Rule    : '$RuleName' not found. Run .\scripts\setup_lan_firewall.ps1 as Admin." -ForegroundColor Yellow
}

# 5. Localhost HTTP Health Check
try {
    $LocalResp = Invoke-WebRequest -Uri "http://127.0.0.1:5000/health" -TimeoutSec 3 -UseBasicParsing
    Write-Host "[OK] Localhost Health : HTTP $($LocalResp.StatusCode)" -ForegroundColor Green
} catch {
    Write-Host "[FAIL] Localhost Health : Unreachable (http://127.0.0.1:5000/health)" -ForegroundColor Red
}

# 6. LAN IP HTTP Health Check (from this laptop)
if ($LanIP) {
    try {
        $LanResp = Invoke-WebRequest -Uri "http://${LanIP}:5000/health" -TimeoutSec 3 -UseBasicParsing
        Write-Host "[OK] LAN IP Health    : HTTP $($LanResp.StatusCode) (http://${LanIP}:5000/health)" -ForegroundColor Green
    } catch {
        Write-Host "[FAIL] LAN IP Health    : Unreachable (http://${LanIP}:5000/health)" -ForegroundColor Red
    }
}

Write-Host ""
Write-Host "Troubleshooting Checklist for External Devices:" -ForegroundColor White
Write-Host " - Ensure client device is on the SAME Wi-Fi / mobile hotspot as this laptop." -ForegroundColor Gray
Write-Host " - Disable 'AP / Client Isolation' if using a router/hotspot that blocks peer-to-peer traffic." -ForegroundColor Gray
Write-Host " - Verify Windows network profile is 'Private' (not 'Public') or run setup_lan_firewall.ps1." -ForegroundColor Gray
Write-Host " - Note: Localhost/LAN HTTP check only verifies this machine; test http://<LAN_IP>:5000 from your phone." -ForegroundColor Gray
Write-Host ""
