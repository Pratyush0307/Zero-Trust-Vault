<#
.SYNOPSIS
    Create a scoped Windows Defender Firewall inbound rule for Zero-Trust Vault (TCP 5000).
    Must be run in an Administrator PowerShell window.
#>

$ErrorActionPreference = "Stop"
$RuleName = "Zero Trust Vault LAN"
$Port = 5000

$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if (-not $IsAdmin) {
    Write-Host "[ERROR] Administrator privileges are required to configure Windows Firewall." -ForegroundColor Red
    Write-Host "Right-click Terminal / PowerShell -> Run as Administrator, then re-run this script." -ForegroundColor Yellow
    exit 1
}

$Existing = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
if ($Existing) {
    Write-Host "[INFO] Firewall rule '$RuleName' already exists. No duplicate created." -ForegroundColor Yellow
    exit 0
}

try {
    New-NetFirewallRule `
        -DisplayName $RuleName `
        -Description "Allow inbound local-subnet TCP port 5000 traffic for Zero-Trust Vault LAN mode." `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -LocalPort $Port `
        -RemoteAddress LocalSubnet `
        -Profile Private,Domain | Out-Null

    Write-Host "[SUCCESS] Created firewall rule '$RuleName' (Inbound TCP $Port, RemoteAddress=LocalSubnet)." -ForegroundColor Green
} catch {
    Write-Host "[ERROR] Failed to create firewall rule '$RuleName': $_" -ForegroundColor Red
    exit 1
}
