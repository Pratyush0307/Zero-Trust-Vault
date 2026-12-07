<#
.SYNOPSIS
    Safely remove the Windows Defender Firewall rule created for Zero-Trust Vault.
    Must be run in an Administrator PowerShell window.
#>

$ErrorActionPreference = "Stop"
$RuleName = "Zero Trust Vault LAN"

$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if (-not $IsAdmin) {
    Write-Host "[ERROR] Administrator privileges are required to remove Windows Firewall rules." -ForegroundColor Red
    Write-Host "Right-click Terminal / PowerShell -> Run as Administrator, then re-run this script." -ForegroundColor Yellow
    exit 1
}

$Existing = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
if (-not $Existing) {
    Write-Host "[INFO] Firewall rule '$RuleName' does not exist. Nothing to remove." -ForegroundColor Yellow
    exit 0
}

try {
    Remove-NetFirewallRule -DisplayName $RuleName
    Write-Host "[SUCCESS] Removed firewall rule '$RuleName'." -ForegroundColor Green
} catch {
    Write-Host "[ERROR] Failed to remove firewall rule '$RuleName': $_" -ForegroundColor Red
    exit 1
}
