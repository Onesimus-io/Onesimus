# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Jörg Bernau

<#
.SYNOPSIS
    Adds or removes the Microsoft Defender real-time exclusion of ofd.exe.

.DESCRIPTION
    Run by the MSI (feature Ofd) as SYSTEM, without a window:
      ofd-defender.ps1 -Action Add    -Path "C:\Program Files\Onesimus\bin\ofd.exe"
      ofd-defender.ps1 -Action Remove -Path "C:\Program Files\Onesimus\bin\ofd.exe"

    Why: Defender scans every file ofd reads during a backup. Measured on
    2026-11-28 (400 000 files, 119 GB): 70 KB/s to 3 MB/s, about 10 hours,
    MsMpEng using six times the CPU of ofd. A process exclusion stops the
    scans of files that ofd opens. Files ofd writes during a restore are
    then not scanned on write either; Defender scans them when another
    program opens them.

    A failure never stops the installation: when Defender is the active
    protection and the exclusion cannot be set (managed centrally, tamper
    protection), a warning goes to the MSI log and to the Windows
    Application event log, so an administrator can set it by policy.
    When another antivirus is active, Defender is passive; the note says
    to add the exclusion there.

    Exit code: 0 done or nothing to do, 1 warning (the MSI ignores it).
#>
param(
    [Parameter(Mandatory)] [ValidateSet('Add', 'Remove')] [string]$Action,
    [Parameter(Mandatory)] [string]$Path
)

$ErrorActionPreference = 'Stop'

function Write-Note([string]$Text, [switch]$Warning) {
    $prefix = if ($Warning) { 'WARNING' } else { 'INFO' }
    # Standard output lands in the MSI log (WixQuietExec).
    Write-Output "ofd-defender: ${prefix}: $Text"
    if ($Warning) {
        try {
            # The MsiInstaller source exists on every Windows system.
            Write-EventLog -LogName Application -Source 'MsiInstaller' -EventId 1001 `
                -EntryType Warning -Message "Onesimus ofd: $Text"
        } catch {
            Write-Output "ofd-defender: INFO: no event log entry: $($_.Exception.Message)"
        }
    }
}

try {
    $status = Get-MpComputerStatus
} catch {
    Write-Note "Microsoft Defender is not available ($($_.Exception.Message)); no exclusion needed."
    exit 0
}

$mode = [string]$status.AMRunningMode
$active = ($mode -eq 'Normal')

if ($Action -eq 'Remove') {
    try {
        Remove-MpPreference -ExclusionProcess $Path
        Write-Note "Defender exclusion of $Path removed."
    } catch {
        # Nothing to remove, or managed centrally: not an error on uninstall.
        Write-Note "Defender exclusion of $Path not removed: $($_.Exception.Message)"
    }
    exit 0
}

try {
    Add-MpPreference -ExclusionProcess $Path
} catch {
    if ($active) {
        Write-Note -Warning ("Microsoft Defender is the active protection, but the real-time exclusion " +
            "of $Path could not be set ($($_.Exception.Message)). Backups will be much slower. " +
            "Add the process exclusion by policy (Group Policy, Intune) or by hand: " +
            "Add-MpPreference -ExclusionProcess '$Path'")
        exit 1
    }
    Write-Note "Defender is not the active protection (mode: $mode); exclusion not set: $($_.Exception.Message)"
}

if (-not $active) {
    Write-Note -Warning ("Microsoft Defender is not the active protection (mode: $mode); another antivirus " +
        "is probably running. Add a real-time exclusion for $Path there, otherwise backups will be much slower.")
    exit 1
}

# Check that the exclusion is in place. When exclusions are hidden from
# local administrators, the list cannot be read: that is not a failure.
try {
    $exclusions = @((Get-MpPreference).ExclusionProcess)
    if ($exclusions -and ($exclusions -notcontains $Path) -and ($exclusions[0] -notlike 'N/A*')) {
        Write-Note -Warning ("The Defender exclusion of $Path was accepted but is not in the list; " +
            "a policy may override it. Check: Get-MpPreference | Select-Object -ExpandProperty ExclusionProcess")
        exit 1
    }
} catch {
    Write-Note "Defender exclusions could not be read back: $($_.Exception.Message)"
}

Write-Note "Defender real-time exclusion of $Path set."
exit 0
