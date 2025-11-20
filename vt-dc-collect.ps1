<#
.SYNOPSIS
  Offline collection and basic hunting from a DC with fixed volume layout.

.ASSUMPTIONS
  - System volume: D:\
  - Windows directory: D:\Windows
  - AD database: E:\AD\NTDS
  - SYSVOL: E:\AD\SYSVOL

.EXAMPLE
  .\Collect-DCForensics_Fixed.ps1 -OutputRoot 'D:\DC_Collection\DC01' -CopyNTDSFull -CopySYSVOLFull
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputRoot,

    # Only if you really want full copies (large: 3GB+ / 1.5GB+)
    [switch]$CopyNTDSFull,
    [switch]$CopySYSVOLFull,

    [string[]]$KeywordList = @(
        'ntdsutil',
        'vssadmin',
        'shadow copy',
        'ifm',
        'create full',
        'Magnet RAM Capture',
        'Mimikatz',
        'mimikatz',
        'Impacket',
        'secretsdump',
        'Fast Reverse Proxy',
        'frp.ini',
        'frpc',
        'frps',
        'portproxy',
        'netsh interface portproxy',
        'rundll32 lsass',
        'procdump',
        'lsass.dmp',
        'NTDS.dit',
        'NTDS',
        'wevtutil',
        'psExec',
        'psexec',
        'rar.exe',
        '7z.exe',
        'scp ',
        'ssh ',
        'certutil',
        'ldifde',
        'makecab',
        'reg save',
        'reg query',
        'powershell -enc',
        'invoke-mimikatz',
        'Invoke-Expression',
        'iex '
    )
)

# Fixed layout
$SystemDrive   = 'D:\'
$WindowsRoot   = 'D:\Windows'
$UsersRoot     = 'D:\Users'
$AdRoot        = 'E:\AD'
$NtdsPath      = 'E:\AD\NTDS'
$SysvolPath    = 'E:\AD\SYSVOL'

Write-Host "[*] SystemDrive : $SystemDrive"
Write-Host "[*] WindowsRoot : $WindowsRoot"
Write-Host "[*] AD root     : $AdRoot"
Write-Host "[*] OutputRoot  : $OutputRoot"

# Basic checks (just warnings if missing)
foreach ($p in @($SystemDrive, $WindowsRoot, $AdRoot)) {
    if (-not (Test-Path $p)) {
        Write-Warning "Expected path missing: $p"
    }
}

# Create output folder structure
$paths = @{
    Root          = $OutputRoot
    Logs          = Join-Path $OutputRoot 'Logs'
    NTDS          = Join-Path $OutputRoot 'NTDS'
    Registry      = Join-Path $OutputRoot 'Registry'
    Prefetch      = Join-Path $OutputRoot 'Prefetch'
    Tasks         = Join-Path $OutputRoot 'Tasks'
    Sysvol        = Join-Path $OutputRoot 'SYSVOL'
    Inventories   = Join-Path $OutputRoot 'Inventories'
    Hashes        = Join-Path $OutputRoot 'Hashes'
    KeywordHits   = Join-Path $OutputRoot 'KeywordHits'
    Firewall      = Join-Path $OutputRoot 'Firewall'
    TempListings  = Join-Path $OutputRoot 'TempListings'
    Sysmon        = Join-Path $OutputRoot 'Sysmon'
}

foreach ($p in $paths.GetEnumerator()) {
    New-Item -ItemType Directory -Force -Path $p.Value | Out-Null
}

function Copy-IfExists {
    param(
        [Parameter(Mandatory=$true)][string]$Source,
        [Parameter(Mandatory=$true)][string]$Destination,
        [switch]$Recurse
    )
    if (Test-Path -Path $Source) {
        Write-Host "[*] Copying $Source -> $Destination"
        try {
            if ($Recurse) {
                Copy-Item -Path $Source -Destination $Destination -Recurse -Force -ErrorAction Stop
            } else {
                Copy-Item -Path $Source -Destination $Destination -Force -ErrorAction Stop
            }
        } catch {
            Write-Warning "Failed to copy '$Source' : $_"
        }
    } else {
        Write-Host "[*] Not found: $Source"
    }
}

# -------------------------------------------------------------------------
# 1. NTDS / AD database artefacts
#    - Always: directory listing for metadata
#    - Optional: full copy (large) with -CopyNTDSFull
# -------------------------------------------------------------------------
if (Test-Path $NtdsPath) {
    Write-Host "[*] NTDS path: $NtdsPath"

    try {
        Get-ChildItem -Path $NtdsPath -Recurse -ErrorAction SilentlyContinue |
            Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc, LastAccessTimeUtc |
            Export-Csv -NoTypeInformation -Path (Join-Path $paths.NTDS 'NTDS_DirListing.csv')
    } catch {
        Write-Warning "Failed NTDS dir listing: $_"
    }

    if ($CopyNTDSFull) {
        Copy-IfExists -Source $NtdsPath -Destination (Join-Path $paths.NTDS 'NTDS_Full') -Recurse
    } else {
        Write-Host "[*] Skipping full NTDS copy (use -CopyNTDSFull to enable)."
    }
} else {
    Write-Warning "NTDS path not found: $NtdsPath"
}

# -------------------------------------------------------------------------
# 2. SYSVOL
#    - Always: directory listing
#    - Optional: full copy (large) with -CopySYSVOLFull
# -------------------------------------------------------------------------
if (Test-Path $SysvolPath) {
    Write-Host "[*] SYSVOL path: $SysvolPath"

    try {
        Get-ChildItem -Path $SysvolPath -Recurse -ErrorAction SilentlyContinue |
            Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc, LastAccessTimeUtc |
            Export-Csv -NoTypeInformation -Path (Join-Path $paths.Sysvol 'SYSVOL_DirListing.csv')
    } catch {
        Write-Warning "Failed SYSVOL dir listing: $_"
    }

    if ($CopySYSVOLFull) {
        Copy-IfExists -Source $SysvolPath -Destination (Join-Path $paths.Sysvol 'SYSVOL_Full') -Recurse
    } else {
        Write-Host "[*] Skipping full SYSVOL copy (use -CopySYSVOLFull to enable)."
    }
} else {
    Write-Warning "SYSVOL path not found: $SysvolPath"
}

# -------------------------------------------------------------------------
# 3. Registry hives
# -------------------------------------------------------------------------
$configPath = Join-Path $WindowsRoot 'System32\Config'
if (Test-Path $configPath) {
    $hives = @('SYSTEM','SOFTWARE','SAM','SECURITY','DEFAULT')
    foreach ($h in $hives) {
        $src = Join-Path $configPath $h
        Copy-IfExists -Source $src -Destination $paths.Registry
    }
    Copy-IfExists -Source (Join-Path $configPath '*.log') -Destination $paths.Registry
} else {
    Write-Warning "Registry config path not found: $configPath"
}

# -------------------------------------------------------------------------
# 4. Event logs (*.evtx)
# -------------------------------------------------------------------------
$evtxPath = Join-Path $WindowsRoot 'System32\winevt\Logs'
Copy-IfExists -Source (Join-Path $evtxPath '*.evtx') -Destination $paths.Logs

# -------------------------------------------------------------------------
# 5. Sysmon artefacts (EVTX + binaries + configs)
# -------------------------------------------------------------------------
Write-Host "[*] Checking for Sysmon artefacts..."

# Sysmon EVTX log (already covered by *.evtx above but this is explicit)
$sysmonEvtx = Join-Path $WindowsRoot 'System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx'
Copy-IfExists -Source $sysmonEvtx -Destination $paths.Logs

# Sysmon executables (32-bit / 64-bit)
$sysmonBins = @(
    Join-Path $WindowsRoot 'Sysmon.exe',
    Join-Path $WindowsRoot 'Sysmon64.exe',
    Join-Path (Join-Path $WindowsRoot 'System32') 'Sysmon.exe',
    Join-Path (Join-Path $WindowsRoot 'System32') 'Sysmon64.exe'
)

foreach ($bin in $sysmonBins) {
    Copy-IfExists -Source $bin -Destination $paths.Sysmon
}

# Common Sysmon config locations
$sysmonConfigCandidates = @(
    Join-Path $WindowsRoot 'Sysmon.xml',
    'D:\ProgramData\Sysmon',
    'D:\ProgramData\Microsoft\Sysmon',
    'D:\Sysmon',
    'D:\SysmonConfig',
    'D:\Tools\Sysmon',
    'D:\Tools\SysmonConfig'
) | Where-Object { Test-Path $_ }

foreach ($cfg in $sysmonConfigCandidates) {
    Copy-IfExists -Source $cfg -Destination $paths.Sysmon -Recurse
}

Write-Host "[*] Sysmon artefact extraction complete."

# -------------------------------------------------------------------------
# 6. Prefetch (executed binaries)
# -------------------------------------------------------------------------
$prefetchPath = Join-Path $WindowsRoot 'Prefetch'
Copy-IfExists -Source $prefetchPath -Destination $paths.Prefetch -Recurse

# -------------------------------------------------------------------------
# 7. Scheduled Tasks
# -------------------------------------------------------------------------
$tasksPath1 = Join-Path $WindowsRoot 'System32\Tasks'
$tasksPath2 = Join-Path $WindowsRoot 'Tasks'          # legacy

Copy-IfExists -Source $tasksPath1 -Destination (Join-Path $paths.Tasks 'System32Tasks') -Recurse
Copy-IfExists -Source $tasksPath2 -Destination (Join-Path $paths.Tasks 'LegacyTasks') -Recurse

try {
    Get-ChildItem -Path $tasksPath1 -Recurse -ErrorAction SilentlyContinue |
        Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc, LastAccessTimeUtc |
        Export-Csv -NoTypeInformation -Path (Join-Path $paths.Tasks 'Tasks_DirListing.csv')
} catch {
    Write-Warning "Failed to enumerate tasks: $_"
}

# -------------------------------------------------------------------------
# 8. Firewall logs
# -------------------------------------------------------------------------
$fwLogRoot = Join-Path $WindowsRoot 'System32\LogFiles'
Copy-IfExists -Source (Join-Path $fwLogRoot 'Firewall\*') -Destination (Join-Path $paths.Firewall 'Firewall') -Recurse
Copy-IfExists -Source (Join-Path $fwLogRoot 'HTTPERR\*') -Destination (Join-Path $paths.Firewall 'HTTPERR') -Recurse

# -------------------------------------------------------------------------
# 9. Inventory of executables and archives
# -------------------------------------------------------------------------
Write-Host "[*] Building executable and archive inventories..."

$inventoryScope = @(
    $WindowsRoot,
    (Join-Path $SystemDrive 'Program Files'),
    (Join-Path $SystemDrive 'Program Files (x86)')
) | Where-Object { Test-Path $_ }

$exeInventoryFile  = Join-Path $paths.Inventories 'Executables.csv'
$arcInventoryFile  = Join-Path $paths.Inventories 'Archives.csv'

try {
    Get-ChildItem -Path $inventoryScope -Include *.exe,*.dll,*.sys -Recurse -ErrorAction SilentlyContinue |
        Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc, LastAccessTimeUtc |
        Export-Csv -NoTypeInformation -Path $exeInventoryFile
    Write-Host "[*] Executable inventory -> $exeInventoryFile"
} catch {
    Write-Warning "Failed to enumerate executables: $_"
}

try {
    Get-ChildItem -Path $SystemDrive -Include *.zip,*.rar,*.7z,*.cab -Recurse -ErrorAction SilentlyContinue |
        Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc, LastAccessTimeUtc |
        Export-Csv -NoTypeInformation -Path $arcInventoryFile
    Write-Host "[*] Archive inventory -> $arcInventoryFile"
} catch {
    Write-Warning "Failed to enumerate archives: $_"
}

# -------------------------------------------------------------------------
# 10. Temp folders + Users (including user dir list)
# -------------------------------------------------------------------------
Write-Host "[*] Enumerating Temp folders and Users..."

$tempPaths = @(
    (Join-Path $WindowsRoot 'Temp'),
    (Join-Path $SystemDrive 'Temp')
) | Where-Object { Test-Path $_ }

# Temp files listing
$tempListingFile = Join-Path $paths.TempListings 'TempFiles.csv'
try {
    if ($tempPaths.Count -gt 0) {
        Get-ChildItem -Path $tempPaths -Recurse -ErrorAction SilentlyContinue |
            Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc, LastAccessTimeUtc |
            Export-Csv -NoTypeInformation -Path $tempListingFile
        Write-Host "[*] Temp files listing -> $tempListingFile"
    }
} catch {
    Write-Warning "Failed to enumerate Temp files: $_"
}

# Users directory list (D:\Users)
if (Test-Path $UsersRoot) {
    $usersDirListFile = Join-Path $paths.Inventories 'Users_Directories.csv'
    try {
        Get-ChildItem -Path $UsersRoot -Directory -ErrorAction SilentlyContinue |
            Select-Object Name, FullName, CreationTimeUtc, LastWriteTimeUtc, LastAccessTimeUtc |
            Export-Csv -NoTypeInformation -Path $usersDirListFile
        Write-Host "[*] Users directory listing -> $usersDirListFile"
    } catch {
        Write-Warning "Failed to enumerate Users directories: $_"
    }

    # Optional: all files under Users (can be large)
    $usersFilesFile = Join-Path $paths.TempListings 'UsersFiles.csv'
    try {
        Get-ChildItem -Path $UsersRoot -Recurse -ErrorAction SilentlyContinue |
            Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc, LastAccessTimeUtc |
            Export-Csv -NoTypeInformation -Path $usersFilesFile
        Write-Host "[*] Users files listing -> $usersFilesFile"
    } catch {
        Write-Warning "Failed to enumerate Users files: $_"
    }
} else {
    Write-Warning "Users root not found: $UsersRoot"
}

# -------------------------------------------------------------------------
# 11. Hashing selected high-value locations (NTDS + Windows\Temp)
# -------------------------------------------------------------------------
Write-Host "[*] Hashing selected high-value folders (NTDS + Windows\Temp)..."

$hashTargets = @()

if (Test-Path $NtdsPath) {
    $hashTargets += $NtdsPath
}

$winTemp = Join-Path $WindowsRoot 'Temp'
if (Test-Path $winTemp) {
    $hashTargets += $winTemp
}

$hashOutputFile = Join-Path $paths.Hashes 'Hashes_SHA256.csv'

if ($hashTargets.Count -gt 0) {
    try {
        foreach ($target in $hashTargets) {
            Write-Host "[*] Hashing $target ..."
            Get-ChildItem -Path $target -File -Recurse -ErrorAction SilentlyContinue |
                Get-FileHash -Algorithm SHA256 |
                Select-Object Path, Algorithm, Hash |
                Export-Csv -NoTypeInformation -Path $hashOutputFile -Append
        }
        Write-Host "[*] Hash list -> $hashOutputFile"
    } catch {
        Write-Warning "Hashing failed: $_"
    }
} else {
    Write-Host "[*] No hash targets found."
}

# -------------------------------------------------------------------------
# 12. Keyword search (restricted roots)
# -------------------------------------------------------------------------
Write-Host "[*] Running keyword search – may take a while."

$textFilePatterns = '*.log','*.txt','*.cfg','*.ini','*.ps1','*.psm1','*.bat','*.cmd','*.vbs','*.xml','*.csv'

$keywordRoots = @(
    $WindowsRoot,
    $UsersRoot,
    $AdRoot
) | Where-Object { Test-Path $_ }

$keywordHitFile = Join-Path $paths.KeywordHits 'KeywordHits.csv'

try {
    $candidateFiles = Get-ChildItem -Path $keywordRoots -Recurse -Include $textFilePatterns -ErrorAction SilentlyContinue

    if ($candidateFiles) {
        Select-String -Path $candidateFiles.FullName -Pattern $KeywordList -SimpleMatch -ErrorAction SilentlyContinue |
            Select-Object Path, LineNumber, Pattern, Line |
            Export-Csv -NoTypeInformation -Path $keywordHitFile
        Write-Host "[*] Keyword hits -> $keywordHitFile"
    } else {
        Write-Host "[*] No candidate text files found for keyword search."
    }
} catch {
    Write-Warning "Keyword search failed: $_"
}

Write-Host "[*] Collection complete for system (D:) / AD (E:) -> $OutputRoot"
