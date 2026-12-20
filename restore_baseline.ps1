$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$backupRoot = Join-Path $root 'backups'

if (-not (Test-Path $backupRoot)) {
    Write-Error "No backups folder found at $backupRoot"
}

$latest = Get-ChildItem -Path $backupRoot -Directory |
    Where-Object { $_.Name -like 'baseline_before_mitre_enrichment_*' } |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

if (-not $latest) {
    Write-Error 'No baseline backup folder found.'
}

Write-Output "Restoring from: $($latest.FullName)"

Copy-Item (Join-Path $latest.FullName 'main.py') (Join-Path $root 'backend\main.py') -Force
Copy-Item (Join-Path $latest.FullName 'mitre_mapper.py') (Join-Path $root 'backend\mitre_mapper.py') -Force
Copy-Item (Join-Path $latest.FullName 'inference.py') (Join-Path $root 'backend\inference.py') -Force
Copy-Item (Join-Path $latest.FullName 'log_parser.py') (Join-Path $root 'backend\log_parser.py') -Force
Copy-Item (Join-Path $latest.FullName 'start_shield.bat') (Join-Path $root 'start_shield.bat') -Force

Write-Output 'Restore completed.'
