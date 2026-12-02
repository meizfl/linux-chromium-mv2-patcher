param(
    [Parameter(Mandatory = $true)]
    [string]$Chrome,
    [string]$Python = 'python.exe',
    [switch]$Optimize,
    [switch]$Elevated,
    [ValidateRange(1, 60)]
    [int]$IntervalMinutes = 2,
    [string]$TaskName = 'Chromium MV2 patch watcher'
)

$ErrorActionPreference = 'Stop'
$Chrome = (Resolve-Path -LiteralPath $Chrome).Path
if ([IO.Path]::GetFileName($Chrome) -notin @('chrome.exe', 'chromium.exe')) {
    throw 'Specify the installed chrome.exe or chromium.exe.'
}
$Python = (Get-Command $Python -CommandType Application).Source

$State = Join-Path (Join-Path $env:LOCALAPPDATA 'Chromium-MV2') 'watch'
$Hasher = [Security.Cryptography.SHA256]::Create()
try {
    $Id = [BitConverter]::ToString($Hasher.ComputeHash(
        [Text.Encoding]::UTF8.GetBytes($Chrome.ToLowerInvariant()))).Replace('-', '').Substring(0, 24)
} finally {
    $Hasher.Dispose()
}

$User = [Security.Principal.WindowsIdentity]::GetCurrent()
$Level = 'Limited'
if ($Elevated) {
    $Principal = [Security.Principal.WindowsPrincipal]::new($User)
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this registration from an elevated PowerShell to use -Elevated.'
    }
    $ProtectedRoots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) |
        Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' }
    foreach ($Path in @($PSScriptRoot, $Python, $Chrome)) {
        $InProgramFiles = $ProtectedRoots | Where-Object {
            $Path.StartsWith($_, [StringComparison]::OrdinalIgnoreCase)
        }
        if (-not $InProgramFiles) {
            throw 'For -Elevated, install the patcher, Python and Chrome in administrator-controlled folders under Program Files.'
        }
    }
    $State = Join-Path $PSScriptRoot 'watch-state'
    $Level = 'Highest'
}
$State = Join-Path $State $Id
$Script = Join-Path $PSScriptRoot 'mv2watch.py'
$Arguments = '-E -s "{0}" --chrome "{1}" --state-dir "{2}"' -f $Script, $Chrome, $State
if ($Optimize) { $Arguments += ' --optimize' }
& $Python -I -c 'import sys, capstone; assert sys.platform == "win32"'
if ($LASTEXITCODE -ne 0) { throw 'Install Python for Windows and the project requirements first.' }
$PythonWindowless = Join-Path (Split-Path -Parent $Python) 'pythonw.exe'
if (Test-Path -LiteralPath $PythonWindowless -PathType Leaf) { $Python = $PythonWindowless }
$TaskPrincipal = New-ScheduledTaskPrincipal -UserId $User.Name -LogonType Interactive -RunLevel $Level
$Trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
$Action = New-ScheduledTaskAction -Execute $Python -Argument $Arguments -WorkingDirectory $PSScriptRoot
$Settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger `
    -Principal $TaskPrincipal -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Output "Registered $TaskName. Log: $State\watch.log"
