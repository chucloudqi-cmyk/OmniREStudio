# OmniRE Studio guest provisioning for the VirtIO-serial runtime primary path (v3.1+).
# Run elevated inside the Windows guest image. Provisions:
#   C:\ProgramData\OmniRE\virtio-runtime.cmd  (SYSTEM wrapper; waits for the disposable payload disk)
#   Scheduled task OmniREVirtioRuntime (SYSTEM, HighestAvailable, AtStartup)
# The wrapper only starts an agent when D:\omni-virtio-agent.exe exists on the payload disk,
# so COM2/Frida/render runs that do not deliver that file are unaffected.
#
# Prerequisite: signed Red Hat vioser driver installed (Windows device \\.\Global\omni-runtime).
# No driver binaries or guest images are stored in this repository.
[CmdletBinding()]
param(
    [string]$TaskName = 'OmniREVirtioRuntime',
    [string]$InstallDir = 'C:\ProgramData\OmniRE'
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principalCheck = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principalCheck.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'provision-virtio-runtime.ps1 must run elevated inside the guest' }
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$wrapper = Join-Path $InstallDir 'virtio-runtime.cmd'
$wrapperLines = @(
    '@echo off',
    'setlocal',
    'for /L %%i in (1,1,180) do (',
    '  if exist D:\omni-virtio-agent.exe goto run',
    '  ping -n 2 127.0.0.1 >nul',
    ')',
    'exit /b 0',
    ':run',
    ':loop',
    'if not exist D:\omni-virtio-agent.exe exit /b 0',
    'D:\omni-virtio-agent.exe --runtime-server --virtio >> C:\ProgramData\OmniRE\virtio-runtime.log 2>&1',
    'if errorlevel 1 (',
    '  ping -n 2 127.0.0.1 >nul',
    '  goto loop',
    ')',
    'exit /b 0'
)
Set-Content -Path $wrapper -Value $wrapperLines -Encoding ASCII
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c "' + $wrapper + '"')
$trigger = New-ScheduledTaskTrigger -AtStartup
$taskPrincipal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $taskPrincipal -Settings $settings -Force | Out-Null
Write-Output ('Provisioned ' + $TaskName + ' -> ' + $wrapper + ' (' + (Get-Item $wrapper).Length + ' bytes)')
