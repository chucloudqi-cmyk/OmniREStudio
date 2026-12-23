# Run elevated inside the Windows guest image build (not at analysis time).
# Pre-authorizes the bundled frida-server path so fresh snapshots do not raise a firewall prompt.
$ErrorActionPreference = 'Stop'
$programs = @('C:\OmniRE\frida-server.exe', 'D:\frida-server.exe')
$existing = Get-NetFirewallRule -DisplayName 'OmniRE Frida Server' -ErrorAction SilentlyContinue
if (-not $existing) {
  New-NetFirewallRule -DisplayName 'OmniRE Frida Server' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 27042 -Program $programs[0] -Profile Any | Out-Null
  New-NetFirewallRule -DisplayName 'OmniRE Frida Server (disposable disk)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 27042 -Program $programs[1] -Profile Any | Out-Null
}
Write-Output 'OmniRE Frida firewall rules installed. Rebuild the guest image, then run --guest-frida without UAC automation.'
