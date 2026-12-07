# (C) Float64 2016 MIT license

# Add or remove a folder on the system PATH. Used by build.bat install / uninstall.
param([ValidateSet('add', 'remove')][string]$Action, [string]$Dir)
$ErrorActionPreference = 'Stop'

$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
# Read unexpanded, so entries such as %SystemRoot% are written back as they were.
$old = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
$parts = @($old -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ne $Dir.TrimEnd('\') })
if ($Action -eq 'add') { $parts += $Dir }
$key.SetValue('Path', ($parts -join ';'), 'ExpandString')
$key.Close()

# Setting and clearing a dummy variable tells running programs the environment changed.
[Environment]::SetEnvironmentVariable('APERTURE_PATH_REFRESH', '1', 'Machine')
[Environment]::SetEnvironmentVariable('APERTURE_PATH_REFRESH', $null, 'Machine')
