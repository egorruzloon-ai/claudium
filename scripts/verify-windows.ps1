# Reports the installed Claudium components and runs the Release test suite.
[CmdletBinding()]
param(
    [string]$RepoRoot = (Resolve-Path "$PSScriptRoot\..").Path
)

$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'Claudium.Firewall'
$logDirectory = Join-Path $RepoRoot 'artifacts'
$log = Join-Path $logDirectory 'windows-verify.log'
$null = New-Item -ItemType Directory -Force -Path $logDirectory

function Add-Line([string]$text) {
    $text | Add-Content -LiteralPath $log -Encoding UTF8
    Write-Host $text
}

Set-Content -LiteralPath $log -Encoding UTF8 -Value '== Claudium Windows verification =='
Add-Line ("Windows build: " + [Environment]::OSVersion.Version.Build)
Add-Line ("Time (UTC): " + [DateTime]::UtcNow.ToString('u'))

$service = Get-Service -Name 'ClaudiumFirewall' -ErrorAction SilentlyContinue
if ($service) {
    Add-Line ("Firewall service: " + $service.Status)
} else {
    Add-Line 'Firewall service: absent'
}

foreach ($file in @('app\Claudium.exe', 'bin\BrowserGuard.FirewallBroker.exe', 'browser\chrome.exe')) {
    $path = Join-Path $root $file
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        Add-Line ("{0}: {1}" -f $file, (Get-Item -LiteralPath $path).VersionInfo.ProductVersion)
    } else {
        Add-Line ("{0}: absent" -f $file)
    }
}

$journal = Join-Path $root 'firewall-journal.json'
Add-Line ("Firewall journal present: " + (Test-Path -LiteralPath $journal -PathType Leaf))

try {
    $rules = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object DisplayName -like 'BrowserGuard-*')
    Add-Line ("Claudium firewall rules found: " + $rules.Count)
} catch {
    Add-Line 'Could not enumerate Claudium firewall rules'
}

$dotnet = Get-Command dotnet -CommandType Application
Add-Line ("SDK: " + (& $dotnet.Source --version))

Push-Location -LiteralPath $RepoRoot
try {
    & $dotnet.Source test BrowserGuard.sln -c Release --nologo | ForEach-Object { Add-Line $_ }
    $testExit = $LASTEXITCODE
    Add-Line ("Test exit code: " + $testExit)
} finally {
    Pop-Location
}

exit $testExit
