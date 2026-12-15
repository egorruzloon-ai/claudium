[CmdletBinding(DefaultParameterSetName = 'Signed')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Signed')][string] $SignedSetup,
    [Parameter(Mandatory, ParameterSetName = 'Unsigned')][string] $UnsignedSetup,
    [Parameter(Mandatory, ParameterSetName = 'Unsigned')][ValidatePattern('^[0-9a-fA-F]{64}$')][string] $ExpectedSetupSha256,
    [Parameter(Mandatory)][string] $TrustedChromiumManifest,
    [Parameter(Mandatory, ParameterSetName = 'Signed')][ValidatePattern('^[0-9a-fA-F]{40}$')][string] $SignerThumbprint,
    [Parameter(Mandatory)][string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
$unsigned = $PSCmdlet.ParameterSetName -eq 'Unsigned'
$setupPath = if ($unsigned) { $UnsignedSetup } else { $SignedSetup }
$setup = (Get-Item -LiteralPath $setupPath).FullName
$trusted = Get-Content -LiteralPath $TrustedChromiumManifest -Raw | ConvertFrom-Json
if ($trusted.Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' -or
    $trusted.Sha256 -notmatch '^[0-9a-fA-F]{64}$' -or
    $trusted.Source -notmatch '^https://[^/@?#\s]+/[^?#\s]+$') {
    throw 'The reviewed Chromium manifest must contain Version, Sha256 and an HTTPS Source.'
}
$verifiedHash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
$signature = Get-AuthenticodeSignature -LiteralPath $setup
if ($unsigned) {
    if ($verifiedHash -ne $ExpectedSetupSha256 -or $signature.Status -ne 'NotSigned') {
        throw 'The unsigned setup must match the SHA-256 from the trusted build output.'
    }
} elseif ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $SignerThumbprint) {
    throw 'The setup executable must have a valid Authenticode signature from the approved signer.'
}

$info = New-Object System.Diagnostics.ProcessStartInfo
$info.FileName = $setup
$info.Arguments = '--chromium-provenance'
$info.UseShellExecute = $false
$info.RedirectStandardOutput = $true
$process = [Diagnostics.Process]::Start($info)
try {
    $read = $process.StandardOutput.ReadToEndAsync()
    if (-not $process.WaitForExit(10000)) {
        $process.Kill()
        throw 'Setup did not report Chromium provenance within 10 seconds.'
    }
    if ($process.ExitCode -ne 0) {
        throw 'Setup failed to report Chromium provenance.'
    }
    $embedded = $read.GetAwaiter().GetResult() | ConvertFrom-Json
} finally {
    $process.Dispose()
}
if ($embedded.Version -cne $trusted.Version -or $embedded.Source -cne $trusted.Source -or
    $embedded.Sha256 -ne $trusted.Sha256) {
    throw 'The setup does not contain the reviewed Chromium provenance.'
}

$null = New-Item -ItemType Directory -Force -Path $OutputDirectory
$release = Join-Path $OutputDirectory 'Claudium-Setup-win-x64.exe'
$temporary = Join-Path $OutputDirectory ("Claudium-Setup." + [Guid]::NewGuid().ToString('N') + '.stage')
try {
    Copy-Item -LiteralPath $setup -Destination $temporary
    $hash = (Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash
    if ($hash -ne $verifiedHash) {
        throw 'Setup changed during verification.'
    }
    Move-Item -LiteralPath $temporary -Destination $release -Force
    "$hash  Claudium-Setup-win-x64.exe" | Set-Content -LiteralPath (Join-Path $OutputDirectory 'SHA256SUMS.txt') -Encoding ascii
} finally {
    if (Test-Path -LiteralPath $temporary) {
        Remove-Item -LiteralPath $temporary
    }
}
