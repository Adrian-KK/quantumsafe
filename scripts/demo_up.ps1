$ErrorActionPreference = 'Stop'
$previous = @($env:QS_ECDSA_KEY, $env:QS_NEW_ECDSA_KEY)
Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    $env:QS_ECDSA_KEY = $null
    $env:QS_NEW_ECDSA_KEY = $null
    & node apps/bridge/demo-up.ts @args
    $result = $LASTEXITCODE
} finally {
    $env:QS_ECDSA_KEY = $previous[0]
    $env:QS_NEW_ECDSA_KEY = $previous[1]
    Pop-Location
}
exit $result
