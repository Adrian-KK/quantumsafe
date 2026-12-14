# Run from contracts/. Isolate source-only build info from mixed test artifacts.
param([string]$Slither = "slither", [switch]$Wsl, [string]$Report)
$ErrorActionPreference = "Stop"
if ((& $Slither --version) -ne "0.11.6") { throw "Expected slither-analyzer 0.11.6" }
$dir = "cache/slither-$([guid]::NewGuid().ToString('N'))"
$build = @("build", "src", "--build-info", "--out", "$dir/out", "--cache-path", "$dir/cache", "--skip", "test", "script")
if ($Wsl) { wsl.exe -u root -- /root/.foundry/bin/forge @build } else { forge @build }
if ($LASTEXITCODE -ne 0) { throw "Foundry build failed" }
$options = @(".", "--config-file", "slither.config.json", "--foundry-ignore-compile",
             "--foundry-build-info-directory", "$dir/out/build-info")
if ($Report) {
    if (Test-Path -LiteralPath $Report) { throw "Choose a new report path" }
    $options += @("--json", $Report)
}
& $Slither @options
if ($LASTEXITCODE -ne 0) { throw "Slither analysis failed or found high-impact issues" }
