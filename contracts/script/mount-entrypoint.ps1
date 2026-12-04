[CmdletBinding()]
param([ValidateRange(1, 65535)][int]$Port = 18547)

$ErrorActionPreference = 'Stop'
$rpc = "http://127.0.0.1:$Port"

function Invoke-LocalRpc([string]$Method, [object[]]$Parameters = @()) {
    $body = ConvertTo-Json -InputObject @{
        jsonrpc = '2.0'; id = 1; method = $Method; params = $Parameters
    } -Depth 4 -Compress
    $reply = Invoke-RestMethod -Uri $rpc -Method Post -ContentType 'application/json' -Body $body
    if ($reply.error) { throw "$Method failed: $($reply.error.message)" }
    return $reply.result
}

if ((Invoke-LocalRpc 'web3_clientVersion') -notmatch 'anvil' -or (Invoke-LocalRpc 'eth_chainId') -ne '0x7a69') {
    throw 'Expected an isolated Anvil node on chain 31337'
}
$node = Invoke-LocalRpc 'anvil_nodeInfo'
if ($node.hardFork -ne 'Prague' -or $node.forkConfig.forkUrl) {
    throw 'Expected a standalone Anvil node running Prague'
}
$latest = Invoke-LocalRpc 'eth_getBlockByNumber' @('latest', $false)
if ($latest.number -ne '0x0' -or [Convert]::ToInt64($latest.gasLimit.Substring(2), 16) -ne 60000000) {
    throw 'Expected a fresh Anvil node with a 60,000,000 block gas limit'
}

Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    forge script script/ExportEntryPointFixture.s.sol:ExportEntryPointFixture
    if ($LASTEXITCODE) { throw 'Could not export EntryPoint fixture' }
    $fixture = Get-Content -Raw -LiteralPath './cache/phase2-entrypoint.json' | ConvertFrom-Json
    foreach ($address in @($fixture.entryPoint, $fixture.senderCreator)) {
        if ((Invoke-LocalRpc 'eth_getCode' @($address, 'latest')) -ne '0x') {
            throw "Fixture address already occupied: $address"
        }
    }
    Invoke-LocalRpc 'anvil_setCode' @($fixture.senderCreator, $fixture.senderCreatorCode) | Out-Null
    Invoke-LocalRpc 'anvil_setCode' @($fixture.entryPoint, $fixture.entryPointCode) | Out-Null
    Invoke-LocalRpc 'anvil_setStorageAt' @($fixture.entryPoint, $fixture.guardSlot, $fixture.guardValue) | Out-Null
    if ((Invoke-LocalRpc 'eth_getCode' @($fixture.entryPoint, 'latest')) -ne $fixture.entryPointCode -or
        (Invoke-LocalRpc 'eth_getCode' @($fixture.senderCreator, 'latest')) -ne $fixture.senderCreatorCode -or
        (Invoke-LocalRpc 'eth_getStorageAt' @($fixture.entryPoint, $fixture.guardSlot, 'latest')) -ne $fixture.guardValue) {
        throw 'Mounted fixture differs from its export'
    }
    Write-Output "Mounted EntryPoint v0.7 at $($fixture.entryPoint) with SenderCreator at $($fixture.senderCreator)"
} finally {
    Pop-Location
}
