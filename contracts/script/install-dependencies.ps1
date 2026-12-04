[CmdletBinding()]
param([string]$ArchiveDirectory)

$ErrorActionPreference = 'Stop'
$contracts = Split-Path -Parent $PSScriptRoot
$library = Join-Path $contracts 'lib'
$pins = @(
    @{
        Name = 'account-abstraction'; Repo = 'eth-infinitism/account-abstraction'
        Commit = '7af70c8993a6f42973f520ae0752386a5032abe7'
        Sha256 = '1332720EC19C0B20E21D4803BFA8C4ACCEE8B48635797D88027374223F25C11D'
    },
    @{
        Name = 'openzeppelin-contracts'; Repo = 'OpenZeppelin/openzeppelin-contracts'
        Commit = 'e4f70216d759d8e6a64144a9e1f7bbeed78e7079'
        Sha256 = '49C41E34C683C6593932AA6C5485E621E61EC55D2B9C7C74B5E1AED99C9715A5'
    },
    @{
        Name = 'forge-std'; Repo = 'foundry-rs/forge-std'
        Commit = '8bbcf6e3f8f62f419e5429a0bd89331c85c37824'
        Sha256 = '8B2279EBEB0BA8954B43492D75E00957482A11C93DD46EF0D436A5E11C702A1A'
    },
    @{
        Name = 'mldsa-solidity'; Repo = 'skalenetwork/mldsa-solidity'
        Commit = '088fee22dcacfc788fbf79bcc1b62daf4f26a5cf'
        Sha256 = '6392A5357CAE43C435057943C1A66E8D08004113B6AABFD53757A0F47ADDD65C'
    },
    @{
        Name = 'pq-verifier-interface'; Repo = 'skalenetwork/pq-verifier-interface'
        Commit = '6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02'
        Sha256 = 'E0A57F257CCB7714544977BB8D716EF0F703AF18A4AF7C615AAA2BF8D206640B'
    }
)

New-Item -ItemType Directory -Force -Path $library | Out-Null
foreach ($pin in $pins) {
    $destination = Join-Path $library $pin.Name
    $stamp = Join-Path $destination '.pinned-commit'
    if (Test-Path -LiteralPath $destination) {
        if (!(Test-Path -LiteralPath $stamp) -or (Get-Content -Raw -LiteralPath $stamp).Trim() -ne $pin.Commit) {
            throw "Unexpected dependency directory $destination"
        }
        continue
    }

    $staging = Join-Path $library ('.install-' + [guid]::NewGuid())
    $extract = Join-Path $staging 'source'
    New-Item -ItemType Directory -Force -Path $extract | Out-Null
    if ($ArchiveDirectory) {
        $archive = Join-Path $ArchiveDirectory ($pin.Name + '.tar.gz')
    } else {
        $archive = Join-Path $staging 'source.tar.gz'
        curl.exe --fail --location --silent --show-error "https://codeload.github.com/$($pin.Repo)/tar.gz/$($pin.Commit)" --output $archive
        if ($LASTEXITCODE) { throw "Download failed for $($pin.Name)" }
    }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash -ne $pin.Sha256) {
        throw "Archive hash mismatch for $($pin.Name)"
    }
    tar.exe -xzf $archive -C $extract --strip-components=1
    if ($LASTEXITCODE) { throw "Extraction failed for $($pin.Name)" }
    Set-Content -LiteralPath (Join-Path $extract '.pinned-commit') -Value $pin.Commit -Encoding Ascii
    Move-Item -LiteralPath $extract -Destination $destination
    if (!$ArchiveDirectory) { Remove-Item -LiteralPath $archive }
    Remove-Item -LiteralPath $staging
    Write-Output "$($pin.Name) $($pin.Commit)"
}
