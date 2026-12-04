#!/usr/bin/env bash
set -euo pipefail

archive_directory=${1:-}
library=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/lib
mkdir -p -- "$library"

install_archive() {
    local name=$1 repo=$2 commit=$3 sha=$4
    local destination="$library/$name" staging archive
    if [[ -e $destination ]]; then
        if [[ ! -f $destination/.pinned-commit || $(<"$destination/.pinned-commit") != "$commit" ]]; then
            printf 'Unexpected dependency directory %s\n' "$destination" >&2
            return 1
        fi
        return
    fi

    staging=$(mktemp -d "$library/.install-XXXXXXXX")
    if [[ -n $archive_directory ]]; then
        archive="$archive_directory/$name.tar.gz"
    else
        archive="$staging/source.tar.gz"
        curl --fail --location --silent --show-error "https://codeload.github.com/$repo/tar.gz/$commit" --output "$archive"
    fi
    printf '%s  %s\n' "$sha" "$archive" | sha256sum --check --status
    mkdir -- "$staging/source"
    tar -xzf "$archive" -C "$staging/source" --strip-components=1
    printf '%s\n' "$commit" > "$staging/source/.pinned-commit"
    mv -T -- "$staging/source" "$destination"
    if [[ -z $archive_directory ]]; then
        rm -- "$archive"
    fi
    rmdir -- "$staging"
    printf '%s %s\n' "$name" "$commit"
}

install_archive account-abstraction eth-infinitism/account-abstraction 7af70c8993a6f42973f520ae0752386a5032abe7 1332720ec19c0b20e21d4803bfa8c4accee8b48635797d88027374223f25c11d
install_archive openzeppelin-contracts OpenZeppelin/openzeppelin-contracts e4f70216d759d8e6a64144a9e1f7bbeed78e7079 49c41e34c683c6593932aa6c5485e621e61ec55d2b9c7c74b5e1aed99c9715a5
install_archive forge-std foundry-rs/forge-std 8bbcf6e3f8f62f419e5429a0bd89331c85c37824 8b2279ebeb0ba8954b43492d75e00957482a11c93dd46ef0d436a5e11c702a1a
install_archive mldsa-solidity skalenetwork/mldsa-solidity 088fee22dcacfc788fbf79bcc1b62daf4f26a5cf 6392a5357cae43c435057943c1a66e8d08004113b6aabfd53757a0f47addd65c
install_archive pq-verifier-interface skalenetwork/pq-verifier-interface 6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02 e0a57f257ccb7714544977bb8d716ef0f703af18a4af7c615aaa2bf8d206640b
