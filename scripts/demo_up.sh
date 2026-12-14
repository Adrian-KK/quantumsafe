#!/bin/sh
set -eu
unset QS_ECDSA_KEY QS_NEW_ECDSA_KEY
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
exec node apps/bridge/demo-up.ts "$@"
