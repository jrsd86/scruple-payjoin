#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
echo 'Scruple PayJoin 0.2.3 | local devnet | disposable wallets' >&2
if [ "${1:-}" = --source ]; then shift; fi
mode=demo
case "${1:-}" in demo|receive|send) mode="$1"; shift;; esac
for tool in cargo cmake; do
    command -v "$tool" >/dev/null || { echo "Missing $tool. See README.md." >&2; exit 1; }
done
export CARGO_BUILD_JOBS=2 CMAKE_POLICY_VERSION_MINIMUM=3.5 CARGO_PROFILE_DEV_DEBUG=0
# Keep invitations out of Cargo's command log.
cargo build --locked --bin scruple-payjoin
exec "${CARGO_TARGET_DIR:-target}/debug/scruple-payjoin" "$mode" "$@"
