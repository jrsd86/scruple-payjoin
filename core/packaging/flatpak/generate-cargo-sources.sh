#!/usr/bin/env bash
# Generate packaging/flatpak/cargo-sources.json from Cargo.lock, so
# flatpak-builder can fetch every crate before its offline build.
#
# Downloads flatpak-builder-tools' cargo generator at a pinned commit,
# checks its hash, and runs it with uv (which supplies the script's Python
# dependencies). Run it from anywhere; it works on the repository root.
set -euo pipefail

GENERATOR_COMMIT=9d86d336a39b9af38b86f114b6ce5820fe260f91
GENERATOR_SHA256=0a2db6be87d75910facef28ab46d4d6460802e8419ab850d0caa6a364d26b380

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

curl -fsSL -o "$work/flatpak-cargo-generator.py" \
  "https://raw.githubusercontent.com/flatpak/flatpak-builder-tools/${GENERATOR_COMMIT}/cargo/flatpak-cargo-generator.py"
echo "${GENERATOR_SHA256}  $work/flatpak-cargo-generator.py" | sha256sum -c --quiet

uv run --quiet "$work/flatpak-cargo-generator.py" \
  "$root/Cargo.lock" -o "$root/packaging/flatpak/cargo-sources.json"
echo "Wrote packaging/flatpak/cargo-sources.json"
