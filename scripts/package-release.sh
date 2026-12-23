#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(grep '^version = ' "$ROOT_DIR/Cargo.toml" | head -n 1 | cut -d'"' -f2)"
DIST_DIR="$ROOT_DIR/dist"
mkdir -p "$DIST_DIR"

echo "Building cloak v${VERSION} (release)..."
(cd "$ROOT_DIR" && cargo build --release)

TARBALL="$DIST_DIR/cloak-v${VERSION}-arm64-apple-darwin.tar.gz"
tar -C "$ROOT_DIR/target/release" -czf "$TARBALL" cloak
SHA256="$(shasum -a 256 "$TARBALL" | awk '{print $1}')"

echo "Packaged: $TARBALL"
echo "SHA256:   $SHA256"
