#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-$HOME/.local}"

usage() {
    cat <<EOF
Usage: ./install.sh [--prefix <dir>] [-h|--help]

Build mac-mold in release mode (thermally throttled with CARGO_BUILD_JOBS=2)
and install the binary to \${PREFIX}/bin/mac-mold (default: \$HOME/.local/bin/mac-mold).

Options:
  --prefix <dir>   Installation prefix (overrides PREFIX env var)
  -h, --help       Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --prefix)
            if [[ $# -lt 2 ]]; then
                echo "install.sh: missing argument after --prefix" >&2
                exit 1
            fi
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#--prefix=}"
            shift
            ;;
        *)
            echo "install.sh: unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "Building mac-mold (release, CARGO_BUILD_JOBS=2)..."
if [[ "$(uname -m)" == "arm64" ]]; then
    BUILD_RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C target-cpu=native"
    CARGO_BUILD_JOBS=2 RUSTFLAGS="$BUILD_RUSTFLAGS" cargo build --release
else
    CARGO_BUILD_JOBS=2 cargo build --release
fi

BIN_DIR="$PREFIX/bin"
DEST="$BIN_DIR/mac-mold"
mkdir -p "$BIN_DIR"
install -m 0755 target/release/mac-mold "$DEST"

echo "Installed: $DEST"
"$DEST" --version

cat <<EOF

To use mac-mold with Cargo, add the following to ~/.cargo/config.toml:

[target.aarch64-apple-darwin]
linker = "$DEST"
EOF
