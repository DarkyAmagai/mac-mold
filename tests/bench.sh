#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# mac-mold Pure Link-Time Benchmark (mac-mold --release vs Apple ld)
#
# Measures median-of-N pure link latency (ms) on:
#   1. 40-file / 10,000-function C stress project (41 .o files, 30k+ symbols)
#   2. Linking mac-mold itself (capturing exact rustc linker args and replaying
#      pure link invocations against both Apple ld/cc and mac-mold --release)
#
# Usage:
#   ./tests/bench.sh [runs=5]
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RUNS="${1:-5}"

SDK_PATH="$(xcrun --show-sdk-path 2>/dev/null || echo "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk")"
SDK_VER="$(xcrun --show-sdk-version 2>/dev/null || echo "15.0")"
MIN_OS="14.0"

WORKDIR="$(mktemp -d /tmp/mac_mold_bench.XXXXXX)"
trap 'rm -rf "$WORKDIR"' EXIT

echo "Building mac-mold --release..."
cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" >/dev/null 2>&1
MOLD_BIN="$WORKDIR/mac-mold"
ln -sf "$REPO_ROOT/target/release/mac-mold" "$MOLD_BIN"
LD_BIN="$(which ld)"

median_ms() {
    python3 - "$@" <<'PY'
import sys
vals = sorted(float(x) for x in sys.argv[1:])
n = len(vals)
med = vals[n // 2] if n % 2 == 1 else (vals[n // 2 - 1] + vals[n // 2]) / 2.0
print(f"{med:.2f} (min={vals[0]:.2f}, max={vals[-1]:.2f})")
PY
}

time_cmd_ms() {
    python3 - "$@" <<'PY'
import subprocess, sys, time
t0 = time.perf_counter()
res = subprocess.run(sys.argv[1:], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
t1 = time.perf_counter()
if res.returncode != 0:
    sys.stderr.write(res.stderr.decode("utf-8", errors="replace"))
    sys.exit(res.returncode)
print(f"{(t1 - t0) * 1000.0:.2f}")
PY
}

echo ""
echo "=== Benchmark 1: 40-file / 10,000-function C Stress Project (median of $RUNS runs) ==="
mkdir -p "$WORKDIR/stress/src" "$WORKDIR/stress/obj"
python3 "$SCRIPT_DIR/fixtures/tier7/gen_stress.py" "$WORKDIR/stress/src" 40 250
pids=()
for srcf in "$WORKDIR"/stress/src/*.c; do
    base="$(basename "$srcf" .c)"
    clang -arch arm64 -O0 -c "$srcf" -o "$WORKDIR/stress/obj/${base}.o" &
    pids+=($!)
    if [[ ${#pids[@]} -ge 8 ]]; then
        for p in "${pids[@]}"; do wait "$p"; done
        pids=()
    fi
done
for p in "${pids[@]}"; do wait "$p"; done

OBJS=("$WORKDIR"/stress/obj/*.o)
LD_TIMES=()
MOLD_TIMES=()

# Warmup
"$LD_BIN" -arch arm64 -platform_version macos "$MIN_OS" "$SDK_VER" -syslibroot "$SDK_PATH" -o "$WORKDIR/stress_ld" "${OBJS[@]}" -lSystem
"$MOLD_BIN" -arch arm64 -platform_version macos "$MIN_OS" "$SDK_VER" -syslibroot "$SDK_PATH" -o "$WORKDIR/stress_mold" "${OBJS[@]}" -lSystem

# Verify both produce identical output
OUT_LD="$("$WORKDIR/stress_ld")"
OUT_MOLD="$("$WORKDIR/stress_mold")"
if [[ "$OUT_LD" != "$OUT_MOLD" ]]; then
    echo "ERROR: output mismatch! ld='$OUT_LD' vs mac-mold='$OUT_MOLD'" >&2
    exit 1
fi

for ((i = 1; i <= RUNS; i++)); do
    LD_TIMES+=("$(time_cmd_ms "$LD_BIN" -arch arm64 -platform_version macos "$MIN_OS" "$SDK_VER" -syslibroot "$SDK_PATH" -o "$WORKDIR/stress_ld" "${OBJS[@]}" -lSystem)")
    MOLD_TIMES+=("$(time_cmd_ms "$MOLD_BIN" -arch arm64 -platform_version macos "$MIN_OS" "$SDK_VER" -syslibroot "$SDK_PATH" -o "$WORKDIR/stress_mold" "${OBJS[@]}" -lSystem)")
done

echo "  Apple ld:         $(median_ms "${LD_TIMES[@]}") ms"
echo "  mac-mold release: $(median_ms "${MOLD_TIMES[@]}") ms"
echo "  Verified output:  $OUT_MOLD"

echo ""
echo "=== Benchmark 2: Linking mac-mold itself (--release, median of $RUNS runs) ==="
# Capture exact rustc linker args using a tiny wrapper script while building mac-mold
CAPTURE_WRAPPER="$WORKDIR/capture_linker.sh"
ARGS_FILE="$WORKDIR/captured_args.txt"
cat >"$CAPTURE_WRAPPER" <<EOF
#!/usr/bin/env bash
# Only capture the final mac-mold binary link (ignore build scripts / tests)
for arg in "\$@"; do
    if [[ "\$arg" == *"mac_mold-"* ]] || [[ "\$arg" == *"mac-mold"* ]]; then
        printf '%s\0' "\$@" > "$ARGS_FILE"
        break
    fi
done
exec cc "\$@"
EOF
chmod +x "$CAPTURE_WRAPPER"

RUSTFLAGS="-C linker=$CAPTURE_WRAPPER -C save-temps" \
CARGO_TARGET_DIR="$WORKDIR/self_target" \
cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" >/dev/null 2>&1

if [[ -s "$ARGS_FILE" ]]; then
    # Read NUL-separated args into array
    LINK_ARGS=()
    while IFS= read -r -d '' a; do
        LINK_ARGS+=("$a")
    done < "$ARGS_FILE"

    # Note: rustc passes cc-driver args; compare cc (Apple clang+ld) vs mac-mold directly!
    CC_BIN="$(which cc)"
    CC_TIMES=()
    SELF_MOLD_TIMES=()

    # Warmup
    "$CC_BIN" "${LINK_ARGS[@]}" >/dev/null 2>&1
    "$MOLD_BIN" "${LINK_ARGS[@]}" >/dev/null 2>&1

    for ((i = 1; i <= RUNS; i++)); do
        CC_TIMES+=("$(time_cmd_ms "$CC_BIN" "${LINK_ARGS[@]}")")
        SELF_MOLD_TIMES+=("$(time_cmd_ms "$MOLD_BIN" "${LINK_ARGS[@]}")")
    done
    echo "  Apple cc+ld:      $(median_ms "${CC_TIMES[@]}") ms"
    echo "  mac-mold release: $(median_ms "${SELF_MOLD_TIMES[@]}") ms"
else
    echo "  (Skipped: could not capture rustc linker args)"
fi
