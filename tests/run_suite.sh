#!/usr/bin/env bash
set -uo pipefail

# ==============================================================================
# mac-mold 5-Tier Verification Suite
#
# Usage:
#   ./tests/run_suite.sh [tier...] [--native | --linker <path>] [--release]
#
# Tiers:
#   1    C Minimal (hello.c -> clang -c -> link -> run + otool + codesign)
#   2    C Multi-file & Archive (.o + .a, globals, fnptrs, weak, malloc/printf)
#   3    Rust Minimal std (println!, Vec, String, HashMap, args, env)
#   4    Rust Advanced (threads, TLS, catch_unwind, fs, dyn/closures, C FFI,
#                       rustc --test, cargo multi-crate workspace)
#   5    Self-Hosting (build stage-2 mac-mold with stage-1, run Tiers 1-4)
#   6    Stress & Edge Cases (cdylib + @rpath, opt/ThinLTO/debuginfo,
#        CoreFoundation framework, C++ exceptions -lc++, stage-2 release + cargo test)
#   7    Torture & Bug-Hunting (proc-macro, dlopen+multi-dylib+weak_import,
#        __mod_init_func/__mod_term_func, ObjC+Foundation+-ObjC,
#        hardcore Rust [backtrace, net, Command, Condvar, FatLTO, panic=abort,
#        cgu=16, strip=symbols], 10k-fn multi-object stress)
#   all  Run all tiers (default)
#
# Env vars:
#   KEEP_TMP=1   Keep temporary build directory for inspection
#   VERBOSE=1    Show full command lines and diagnostics even on pass
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FIXTURES_DIR="$SCRIPT_DIR/fixtures"

MODE="mac-mold"
BUILD_PROFILE="debug"
CUSTOM_LINKER=""
TIERS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --native)
            MODE="native"
            shift
            ;;
        --linker)
            shift
            if [[ $# -eq 0 ]]; then
                echo "Error: --linker requires an argument" >&2
                exit 2
            fi
            if [[ "$1" == "native" ]]; then
                MODE="native"
            else
                MODE="mac-mold"
                CUSTOM_LINKER="$1"
            fi
            shift
            ;;
        --release)
            BUILD_PROFILE="release"
            shift
            ;;
        --debug)
            BUILD_PROFILE="debug"
            shift
            ;;
        -h|--help)
            sed -n '4,22p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        all|1|2|3|4|5|6|7)
            TIERS+=("$1")
            shift
            ;;
        *)
            echo "Unknown argument: $1" >&2
            echo "Use --help for usage." >&2
            exit 2
            ;;
    esac
done

if [[ ${#TIERS[@]} -eq 0 ]]; then
    TIERS=("all")
fi

# Expand "all"
RUN_T1=0; RUN_T2=0; RUN_T3=0; RUN_T4=0; RUN_T5=0; RUN_T6=0; RUN_T7=0
for t in "${TIERS[@]}"; do
    case "$t" in
        all) RUN_T1=1; RUN_T2=1; RUN_T3=1; RUN_T4=1; RUN_T5=1; RUN_T6=1; RUN_T7=1 ;;
        1) RUN_T1=1 ;;
        2) RUN_T2=1 ;;
        3) RUN_T3=1 ;;
        4) RUN_T4=1 ;;
        5) RUN_T5=1 ;;
        6) RUN_T6=1 ;;
        7) RUN_T7=1 ;;
    esac
done

# SDK and platform versions
SDK_PATH="$(xcrun --show-sdk-path 2>/dev/null || echo "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk")"
MACOS_VER="$(sw_vers -productVersion 2>/dev/null || echo "15.0")"
# Use major.minor for platform_version (e.g. 26.7 or 15.0)
SDK_VER="$(xcrun --show-sdk-version 2>/dev/null || echo "$MACOS_VER")"
MIN_OS="14.0"

# Temp workspace (no spaces in path so RUSTFLAGS="-C linker=..." works cleanly)
WORKDIR="$(mktemp -d /tmp/mac_mold_suite.XXXXXX)"
cleanup() {
    if [[ "${KEEP_TMP:-0}" != "1" ]]; then
        rm -rf "$WORKDIR"
    else
        echo "Keeping temp directory: $WORKDIR"
    fi
}
trap cleanup EXIT

# Resolve linker path
SAFE_LINKER=""
if [[ "$MODE" == "mac-mold" ]]; then
    if [[ -n "$CUSTOM_LINKER" ]]; then
        LINKER_PATH="$CUSTOM_LINKER"
    else
        LINKER_PATH="$REPO_ROOT/target/$BUILD_PROFILE/mac-mold"
    fi
    if [[ ! -x "$LINKER_PATH" ]]; then
        echo "ERROR: mac-mold binary not found or not executable at: $LINKER_PATH" >&2
        echo "Build it first with 'cargo build' (or pass --linker <path> / --native)." >&2
        exit 2
    fi
    # Create space-free symlink for RUSTFLAGS compatibility
    mkdir -p "$WORKDIR/bin"
    SAFE_LINKER="$WORKDIR/bin/mac-mold"
    ln -sf "$LINKER_PATH" "$SAFE_LINKER"
else
    LINKER_PATH="$(which ld)"
    SAFE_LINKER="$LINKER_PATH"
fi

# Colors (disabled if not a tty)
if [[ -t 1 ]]; then
    C_RED=$'\033[31m'
    C_GREEN=$'\033[32m'
    C_YELLOW=$'\033[33m'
    C_CYAN=$'\033[36m'
    C_BOLD=$'\033[1m'
    C_RESET=$'\033[0m'
else
    C_RED=""; C_GREEN=""; C_YELLOW=""; C_CYAN=""; C_BOLD=""; C_RESET=""
fi

PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0
FAILED_TESTS=()

now_ms() {
    python3 -c 'import time; print(int(time.time()*1000))' 2>/dev/null || echo 0
}

describe_exit_code() {
    local code="$1"
    if [[ "$code" -gt 128 ]]; then
        local sig=$((code - 128))
        local sig_name
        sig_name="$(kill -l "$sig" 2>/dev/null || echo "SIG$sig")"
        echo "exit $code (signal SIG${sig_name#SIG})"
    else
        echo "exit $code"
    fi
}

dump_binary_diagnostics() {
    local bin="$1"
    if [[ ! -f "$bin" ]]; then
        echo "    [diag] Binary does not exist: $bin"
        return
    fi
    echo "    [diag] --- otool -hv $bin ---"
    otool -hv "$bin" 2>&1 | sed 's/^/    | /'
    echo "    [diag] --- otool -l $bin (first 80 lines) ---"
    otool -l "$bin" 2>&1 | head -n 80 | sed 's/^/    | /'
    echo "    [diag] --- dyld_info -fixups -imports -exports $bin (first 60 lines) ---"
    dyld_info -fixups -imports -exports "$bin" 2>&1 | head -n 60 | sed 's/^/    | /'
}

record_pass() {
    local name="$1"
    local detail="${2:-}"
    PASS_COUNT=$((PASS_COUNT + 1))
    echo "${C_GREEN}[PASS]${C_RESET} $name${detail:+ ($detail)}"
}

record_fail() {
    local name="$1"
    local reason="$2"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    FAILED_TESTS+=("$name: $reason")
    echo "${C_RED}[FAIL]${C_RESET} $name -- $reason"
}

record_skip() {
    local name="$1"
    local reason="$2"
    SKIP_COUNT=$((SKIP_COUNT + 1))
    echo "${C_YELLOW}[SKIP]${C_RESET} $name -- $reason"
}

# Verify Mach-O header, codesign, and execution output
verify_binary() {
    local test_name="$1"
    local bin="$2"
    local expected_stdout="$3"
    shift 3
    # Remaining args are passed to the binary

    local err_file="$WORKDIR/verify.err"
    local out_file="$WORKDIR/verify.out"

    # 1. otool -hv check
    local otool_out
    if ! otool_out="$(otool -hv "$bin" 2>&1)"; then
        record_fail "$test_name" "otool -hv failed"
        echo "$otool_out" | sed 's/^/    | /'
        return 1
    fi
    if ! echo "$otool_out" | grep -q "MH_MAGIC_64" || \
       ! echo "$otool_out" | grep -q "ARM64" || \
       ! echo "$otool_out" | grep -q "EXECUTE"; then
        record_fail "$test_name" "otool -hv missing MH_MAGIC_64/ARM64/EXECUTE"
        dump_binary_diagnostics "$bin"
        return 1
    fi

    # 2. codesign --verify check
    local cs_out
    if ! cs_out="$(codesign --verify --strict "$bin" 2>&1)"; then
        record_fail "$test_name" "codesign --verify failed"
        echo "    [codesign] $cs_out"
        dump_binary_diagnostics "$bin"
        return 1
    fi

    # 3. Execute binary
    local rc=0
    "$bin" "$@" >"$out_file" 2>"$err_file" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        record_fail "$test_name" "execution failed with $(describe_exit_code "$rc")"
        if [[ -s "$err_file" ]]; then
            echo "    [stderr]"
            sed 's/^/    | /' "$err_file"
        fi
        if [[ -s "$out_file" ]]; then
            echo "    [stdout]"
            sed 's/^/    | /' "$out_file"
        fi
        dump_binary_diagnostics "$bin"
        return 1
    fi

    # 4. Exact stdout check (if expected_stdout is non-empty)
    if [[ -n "$expected_stdout" ]]; then
        local exp_file="$WORKDIR/expected.out"
        printf '%s\n' "$expected_stdout" >"$exp_file"
        if ! diff -u "$exp_file" "$out_file" >"$WORKDIR/diff.out"; then
            record_fail "$test_name" "stdout mismatch"
            sed 's/^/    | /' "$WORKDIR/diff.out"
            return 1
        fi
    fi

    return 0
}

# Helper to link C objects with either native ld or mac-mold
link_c_binary() {
    local out_bin="$1"
    shift
    local err_file="$WORKDIR/link.err"
    local rc=0
    if [[ "${VERBOSE:-0}" == "1" ]]; then
        echo "    [link] $SAFE_LINKER -arch arm64 -platform_version macos $MIN_OS $SDK_VER -syslibroot $SDK_PATH -o $out_bin $* -lSystem"
    fi
    "$SAFE_LINKER" \
        -arch arm64 \
        -platform_version macos "$MIN_OS" "$SDK_VER" \
        -syslibroot "$SDK_PATH" \
        -o "$out_bin" \
        "$@" \
        -lSystem >"$WORKDIR/link.out" 2>"$err_file" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        echo "    [link failed] $(describe_exit_code "$rc")"
        if [[ -s "$err_file" ]]; then
            sed 's/^/    | /' "$err_file"
        fi
        if [[ -s "$WORKDIR/link.out" ]]; then
            sed 's/^/    | /' "$WORKDIR/link.out"
        fi
        return 1
    fi
    return 0
}

# ==============================================================================
# TIER 1: C Minimal
# ==============================================================================
run_tier1() {
    echo ""
    echo "${C_BOLD}${C_CYAN}=== Tier 1: C Minimal ===${C_RESET}"
    local tdir="$WORKDIR/tier1"
    mkdir -p "$tdir"
    local t0; t0="$(now_ms)"

    if ! clang -arch arm64 -c "$FIXTURES_DIR/tier1/hello.c" -o "$tdir/hello.o" 2>"$tdir/cc.err"; then
        record_fail "Tier 1 (hello.c)" "clang -c failed"
        sed 's/^/    | /' "$tdir/cc.err"
        return
    fi

    if ! link_c_binary "$tdir/hello" "$tdir/hello.o"; then
        record_fail "Tier 1 (hello.c)" "linking failed"
        return
    fi

    local expected="Hello from mac-mold Tier 1!"
    if verify_binary "Tier 1 (hello.c)" "$tdir/hello" "$expected"; then
        local t1; t1="$(now_ms)"
        record_pass "Tier 1 (hello.c)" "$((t1 - t0))ms"
    fi
}

# ==============================================================================
# TIER 2: C Multi-file & Archive
# ==============================================================================
run_tier2() {
    echo ""
    echo "${C_BOLD}${C_CYAN}=== Tier 2: C Multi-file & Static Archive ===${C_RESET}"
    local tdir="$WORKDIR/tier2"
    mkdir -p "$tdir"
    local t0; t0="$(now_ms)"

    local f
    for f in main helper lib_a lib_b lib_unused; do
        if ! clang -arch arm64 -c "$FIXTURES_DIR/tier2/${f}.c" -o "$tdir/${f}.o" 2>"$tdir/cc.err"; then
            record_fail "Tier 2 (multi-file + archive)" "clang -c ${f}.c failed"
            sed 's/^/    | /' "$tdir/cc.err"
            return
        fi
    done

    if ! ar rcs "$tdir/libmathutil.a" "$tdir/lib_a.o" "$tdir/lib_b.o" "$tdir/lib_unused.o" 2>"$tdir/ar.err"; then
        record_fail "Tier 2 (multi-file + archive)" "ar rcs failed"
        sed 's/^/    | /' "$tdir/ar.err"
        return
    fi

    if ! link_c_binary "$tdir/tier2_app" "$tdir/main.o" "$tdir/helper.o" -L"$tdir" -lmathutil; then
        record_fail "Tier 2 (multi-file + archive)" "linking failed"
        return
    fi

    local expected
    expected="$(cat <<'EOF'
globals: counter=42 magic=4660 greeting=tier2-hello
fnptrs: add=30 mul=42
weak: overridden=999 default=222
archive: compute(7)=73
heap: heap-string-ok
EOF
)"
    if verify_binary "Tier 2 (multi-file + archive)" "$tdir/tier2_app" "$expected"; then
        local t1; t1="$(now_ms)"
        record_pass "Tier 2 (multi-file + archive)" "$((t1 - t0))ms"
    fi
}

# ==============================================================================
# TIER 3: Rust Minimal std
# ==============================================================================
run_tier3() {
    echo ""
    echo "${C_BOLD}${C_CYAN}=== Tier 3: Rust Minimal std ===${C_RESET}"
    local tdir="$WORKDIR/tier3"
    mkdir -p "$tdir"
    local t0; t0="$(now_ms)"

    local rustc_args=(--edition 2021 "$FIXTURES_DIR/tier3/hello.rs" -o "$tdir/hello_rs")
    if [[ "$MODE" == "mac-mold" ]]; then
        rustc_args+=(-C "linker=$SAFE_LINKER")
    fi

    local rc=0
    rustc "${rustc_args[@]}" >"$tdir/rustc.out" 2>"$tdir/rustc.err" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        record_fail "Tier 3 (hello.rs)" "rustc failed with $(describe_exit_code "$rc")"
        sed 's/^/    | /' "$tdir/rustc.err"
        return
    fi

    local expected
    expected="$(cat <<'EOF'
Hello from mac-mold Tier 3 (Rust std)!
vec: alpha,beta,gamma,count=3
map: arm64=64 macho=2 mold=1
args: foo|bar baz|42
env: tier3_env_ok
EOF
)"
    if MAC_MOLD_TEST_ENV="tier3_env_ok" verify_binary "Tier 3 (hello.rs)" "$tdir/hello_rs" "$expected" "foo" "bar baz" "42"; then
        local t1; t1="$(now_ms)"
        record_pass "Tier 3 (hello.rs)" "$((t1 - t0))ms"
    fi
}

# ==============================================================================
# TIER 4: Rust Advanced (threads, TLS, unwinding, fs, dyn/closures, FFI,
#         rustc --test, cargo multi-crate workspace)
# ==============================================================================
run_tier4() {
    echo ""
    echo "${C_BOLD}${C_CYAN}=== Tier 4: Rust Advanced ===${C_RESET}"
    local tdir="$WORKDIR/tier4"
    mkdir -p "$tdir"

    # --- 4a: advanced.rs + static C FFI library ---
    local t0; t0="$(now_ms)"
    if ! clang -arch arm64 -c "$FIXTURES_DIR/tier4/ffi_lib.c" -o "$tdir/ffi_lib.o" 2>"$tdir/cc.err" || \
       ! ar rcs "$tdir/libffi_helper.a" "$tdir/ffi_lib.o" 2>"$tdir/cc.err"; then
        record_fail "Tier 4a (advanced.rs + FFI)" "failed building libffi_helper.a"
        sed 's/^/    | /' "$tdir/cc.err"
    else
        local rustc_args=(--edition 2021 "$FIXTURES_DIR/tier4/advanced.rs" -L "native=$tdir" -o "$tdir/advanced")
        if [[ "$MODE" == "mac-mold" ]]; then
            rustc_args+=(-C "linker=$SAFE_LINKER")
        fi
        local rc=0
        rustc "${rustc_args[@]}" >"$tdir/adv.out" 2>"$tdir/adv.err" || rc=$?
        if [[ "$rc" -ne 0 ]]; then
            record_fail "Tier 4a (advanced.rs + FFI)" "rustc failed with $(describe_exit_code "$rc")"
            sed 's/^/    | /' "$tdir/adv.err"
        else
            local expected_adv
            expected_adv="$(cat <<'EOF'
threads_tls: main=101 t1:100->110 t2:100->120 t3:100->130 t4:100->140
unwind: ok=42 err=expected-unwind-payload
fs: tier4-fs-roundtrip-ok
dyn_closure: ops=mul+add acc=35 csum=30
ffi: magic=4242 add=579 cksum=4055478360
EOF
)"
            if verify_binary "Tier 4a (advanced.rs + FFI)" "$tdir/advanced" "$expected_adv" "$tdir"; then
                local t1; t1="$(now_ms)"
                record_pass "Tier 4a (advanced.rs + FFI)" "$((t1 - t0))ms"
            fi
        fi
    fi

    # --- 4b: rustc --test unit test harness ---
    t0="$(now_ms)"
    local test_args=(--edition 2021 --test "$FIXTURES_DIR/tier4/unit_test.rs" -o "$tdir/unit_test")
    if [[ "$MODE" == "mac-mold" ]]; then
        test_args+=(-C "linker=$SAFE_LINKER")
    fi
    local rc=0
    rustc "${test_args[@]}" >"$tdir/ut.out" 2>"$tdir/ut.err" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        record_fail "Tier 4b (rustc --test)" "rustc --test failed with $(describe_exit_code "$rc")"
        sed 's/^/    | /' "$tdir/ut.err"
    else
        if verify_binary "Tier 4b (rustc --test)" "$tdir/unit_test" "" --nocapture; then
            if grep -q "test result: ok. 3 passed; 0 failed" "$WORKDIR/verify.out"; then
                local t1; t1="$(now_ms)"
                record_pass "Tier 4b (rustc --test)" "$((t1 - t0))ms"
            else
                record_fail "Tier 4b (rustc --test)" "unexpected test runner output"
                sed 's/^/    | /' "$WORKDIR/verify.out"
            fi
        fi
    fi

    # --- 4c: Cargo multi-crate workspace ---
    t0="$(now_ms)"
    local cargo_target="$tdir/cargo_target"
    local cargo_err="$tdir/cargo.err"
    rc=0
    if [[ "$MODE" == "mac-mold" ]]; then
        RUSTFLAGS="-C linker=$SAFE_LINKER" \
        CARGO_TARGET_DIR="$cargo_target" \
        cargo build --manifest-path "$FIXTURES_DIR/tier4/cargo_app/Cargo.toml" \
            >"$tdir/cargo.out" 2>"$cargo_err" || rc=$?
    else
        CARGO_TARGET_DIR="$cargo_target" \
        cargo build --manifest-path "$FIXTURES_DIR/tier4/cargo_app/Cargo.toml" \
            >"$tdir/cargo.out" 2>"$cargo_err" || rc=$?
    fi
    if [[ "$rc" -ne 0 ]]; then
        record_fail "Tier 4c (cargo multi-crate)" "cargo build failed with $(describe_exit_code "$rc")"
        sed 's/^/    | /' "$cargo_err"
    else
        local expected_cargo="cargo_app: summary=arm64:2,mold:1,rust:3 fib10=55"
        if verify_binary "Tier 4c (cargo multi-crate)" "$cargo_target/debug/app" "$expected_cargo"; then
            local t1; t1="$(now_ms)"
            record_pass "Tier 4c (cargo multi-crate)" "$((t1 - t0))ms"
        fi
    fi
}

# ==============================================================================
# TIER 5: Self-Hosting
# ==============================================================================
run_tier5() {
    echo ""
    echo "${C_BOLD}${C_CYAN}=== Tier 5: Self-Hosting (Stage-2 mac-mold) ===${C_RESET}"
    if [[ "$MODE" == "native" ]]; then
        record_skip "Tier 5 (self-hosting)" "native baseline mode (requires mac-mold)"
        return
    fi

    local tdir="$WORKDIR/tier5"
    mkdir -p "$tdir"
    local stage2_target="$tdir/stage2_target"
    local t0; t0="$(now_ms)"

    local cargo_flags=(build --manifest-path "$REPO_ROOT/Cargo.toml")
    if [[ "$BUILD_PROFILE" == "release" ]]; then
        cargo_flags+=(--release)
    fi

    local rc=0
    RUSTFLAGS="-C linker=$SAFE_LINKER" \
    CARGO_TARGET_DIR="$stage2_target" \
    cargo "${cargo_flags[@]}" >"$tdir/stage2.out" 2>"$tdir/stage2.err" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        record_fail "Tier 5a (build stage-2 mac-mold)" "cargo build failed with $(describe_exit_code "$rc")"
        sed 's/^/    | /' "$tdir/stage2.err"
        return
    fi

    local stage2_bin="$stage2_target/$BUILD_PROFILE/mac-mold"
    if [[ ! -x "$stage2_bin" ]]; then
        record_fail "Tier 5a (build stage-2 mac-mold)" "stage-2 binary missing at $stage2_bin"
        return
    fi

    # Verify stage-2 binary header, codesign, and --version
    if ! verify_binary "Tier 5a (stage-2 binary check)" "$stage2_bin" "" --version; then
        return
    fi
    local t1; t1="$(now_ms)"
    record_pass "Tier 5a (build & verify stage-2 mac-mold)" "$((t1 - t0))ms"

    # Run Tiers 1-4 using stage-2 mac-mold
    echo "    -> Running Tiers 1-4 using stage-2 mac-mold ($stage2_bin)..."
    t0="$(now_ms)"
    local sub_rc=0
    "$SCRIPT_DIR/run_suite.sh" 1 2 3 4 --linker "$stage2_bin" >"$tdir/sub.out" 2>&1 || sub_rc=$?
    if [[ "$sub_rc" -ne 0 ]]; then
        record_fail "Tier 5b (stage-2 runs Tiers 1-4)" "sub-suite failed with $(describe_exit_code "$sub_rc")"
        sed 's/^/    | /' "$tdir/sub.out"
    else
        t1="$(now_ms)"
        record_pass "Tier 5b (stage-2 runs Tiers 1-4)" "$((t1 - t0))ms"
    fi
}

# ==============================================================================
# TIER 6: Stress & Edge Cases
# ==============================================================================
verify_dylib() {
    local test_name="$1"
    local dylib="$2"
    local expected_id="$3"

    local otool_out
    if ! otool_out="$(otool -hv "$dylib" 2>&1)"; then
        record_fail "$test_name" "otool -hv failed on dylib"
        echo "$otool_out" | sed 's/^/    | /'
        return 1
    fi
    if ! echo "$otool_out" | grep -q "MH_MAGIC_64" || \
       ! echo "$otool_out" | grep -q "ARM64" || \
       ! echo "$otool_out" | grep -q "DYLIB"; then
        record_fail "$test_name" "otool -hv missing MH_MAGIC_64/ARM64/DYLIB"
        dump_binary_diagnostics "$dylib"
        return 1
    fi

    local otool_l
    otool_l="$(otool -L "$dylib" 2>&1)"
    if ! echo "$otool_l" | grep -q "$expected_id"; then
        record_fail "$test_name" "otool -L missing expected install_name '$expected_id'"
        echo "$otool_l" | sed 's/^/    | /'
        dump_binary_diagnostics "$dylib"
        return 1
    fi

    local cs_out
    if ! cs_out="$(codesign --verify --strict "$dylib" 2>&1)"; then
        record_fail "$test_name" "codesign --verify failed on dylib"
        echo "    [codesign] $cs_out"
        dump_binary_diagnostics "$dylib"
        return 1
    fi
    return 0
}

run_tier6() {
    echo ""
    echo "${C_BOLD}${C_CYAN}=== Tier 6: Stress & Edge Cases ===${C_RESET}"
    local tdir="$WORKDIR/tier6"
    mkdir -p "$tdir"

    # --- 6a: Rust cdylib + @rpath executable ---
    local t0; t0="$(now_ms)"
    local dylib_path="$tdir/libcalc.dylib"
    local dylib_args=(
        --edition 2021
        --crate-type cdylib
        "$FIXTURES_DIR/tier6/calc_dylib.rs"
        -C "link-arg=-Wl,-install_name,@rpath/libcalc.dylib"
        -o "$dylib_path"
    )
    if [[ "$MODE" == "mac-mold" ]]; then
        dylib_args+=(-C "linker=$SAFE_LINKER")
    fi
    local rc=0
    rustc "${dylib_args[@]}" >"$tdir/cdylib.out" 2>"$tdir/cdylib.err" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        record_fail "Tier 6a (cdylib + @rpath)" "building libcalc.dylib failed with $(describe_exit_code "$rc")"
        sed 's/^/    | /' "$tdir/cdylib.err"
    elif verify_dylib "Tier 6a (cdylib + @rpath)" "$dylib_path" "@rpath/libcalc.dylib"; then
        local app_args=(
            --edition 2021
            "$FIXTURES_DIR/tier6/use_calc.rs"
            -L "native=$tdir"
            -C "link-arg=-Wl,-rpath,@executable_path"
            -o "$tdir/use_calc"
        )
        if [[ "$MODE" == "mac-mold" ]]; then
            app_args+=(-C "linker=$SAFE_LINKER")
        fi
        rc=0
        rustc "${app_args[@]}" >"$tdir/use_calc.out" 2>"$tdir/use_calc.err" || rc=$?
        if [[ "$rc" -ne 0 ]]; then
            record_fail "Tier 6a (cdylib + @rpath)" "linking use_calc failed with $(describe_exit_code "$rc")"
            sed 's/^/    | /' "$tdir/use_calc.err"
        else
            local app_otool_l
            app_otool_l="$(otool -L "$tdir/use_calc" 2>&1)"
            if ! echo "$app_otool_l" | grep -q "@rpath/libcalc.dylib"; then
                record_fail "Tier 6a (cdylib + @rpath)" "otool -L on use_calc missing @rpath/libcalc.dylib"
                echo "$app_otool_l" | sed 's/^/    | /'
            elif verify_binary "Tier 6a (cdylib + @rpath)" "$tdir/use_calc" "cdylib: mul_add=142 fmt_len=15"; then
                local t1; t1="$(now_ms)"
                record_pass "Tier 6a (cdylib + @rpath)" "$((t1 - t0))ms"
            fi
        fi
    fi

    # --- 6b: Release (-O3), ThinLTO, and Debuginfo (-g) on advanced.rs ---
    if ! clang -arch arm64 -c "$FIXTURES_DIR/tier4/ffi_lib.c" -o "$tdir/ffi_lib.o" 2>"$tdir/cc.err" || \
       ! ar rcs "$tdir/libffi_helper.a" "$tdir/ffi_lib.o" 2>"$tdir/cc.err"; then
        record_fail "Tier 6b (opt/ThinLTO/debuginfo)" "failed building libffi_helper.a"
        sed 's/^/    | /' "$tdir/cc.err"
    else
        local expected_adv
        expected_adv="$(cat <<'EOF'
threads_tls: main=101 t1:100->110 t2:100->120 t3:100->130 t4:100->140
unwind: ok=42 err=expected-unwind-payload
fs: tier4-fs-roundtrip-ok
dyn_closure: ops=mul+add acc=35 csum=30
ffi: magic=4242 add=579 cksum=4055478360
EOF
)"
        local variant
        for variant in opt3 thinlto debuginfo; do
            t0="$(now_ms)"
            local vargs=(--edition 2021 "$FIXTURES_DIR/tier4/advanced.rs" -L "native=$tdir" -o "$tdir/adv_$variant")
            case "$variant" in
                opt3)      vargs+=(-C opt-level=3) ;;
                thinlto)   vargs+=(-C opt-level=3 -C lto=thin) ;;
                debuginfo) vargs+=(-g) ;;
            esac
            if [[ "$MODE" == "mac-mold" ]]; then
                vargs+=(-C "linker=$SAFE_LINKER")
            fi
            rc=0
            rustc "${vargs[@]}" >"$tdir/adv_${variant}.out" 2>"$tdir/adv_${variant}.err" || rc=$?
            if [[ "$rc" -ne 0 ]]; then
                record_fail "Tier 6b ($variant)" "rustc failed with $(describe_exit_code "$rc")"
                sed 's/^/    | /' "$tdir/adv_${variant}.err"
            elif verify_binary "Tier 6b ($variant)" "$tdir/adv_$variant" "$expected_adv" "$tdir"; then
                local t1; t1="$(now_ms)"
                record_pass "Tier 6b ($variant)" "$((t1 - t0))ms"
            fi
        done
    fi

    # --- 6c: macOS -framework CoreFoundation ---
    t0="$(now_ms)"
    local cf_args=(
        --edition 2021
        "$FIXTURES_DIR/tier6/cf_framework.rs"
        -C "link-arg=-framework"
        -C "link-arg=CoreFoundation"
        -o "$tdir/cf_framework"
    )
    if [[ "$MODE" == "mac-mold" ]]; then
        cf_args+=(-C "linker=$SAFE_LINKER")
    fi
    rc=0
    rustc "${cf_args[@]}" >"$tdir/cf.out" 2>"$tdir/cf.err" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        record_fail "Tier 6c (-framework CoreFoundation)" "rustc failed with $(describe_exit_code "$rc")"
        sed 's/^/    | /' "$tdir/cf.err"
    elif verify_binary "Tier 6c (-framework CoreFoundation)" "$tdir/cf_framework" "CoreFoundation: len=26"; then
        local t1; t1="$(now_ms)"
        record_pass "Tier 6c (-framework CoreFoundation)" "$((t1 - t0))ms"
    fi

    # --- 6d: C++ FFI & Exceptions (-lc++) ---
    t0="$(now_ms)"
    if ! clang++ -arch arm64 -std=c++17 -c "$FIXTURES_DIR/tier6/cpp_exc.cpp" -o "$tdir/cpp_exc.o" 2>"$tdir/cpp.err"; then
        record_fail "Tier 6d (C++ exceptions -lc++)" "clang++ -c failed"
        sed 's/^/    | /' "$tdir/cpp.err"
    else
        if ! link_c_binary "$tdir/cpp_exc" "$tdir/cpp_exc.o" -lc++; then
            record_fail "Tier 6d (C++ exceptions -lc++)" "linking failed"
        elif verify_binary "Tier 6d (C++ exceptions -lc++)" "$tdir/cpp_exc" "cpp: sum=100 caught=cpp-exception-ok"; then
            local t1; t1="$(now_ms)"
            record_pass "Tier 6d (C++ exceptions -lc++)" "$((t1 - t0))ms"
        fi
    fi

    # --- 6e: Stage-2 --release Self-Host + cargo test linked by stage-2 ---
    if [[ "$MODE" == "native" ]]; then
        record_skip "Tier 6e (stage-2 --release + cargo test)" "native baseline mode (requires mac-mold)"
    else
        t0="$(now_ms)"
        local s1_target="$tdir/stage1_rel_target"
        local s2_target="$tdir/stage2_rel_target"
        local test_target="$tdir/stage2_test_target"

        # Build stage-1 release with native ld (also gives native build timing)
        rc=0
        local nat_t0; nat_t0="$(now_ms)"
        CARGO_TARGET_DIR="$s1_target" cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" \
            >"$tdir/s1_rel.out" 2>"$tdir/s1_rel.err" || rc=$?
        local nat_t1; nat_t1="$(now_ms)"
        if [[ "$rc" -ne 0 ]]; then
            record_fail "Tier 6e (stage-2 --release + cargo test)" "stage-1 release cargo build failed"
            sed 's/^/    | /' "$tdir/s1_rel.err"
            return
        fi

        local s1_rel_bin="$s1_target/release/mac-mold"
        local s1_safe="$WORKDIR/bin/mac-mold-stage1-rel"
        ln -sf "$s1_rel_bin" "$s1_safe"

        # Build stage-2 release using stage-1 release mac-mold
        rc=0
        local mold_t0; mold_t0="$(now_ms)"
        RUSTFLAGS="-C linker=$s1_safe" \
        CARGO_TARGET_DIR="$s2_target" \
        cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" \
            >"$tdir/s2_rel.out" 2>"$tdir/s2_rel.err" || rc=$?
        local mold_t1; mold_t1="$(now_ms)"
        if [[ "$rc" -ne 0 ]]; then
            record_fail "Tier 6e (stage-2 --release + cargo test)" "stage-2 release cargo build failed with $(describe_exit_code "$rc")"
            sed 's/^/    | /' "$tdir/s2_rel.err"
            return
        fi

        local s2_rel_bin="$s2_target/release/mac-mold"
        if ! verify_binary "Tier 6e (stage-2 release binary)" "$s2_rel_bin" "" --version; then
            return
        fi

        local s2_safe="$WORKDIR/bin/mac-mold-stage2-rel"
        ln -sf "$s2_rel_bin" "$s2_safe"

        # Run mac-mold's own cargo test --lib linked by stage-2 release mac-mold!
        rc=0
        RUSTFLAGS="-C linker=$s2_safe" \
        CARGO_TARGET_DIR="$test_target" \
        cargo test --lib --manifest-path "$REPO_ROOT/Cargo.toml" -- --test-threads=2 \
            >"$tdir/s2_test.out" 2>"$tdir/s2_test.err" || rc=$?
        if [[ "$rc" -ne 0 ]]; then
            record_fail "Tier 6e (stage-2 --release + cargo test)" "cargo test linked by stage-2 failed with $(describe_exit_code "$rc")"
            sed 's/^/    | /' "$tdir/s2_test.err"
            sed 's/^/    | /' "$tdir/s2_test.out"
        else
            local t1; t1="$(now_ms)"
            record_pass "Tier 6e (stage-2 --release + cargo test)" "$((t1 - t0))ms; release build: native=$((nat_t1 - nat_t0))ms vs mac-mold=$((mold_t1 - mold_t0))ms"
        fi
    fi
}

# ==============================================================================
# TIER 7: Torture & Complex Bug-Hunting Suite
# ==============================================================================
run_tier7() {
    echo ""
    echo "${C_BOLD}${C_CYAN}=== Tier 7: Torture & Complex Bug-Hunting Suite ===${C_RESET}"
    local tdir="$WORKDIR/tier7"
    mkdir -p "$tdir"

    # --- 7a: proc-macro loaded by rustc ---
    local t0; t0="$(now_ms)"
    local pm_dylib="$tdir/libmy_macro.dylib"
    local pm_args=(
        --edition 2021
        --crate-type proc-macro
        --crate-name my_macro
        "$FIXTURES_DIR/tier7/my_macro.rs"
        -o "$pm_dylib"
    )
    if [[ "$MODE" == "mac-mold" ]]; then
        pm_args+=(-C "linker=$SAFE_LINKER")
    fi
    local rc=0
    rustc "${pm_args[@]}" >"$tdir/pm.out" 2>"$tdir/pm.err" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        record_fail "Tier 7a (proc-macro)" "building proc-macro dylib failed with $(describe_exit_code "$rc")"
        sed 's/^/    | /' "$tdir/pm.err"
    else
        local use_args=(
            --edition 2021
            "$FIXTURES_DIR/tier7/use_macro.rs"
            --extern "my_macro=$pm_dylib"
            -o "$tdir/use_macro"
        )
        if [[ "$MODE" == "mac-mold" ]]; then
            use_args+=(-C "linker=$SAFE_LINKER")
        fi
        rc=0
        rustc "${use_args[@]}" >"$tdir/use_pm.out" 2>"$tdir/use_pm.err" || rc=$?
        if [[ "$rc" -ne 0 ]]; then
            record_fail "Tier 7a (proc-macro)" "compiling consumer with proc-macro failed with $(describe_exit_code "$rc")"
            sed 's/^/    | /' "$tdir/use_pm.err"
        elif verify_binary "Tier 7a (proc-macro)" "$tdir/use_macro" "proc_macro: answer=4242 widget=Widget"; then
            local t1; t1="$(now_ms)"
            record_pass "Tier 7a (proc-macro)" "$((t1 - t0))ms"
        fi
    fi

    # --- 7b: dlopen/dlsym + multi-dylib chain + weak_import ---
    t0="$(now_ms)"
    local t7b="$tdir/t7b"
    mkdir -p "$t7b"
    if ! clang -arch arm64 -fPIC -c "$FIXTURES_DIR/tier7/base_lib.c" -o "$t7b/base_lib.o" 2>"$t7b/cc.err" || \
       ! clang -arch arm64 -fPIC -c "$FIXTURES_DIR/tier7/plugin_lib.c" -o "$t7b/plugin_lib.o" 2>"$t7b/cc.err" || \
       ! clang -arch arm64 -c "$FIXTURES_DIR/tier7/dlopen_host.c" -o "$t7b/dlopen_host.o" 2>"$t7b/cc.err"; then
        record_fail "Tier 7b (dlopen + multi-dylib + weak_import)" "clang -c failed"
        sed 's/^/    | /' "$t7b/cc.err"
    else
        local ok7b=1
        if ! link_c_binary "$t7b/libbase.dylib" -dylib -install_name "@rpath/libbase.dylib" "$t7b/base_lib.o"; then
            record_fail "Tier 7b (dlopen + multi-dylib + weak_import)" "linking libbase.dylib failed"
            ok7b=0
        elif ! verify_dylib "Tier 7b (libbase.dylib)" "$t7b/libbase.dylib" "@rpath/libbase.dylib"; then
            ok7b=0
        elif ! link_c_binary "$t7b/libplugin.dylib" -dylib -install_name "@rpath/libplugin.dylib" "$t7b/plugin_lib.o" -L"$t7b" -lbase -rpath "@loader_path"; then
            record_fail "Tier 7b (dlopen + multi-dylib + weak_import)" "linking libplugin.dylib failed"
            ok7b=0
        elif ! verify_dylib "Tier 7b (libplugin.dylib)" "$t7b/libplugin.dylib" "@rpath/libplugin.dylib"; then
            ok7b=0
        elif ! link_c_binary "$t7b/dlopen_host" "$t7b/dlopen_host.o" -U _missing_weak_fn; then
            record_fail "Tier 7b (dlopen + multi-dylib + weak_import)" "linking dlopen_host failed"
            ok7b=0
        fi
        if [[ "$ok7b" -eq 1 ]]; then
            if verify_binary "Tier 7b (dlopen + multi-dylib + weak_import)" "$t7b/dlopen_host" "dlopen: plugin=71 weak_missing=null" "$t7b/libplugin.dylib"; then
                local t1; t1="$(now_ms)"
                record_pass "Tier 7b (dlopen + multi-dylib + weak_import)" "$((t1 - t0))ms"
            fi
        fi
    fi

    # --- 7c: __mod_init_func / __mod_term_func constructors & destructors ---
    t0="$(now_ms)"
    local t7c="$tdir/t7c"
    mkdir -p "$t7c"
    if ! clang++ -arch arm64 -std=c++17 -c "$FIXTURES_DIR/tier7/ctor_main.cpp" -o "$t7c/ctor_main.o" 2>"$t7c/cc.err" || \
       ! clang++ -arch arm64 -std=c++17 -c "$FIXTURES_DIR/tier7/ctor_extra.cpp" -o "$t7c/ctor_extra.o" 2>"$t7c/cc.err" || \
       ! clang++ -arch arm64 -std=c++17 -c "$FIXTURES_DIR/tier7/ctor_archive.cpp" -o "$t7c/ctor_archive.o" 2>"$t7c/cc.err" || \
       ! ar rcs "$t7c/libctor.a" "$t7c/ctor_archive.o" 2>"$t7c/cc.err"; then
        record_fail "Tier 7c (__mod_init_func/__mod_term_func)" "clang++/ar failed"
        sed 's/^/    | /' "$t7c/cc.err"
    else
        if ! link_c_binary "$t7c/ctor_app" "$t7c/ctor_main.o" "$t7c/ctor_extra.o" -L"$t7c" -lctor -lc++; then
            record_fail "Tier 7c (__mod_init_func/__mod_term_func)" "linking ctor_app failed"
        else
            local expected_7c
            expected_7c="$(cat <<'EOF'
ctors: arch_ctor,arch_global,extra_ctor,extra_global,main_ctor,main_global arch=77
dtor: main_destructor_ok
EOF
)"
            if verify_binary "Tier 7c (__mod_init_func/__mod_term_func)" "$t7c/ctor_app" "$expected_7c"; then
                local t1; t1="$(now_ms)"
                record_pass "Tier 7c (__mod_init_func/__mod_term_func)" "$((t1 - t0))ms"
            fi
        fi
    fi

    # --- 7d: Objective-C + -framework Foundation + -ObjC ---
    t0="$(now_ms)"
    local t7d="$tdir/t7d"
    mkdir -p "$t7d"
    if ! clang -arch arm64 -fobjc-arc -c "$FIXTURES_DIR/tier7/objc_cat.m" -o "$t7d/objc_cat.o" 2>"$t7d/cc.err" || \
       ! ar rcs "$t7d/libobjc_cat.a" "$t7d/objc_cat.o" 2>"$t7d/cc.err" || \
       ! clang -arch arm64 -fobjc-arc -c "$FIXTURES_DIR/tier7/objc_main.m" -o "$t7d/objc_main.o" 2>"$t7d/cc.err"; then
        record_fail "Tier 7d (ObjC + Foundation + -ObjC)" "clang ObjC compile/ar failed"
        sed 's/^/    | /' "$t7d/cc.err"
    else
        if ! link_c_binary "$t7d/objc_app" -ObjC "$t7d/objc_main.o" -L"$t7d" -lobjc_cat -framework Foundation -lobjc; then
            record_fail "Tier 7d (ObjC + Foundation + -ObjC)" "linking objc_app failed"
        elif verify_binary "Tier 7d (ObjC + Foundation + -ObjC)" "$t7d/objc_app" "objc: msg=Hello [mac-mold:arm64+objc+arc] caught=objc-exc-ok"; then
            local t1; t1="$(now_ms)"
            record_pass "Tier 7d (ObjC + Foundation + -ObjC)" "$((t1 - t0))ms"
        fi
    fi

    # --- 7e: Hardcore Rust features (backtrace, net, Command, Condvar, FatLTO, panic=abort, cgu=16, strip=symbols) ---
    local expected_7e="hardcore: bt=ok net=ping-mold>pong-mold cmd=cmd-ok sync=99"
    local variant
    for variant in default fatlto panic_abort cgu16 strip_symbols; do
        t0="$(now_ms)"
        local vargs=(--edition 2021 "$FIXTURES_DIR/tier7/hardcore.rs" -o "$tdir/hc_$variant")
        local run_args=()
        case "$variant" in
            default)       ;;
            fatlto)        vargs+=(-C opt-level=2 -C lto=fat) ;;
            panic_abort)   vargs+=(-C panic=abort); run_args+=(--stripped) ;;
            cgu16)         vargs+=(-C codegen-units=16) ;;
            strip_symbols) vargs+=(-C strip=symbols); run_args+=(--stripped) ;;
        esac
        if [[ "$MODE" == "mac-mold" ]]; then
            vargs+=(-C "linker=$SAFE_LINKER")
        fi
        rc=0
        rustc "${vargs[@]}" >"$tdir/hc_${variant}.out" 2>"$tdir/hc_${variant}.err" || rc=$?
        if [[ "$rc" -ne 0 ]]; then
            record_fail "Tier 7e ($variant)" "rustc failed with $(describe_exit_code "$rc")"
            sed 's/^/    | /' "$tdir/hc_${variant}.err"
        elif verify_binary "Tier 7e ($variant)" "$tdir/hc_$variant" "$expected_7e" "${run_args[@]}"; then
            local t1; t1="$(now_ms)"
            record_pass "Tier 7e ($variant)" "$((t1 - t0))ms"
        fi
    done

    # --- 7f: Large multi-object stress (40 .o files, 10,000 functions/globals/strings) ---
    t0="$(now_ms)"
    local t7f="$tdir/t7f"
    mkdir -p "$t7f/src" "$t7f/obj"
    if ! python3 "$FIXTURES_DIR/tier7/gen_stress.py" "$t7f/src" 40 250 2>"$t7f/gen.err"; then
        record_fail "Tier 7f (10k-fn multi-object stress)" "gen_stress.py failed"
        sed 's/^/    | /' "$t7f/gen.err"
    else
        # Compile 41 C files in parallel
        local pids=()
        local compile_ok=1
        local srcf
        for srcf in "$t7f"/src/*.c; do
            local base
            base="$(basename "$srcf" .c)"
            clang -arch arm64 -O0 -c "$srcf" -o "$t7f/obj/${base}.o" 2>"$t7f/obj/${base}.err" &
            pids+=($!)
            if [[ ${#pids[@]} -ge 8 ]]; then
                for p in "${pids[@]}"; do wait "$p" || compile_ok=0; done
                pids=()
            fi
        done
        for p in "${pids[@]}"; do wait "$p" || compile_ok=0; done

        if [[ "$compile_ok" -ne 1 ]]; then
            record_fail "Tier 7f (10k-fn multi-object stress)" "parallel clang -c failed"
        else
            local link_t0; link_t0="$(now_ms)"
            if ! link_c_binary "$t7f/stress_app" "$t7f"/obj/*.o; then
                record_fail "Tier 7f (10k-fn multi-object stress)" "linking 41 .o files failed"
            else
                local link_t1; link_t1="$(now_ms)"
                local expected_7f="stress: funcs=10000 acc=6553814366221478310"
                if verify_binary "Tier 7f (10k-fn multi-object stress)" "$t7f/stress_app" "$expected_7f"; then
                    local t1; t1="$(now_ms)"
                    record_pass "Tier 7f (10k-fn multi-object stress)" "total=$((t1 - t0))ms, link=$((link_t1 - link_t0))ms"
                fi
            fi
        fi
    fi
}

# ==============================================================================
# Main
# ==============================================================================
echo "${C_BOLD}mac-mold Verification Suite${C_RESET}"
echo "  Mode:     $MODE"
echo "  Linker:   $LINKER_PATH"
echo "  SDK:      $SDK_PATH (version $SDK_VER)"
echo "  macOS:    $MACOS_VER ($(uname -m))"
echo "  Tiers:    ${TIERS[*]}"

[[ "$RUN_T1" -eq 1 ]] && run_tier1
[[ "$RUN_T2" -eq 1 ]] && run_tier2
[[ "$RUN_T3" -eq 1 ]] && run_tier3
[[ "$RUN_T4" -eq 1 ]] && run_tier4
[[ "$RUN_T5" -eq 1 ]] && run_tier5
[[ "$RUN_T6" -eq 1 ]] && run_tier6
[[ "$RUN_T7" -eq 1 ]] && run_tier7

echo ""
echo "${C_BOLD}========================================${C_RESET}"
echo "Summary: ${C_GREEN}${PASS_COUNT} passed${C_RESET}, ${C_RED}${FAIL_COUNT} failed${C_RESET}, ${C_YELLOW}${SKIP_COUNT} skipped${C_RESET}"
if [[ "$FAIL_COUNT" -gt 0 ]]; then
    echo "Failures:"
    for item in "${FAILED_TESTS[@]}"; do
        echo "  - $item"
    done
    exit 1
fi
exit 0
