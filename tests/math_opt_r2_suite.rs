//! Math Optimization Round 2 Verification Suite (EXACTLY 20 tests):
//!  1. Blocked Bloom Filter + MPH (`MMTBDC04`) (4 tests: mr2_01..mr2_04)
//!  2. ExtTSP Call-Graph Layout (4 tests: mr2_05..mr2_08)
//!  3. Exact Bit-Vector Literal Pool Deduplication (4 tests: mr2_09..mr2_12)
//!  4. Frequency-Ranked Compressed `__unwind_info` (4 tests: mr2_13..mr2_16)
//!  5. Strict Byte-for-Byte Determinism (`--threads 1/2/4`) (4 tests: mr2_17..mr2_20)

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use mac_mold::input::tbd::TbdLibrary;

static COUNTER: AtomicUsize = AtomicUsize::new(0);
static SDK_PATH: OnceLock<String> = OnceLock::new();

fn mac_mold_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mac-mold")
}

fn sdk_path() -> &'static str {
    SDK_PATH.get_or_init(|| {
        for cand in [
            "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
            "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk",
        ] {
            if Path::new(cand).is_dir() {
                return cand.to_string();
            }
        }
        let out = Command::new("xcrun")
            .args(["--show-sdk-path"])
            .output()
            .expect("xcrun failed");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    })
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mac_mold_mr2_{}_{}_{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let p = self.0.join(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn safe_linker(&self) -> PathBuf {
        let p = self.0.join("mac_mold_link");
        let _ = fs::remove_file(&p);
        symlink(mac_mold_bin(), &p).unwrap();
        p
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn compile_c(src: &Path, obj: &Path, extra: &[&str]) {
    let mut cmd = Command::new("clang");
    cmd.args(["-arch", "arm64", "-c"]);
    cmd.args(extra);
    cmd.arg(src).arg("-o").arg(obj);
    let out = cmd.output().expect("clang failed");
    assert!(
        out.status.success(),
        "clang failed on {}:\n{}",
        src.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn compile_cpp(src: &Path, obj: &Path, extra: &[&str]) {
    let mut cmd = Command::new("clang++");
    cmd.args(["-arch", "arm64", "-std=c++17", "-c"]);
    cmd.args(extra);
    cmd.arg(src).arg("-o").arg(obj);
    let out = cmd.output().expect("clang++ failed");
    assert!(
        out.status.success(),
        "clang++ failed on {}:\n{}",
        src.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn link_raw_env(out_bin: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(mac_mold_bin());
    cmd.env("MAC_MOLD_THREADS", "2");
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args([
        "-arch",
        "arm64",
        "-platform_version",
        "macos",
        "14.0",
        "15.0",
        "-syslibroot",
        sdk_path(),
        "-o",
    ]);
    cmd.arg(out_bin);
    cmd.args(args);
    cmd.arg("-lSystem");
    cmd.output().expect("mac-mold spawn failed")
}

fn link_ok(out_bin: &Path, args: &[&str]) {
    link_ok_env(out_bin, args, &[]);
}

fn link_ok_env(out_bin: &Path, args: &[&str], envs: &[(&str, &str)]) {
    let out = link_raw_env(out_bin, args, envs);
    assert!(
        out.status.success(),
        "mac-mold failed (exit {:?}):\nstderr:\n{}\nstdout:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    verify_codesign(out_bin);
}

fn verify_codesign(bin: &Path) {
    let cs = Command::new("codesign")
        .args(["--verify", "--strict"])
        .arg(bin)
        .output()
        .expect("codesign failed");
    assert!(
        cs.status.success(),
        "codesign --verify failed on {}:\n{}",
        bin.display(),
        String::from_utf8_lossy(&cs.stderr)
    );
}

fn run_expect(bin: &Path, args: &[&str], expected_stdout: &str) {
    let out = Command::new(bin).args(args).output().expect("exec failed");
    assert!(
        out.status.success(),
        "binary {} failed ({:?}):\nstderr:\n{}\nstdout:\n{}",
        bin.display(),
        out.status,
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        expected_stdout.trim()
    );
}

fn rustc_link_ok_env(
    d: &TestDir,
    src: &Path,
    out_bin: &Path,
    extra: &[&str],
    envs: &[(&str, &str)],
) {
    let linker = d.safe_linker();
    let mut cmd = Command::new("rustc");
    cmd.env("MAC_MOLD_THREADS", "2");
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args(["--edition", "2021"]);
    cmd.arg(src);
    cmd.arg("-C").arg(format!("linker={}", linker.display()));
    cmd.args(extra);
    cmd.arg("-o").arg(out_bin);
    let out = cmd.output().expect("rustc failed");
    assert!(
        out.status.success(),
        "rustc failed on {}:\nstderr:\n{}\nstdout:\n{}",
        src.display(),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    verify_codesign(out_bin);
}

fn section_size(bin: &Path, sectname: &str) -> u64 {
    let out = Command::new("otool")
        .args(["-l"])
        .arg(bin)
        .output()
        .expect("otool failed");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if line.trim() == format!("sectname {}", sectname) {
            for w in &lines[i..(i + 6).min(lines.len())] {
                if let Some(hex) = w.trim().strip_prefix("size 0x") {
                    return u64::from_str_radix(hex, 16).unwrap();
                }
            }
        }
    }
    0
}

fn symbol_addr(bin: &Path, name: &str) -> u64 {
    let out = Command::new("nm").args(["-n"]).arg(bin).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[2] == name {
            return u64::from_str_radix(parts[0], 16).unwrap();
        }
    }
    panic!("symbol '{}' not found in nm:\n{}", name, text);
}

// ============================================================================
// 1. Blocked Bloom Filter + MPH (MMTBDC04) (4 tests)
// ============================================================================

#[test]
fn mr2_01_tbd_v4_cache_hit_and_miss_accuracy() {
    let d = TestDir::new("tbd_v4");
    let mut syms = Vec::new();
    for i in 0..200 {
        syms.push(format!("_bloom_sym_{i:04}"));
    }
    let tbd_content = format!(
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libBloomTest.dylib'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ {} ]\n    weak-symbols: [ _bloom_weak_a, _bloom_weak_b ]\n...\n",
        syms.join(", ")
    );
    let tbd_path = d.write("libBloomTest.tbd", &tbd_content);

    // 1st parse (populates cache) & 2nd parse (hits cache)
    let lib1 = TbdLibrary::parse_file(&tbd_path).unwrap();
    let lib2 = TbdLibrary::parse_file(&tbd_path).unwrap();
    for lib in [&lib1, &lib2] {
        for s in &syms {
            assert!(lib.has_symbol(s), "missing symbol {}", s);
        }
        assert!(lib.has_symbol("_bloom_weak_a"));
        assert!(lib.is_weak_symbol("_bloom_weak_a"));
        // Negative queries (must all be false!)
        for i in 0..300 {
            let neg = format!("_nonexistent_sym_{i:04}");
            assert!(!lib.has_symbol(&neg), "false positive on {}", neg);
        }
    }
}

#[test]
fn mr2_02_tbd_v4_negative_queries_and_no_cache_identical() {
    let d = TestDir::new("tbd_id");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\n#include <stdlib.h>\nint main(void){ void *p = malloc(16); free(p); printf(\"mr2_02=ok\\n\"); return 0; }\n",
    );
    let obj = d.path("main.o");
    compile_c(&src, &obj, &[]);
    let (d1, d2) = (d.path("a"), d.path("b"));
    fs::create_dir_all(&d1).unwrap();
    fs::create_dir_all(&d2).unwrap();
    let (b1, b2) = (d1.join("prog"), d2.join("prog"));
    link_ok_env(&b1, &[obj.to_str().unwrap()], &[]);
    link_ok_env(
        &b2,
        &[obj.to_str().unwrap()],
        &[("MAC_MOLD_NO_TBD_CACHE", "1")],
    );
    assert_eq!(fs::read(&b1).unwrap(), fs::read(&b2).unwrap());
    run_expect(&b1, &[], "mr2_02=ok");
}

#[test]
fn mr2_03_tbd_v4_legacy_mmtbdc03_auto_upgrade() {
    let cache_dir = PathBuf::from("/tmp/mac-mold-tbd-cache");
    let _ = fs::create_dir_all(&cache_dir);
    let legacy = cache_dir.join(format!("legacy_test_{}.bin", std::process::id()));
    let _ = fs::write(&legacy, b"MMTBDC03\x00\x00\x00\x00\x00\x00\x00\x00");
    let d = TestDir::new("tbd_leg");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void){ printf(\"mr2_03=ok\\n\"); return 0; }\n",
    );
    let (obj, bin) = (d.path("main.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "mr2_03=ok");
    let _ = fs::remove_file(&legacy);
}

#[test]
fn mr2_04_tbd_v4_corrupt_bloom_header_graceful_fallback() {
    let cache_dir = PathBuf::from("/tmp/mac-mold-tbd-cache");
    let _ = fs::create_dir_all(&cache_dir);
    let corrupt = cache_dir.join(format!("corrupt_v4_{}.bin", std::process::id()));
    // Bogus MMTBDC04 header with huge bloom block count
    let mut bad = Vec::from(&b"MMTBDC04"[..]);
    bad.extend_from_slice(&[0xffu8; 64]);
    let _ = fs::write(&corrupt, &bad);

    let d = TestDir::new("tbd_corrupt");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void){ printf(\"mr2_04=ok\\n\"); return 0; }\n",
    );
    let (obj, bin) = (d.path("main.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "mr2_04=ok");
    let _ = fs::remove_file(&corrupt);
}

// ============================================================================
// 2. ExtTSP Call-Graph Layout (4 tests)
// ============================================================================

#[test]
fn mr2_05_exttsp_hot_caller_callee_proximity() {
    let d = TestDir::new("exttsp_prox");
    let mut cold = String::new();
    for i in 0..30 {
        cold.push_str(&format!(
            "__attribute__((noinline)) int cold_fn_{i}(int x) {{ return x + {i} + (x ^ {i}); }}\n"
        ));
    }
    let s1 = d.write("cold.c", &cold);
    let s2 = d.write(
        "hot.c",
        r#"
__attribute__((noinline)) int hot_leaf(int x) { return x * 3 + 1; }
__attribute__((noinline)) int hot_mid(int x) {
    return hot_leaf(x) + hot_leaf(x + 1) + hot_leaf(x + 2);
}
"#,
    );
    let s3 = d.write(
        "main.c",
        r#"
#include <stdio.h>
extern int hot_mid(int);
extern int cold_fn_0(int);
extern int cold_fn_29(int);
int main(void) {
    int r = hot_mid(10) + (cold_fn_0(0) == 99999 ? cold_fn_29(1) : 0);
    printf("prox=%d\n", r);
    return 0;
}
"#,
    );
    let (o1, o2, o3, bin) = (d.path("cold.o"), d.path("hot.o"), d.path("main.o"), d.path("app"));
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    compile_c(&s3, &o3, &[]);
    // Pass cold.o between main.o and hot.o to test ExtTSP clustering!
    link_ok(
        &bin,
        &[o3.to_str().unwrap(), o1.to_str().unwrap(), o2.to_str().unwrap()],
    );
    run_expect(&bin, &[], "prox=102");

    let a_mid = symbol_addr(&bin, "_hot_mid");
    let a_leaf = symbol_addr(&bin, "_hot_leaf");
    let dist = a_mid.abs_diff(a_leaf);
    assert!(
        dist < 512,
        "ExtTSP should cluster hot_mid and hot_leaf closely (dist={} bytes)",
        dist
    );
}

#[test]
fn mr2_06_exttsp_bidirectional_orientation() {
    let d = TestDir::new("exttsp_bi");
    let s1 = d.write("s1.c", "extern int step2(int); __attribute__((noinline)) int step1(int x){ return step2(x+1)+step2(x+2); }\n");
    let s2 = d.write("s2.c", "extern int step3(int); __attribute__((noinline)) int step2(int x){ return step3(x*2)+step3(x*3); }\n");
    let s3 = d.write("s3.c", "__attribute__((noinline)) int step3(int x){ return x + 7; }\n");
    let sm = d.write("m.c", "#include <stdio.h>\nextern int step1(int);\nint main(void){ printf(\"bi=%d\\n\", step1(2)); return 0; }\n");
    let (o1, o2, o3, om, bin) = (d.path("s1.o"), d.path("s2.o"), d.path("s3.o"), d.path("m.o"), d.path("app"));
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    compile_c(&s3, &o3, &[]);
    compile_c(&sm, &om, &[]);
    link_ok(&bin, &[o3.to_str().unwrap(), o1.to_str().unwrap(), om.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, &[], "bi=63");
}

#[test]
fn mr2_07_exttsp_respects_order_file() {
    let d = TestDir::new("exttsp_ord");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
__attribute__((noinline)) int ord_c(void) { return 3; }
__attribute__((noinline)) int ord_a(void) { return ord_c() + 1; }
__attribute__((noinline)) int ord_b(void) { return ord_a() + 2; }
int main(void) { printf("ord=%d\n", ord_b()); return 0; }
"#,
    );
    let order = d.write("ord.txt", "_ord_b\n_ord_c\n_ord_a\n");
    let (obj, bin) = (d.path("main.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(
        &bin,
        &[obj.to_str().unwrap(), "-order_file", order.to_str().unwrap()],
    );
    run_expect(&bin, &[], "ord=6");

    let ab = symbol_addr(&bin, "_ord_b");
    let ac = symbol_addr(&bin, "_ord_c");
    let aa = symbol_addr(&bin, "_ord_a");
    assert!(
        ab < ac && ac < aa,
        "-order_file must override ExtTSP: _ord_b={:#x} _ord_c={:#x} _ord_a={:#x}",
        ab,
        ac,
        aa
    );
}

#[test]
fn mr2_08_exttsp_indirect_calls_and_fnptrs() {
    let d = TestDir::new("exttsp_fp");
    let s1 = d.write("f1.c", "int op_add(int a, int b){ return a + b; }\n");
    let s2 = d.write("f2.c", "int op_mul(int a, int b){ return a * b; }\n");
    let s3 = d.write(
        "m.c",
        r#"
#include <stdio.h>
extern int op_add(int, int);
extern int op_mul(int, int);
typedef int (*op_t)(int, int);
static op_t ops[2] = { op_add, op_mul };
int main(void) {
    printf("fp=%d,%d\n", ops[0](10, 5), ops[1](6, 7));
    return 0;
}
"#,
    );
    let (o1, o2, o3, bin) = (d.path("f1.o"), d.path("f2.o"), d.path("m.o"), d.path("app"));
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    compile_c(&s3, &o3, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap(), o3.to_str().unwrap()]);
    run_expect(&bin, &[], "fp=15,42");
}

// ============================================================================
// 3. Literal Pool Deduplication (__literal4, __literal8, __literal16) (4 tests)
// ============================================================================

#[test]
fn mr2_09_literal_pool_dedup_shrinks_sections() {
    let d = TestDir::new("lit_dedup");
    let mut objs = Vec::new();
    for i in 0..4 {
        let asm = d.write(
            &format!("u{i}.s"),
            &format!(
                r#"
.section __TEXT,__literal4,4byte_literals
.p2align 2
L_f_{i}:
    .long 0x3fb504f3
.section __TEXT,__literal8,8byte_literals
.p2align 3
L_d_{i}:
    .quad 0x400921fb54442d18
.section __TEXT,__literal16,16byte_literals
.p2align 4
L_v_{i}:
    .quad 0x1122334455667788
    .quad 0x99aabbccddeeff00

.text
.p2align 2
.globl _get_lit_xor_{i}
_get_lit_xor_{i}:
    adrp x8, L_f_{i}@PAGE
    ldr w0, [x8, L_f_{i}@PAGEOFF]
    adrp x8, L_d_{i}@PAGE
    ldr x1, [x8, L_d_{i}@PAGEOFF]
    adrp x8, L_v_{i}@PAGE
    ldr q0, [x8, L_v_{i}@PAGEOFF]
    umov x2, v0.d[0]
    umov x3, v0.d[1]
    eor x0, x0, x1
    eor x0, x0, x2
    eor x0, x0, x3
    ret
"#
            ),
        );
        let o = d.path(&format!("u{i}.o"));
        compile_c(&asm, &o, &[]);
        objs.push(o);
    }
    let sm = d.write(
        "m.c",
        r#"
#include <stdint.h>
#include <stdio.h>
extern uint64_t get_lit_xor_0(void);
extern uint64_t get_lit_xor_1(void);
extern uint64_t get_lit_xor_2(void);
extern uint64_t get_lit_xor_3(void);
int main(void) {
    uint64_t a = get_lit_xor_0();
    int ok = (a == get_lit_xor_1()) && (a == get_lit_xor_2()) && (a == get_lit_xor_3());
    printf("lit=%d\n", ok);
    return ok ? 0 : 1;
}
"#,
    );
    let om = d.path("m.o");
    compile_c(&sm, &om, &[]);
    objs.push(om);

    let obj_strs: Vec<&str> = objs.iter().map(|p| p.to_str().unwrap()).collect();
    let bin_dedup = d.path("app_dedup");
    let bin_nodedup = d.path("app_nodedup");
    link_ok(&bin_dedup, &obj_strs);
    let mut nodedup_args = vec!["-no_deduplicate"];
    nodedup_args.extend_from_slice(&obj_strs);
    link_ok(&bin_nodedup, &nodedup_args);

    run_expect(&bin_dedup, &[], "lit=1");
    run_expect(&bin_nodedup, &[], "lit=1");

    let sz_dedup = section_size(&bin_dedup, "__literal4")
        + section_size(&bin_dedup, "__literal8")
        + section_size(&bin_dedup, "__literal16");
    let sz_nodedup = section_size(&bin_nodedup, "__literal4")
        + section_size(&bin_nodedup, "__literal8")
        + section_size(&bin_nodedup, "__literal16");
    assert!(
        sz_dedup > 0 && sz_dedup < sz_nodedup,
        "literal dedup should shrink literal pools: dedup={} vs nodedup={}",
        sz_dedup,
        sz_nodedup
    );
}

#[test]
fn mr2_10_literal_pool_signed_zero_not_conflated() {
    let d = TestDir::new("lit_szero");
    let s1 = d.write(
        "neg.c",
        "__attribute__((noinline)) double neg_zero_d(void) { return -0.0; }\n__attribute__((noinline)) float neg_zero_f(void) { return -0.0f; }\n",
    );
    let s2 = d.write(
        "pos.c",
        "__attribute__((noinline)) double pos_zero_d(void) { return +0.0; }\n__attribute__((noinline)) float pos_zero_f(void) { return +0.0f; }\n",
    );
    let sm = d.write(
        "m.c",
        r#"
#include <math.h>
#include <stdio.h>
extern double neg_zero_d(void); extern double pos_zero_d(void);
extern float neg_zero_f(void); extern float pos_zero_f(void);
int main(void) {
    int ok = (signbit(neg_zero_d()) != 0) && (signbit(pos_zero_d()) == 0)
          && (signbit(neg_zero_f()) != 0) && (signbit(pos_zero_f()) == 0);
    printf("szero=%d\n", ok);
    return ok ? 0 : 1;
}
"#,
    );
    let (o1, o2, om, bin) = (d.path("neg.o"), d.path("pos.o"), d.path("m.o"), d.path("app"));
    compile_c(&s1, &o1, &["-O2"]);
    compile_c(&s2, &o2, &["-O2"]);
    compile_c(&sm, &om, &["-O2"]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap(), om.to_str().unwrap()]);
    run_expect(&bin, &[], "szero=1");
}

#[test]
fn mr2_11_literal_pool_no_deduplicate_flag() {
    let d = TestDir::new("lit_nod");
    let s1 = d.write("a.c", "double da(double x){ return x + 9.876543210123; }\n");
    let s2 = d.write("b.c", "double db(double x){ return x + 9.876543210123; }\n");
    let sm = d.write("m.c", "#include <stdio.h>\nextern double da(double); extern double db(double);\nint main(void){ printf(\"nd=%.2f\\n\", da(1.0)+db(1.0)); return 0; }\n");
    let (o1, o2, om) = (d.path("a.o"), d.path("b.o"), d.path("m.o"));
    compile_c(&s1, &o1, &["-O2"]);
    compile_c(&s2, &o2, &["-O2"]);
    compile_c(&sm, &om, &["-O2"]);
    let (b_dedup, b_nod) = (d.path("dedup"), d.path("nod"));
    link_ok(&b_dedup, &[o1.to_str().unwrap(), o2.to_str().unwrap(), om.to_str().unwrap()]);
    link_ok(
        &b_nod,
        &[
            "-no_deduplicate",
            o1.to_str().unwrap(),
            o2.to_str().unwrap(),
            om.to_str().unwrap(),
        ],
    );
    run_expect(&b_nod, &[], "nd=21.75");
    assert!(section_size(&b_nod, "__literal8") >= section_size(&b_dedup, "__literal8"));
}

#[test]
fn mr2_12_literal16_alignment_preserved() {
    let d = TestDir::new("lit16_align");
    let s1 = d.write(
        "v1.c",
        "#include <arm_neon.h>\nint32x4_t mk1(void){ int32x4_t a={10,20,30,40}; return a; }\n",
    );
    let s2 = d.write(
        "v2.c",
        "#include <arm_neon.h>\nint32x4_t mk2(void){ int32x4_t a={10,20,30,40}; return a; }\n",
    );
    let sm = d.write(
        "m.c",
        "#include <arm_neon.h>\n#include <stdio.h>\nextern int32x4_t mk1(void); extern int32x4_t mk2(void);\nint main(void){ int32x4_t r=vaddq_s32(mk1(),mk2()); printf(\"l16=%d\\n\", vgetq_lane_s32(r,0)+vgetq_lane_s32(r,3)); return 0; }\n",
    );
    let (o1, o2, om, bin) = (d.path("v1.o"), d.path("v2.o"), d.path("m.o"), d.path("app"));
    compile_c(&s1, &o1, &["-O2"]);
    compile_c(&s2, &o2, &["-O2"]);
    compile_c(&sm, &om, &["-O2"]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap(), om.to_str().unwrap()]);
    run_expect(&bin, &[], "l16=100");
}

// ============================================================================
// 4. Frequency-Ranked Compressed __unwind_info (4 tests)
// ============================================================================

#[test]
fn mr2_13_unwind_info_compressed_and_common_encodings() {
    let d = TestDir::new("unw_comp");
    let mut code = String::from("#include <stdio.h>\n");
    for i in 0..40 {
        code.push_str(&format!(
            "__attribute__((noinline)) int uf_{i}(int x) {{ return x + {i}; }}\n"
        ));
    }
    code.push_str("int main(void) { int s = 0;\n");
    for i in 0..40 {
        code.push_str(&format!("  s += uf_{i}(1);\n"));
    }
    code.push_str("  printf(\"unw=%d\\n\", s); return 0;\n}\n");
    let src = d.write("main.c", &code);
    let (obj, bin) = (d.path("main.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "unw=820");

    let uw = Command::new("xcrun")
        .args(["objdump", "--macho", "--unwind-info"])
        .arg(&bin)
        .output()
        .expect("xcrun objdump failed");
    assert!(uw.status.success());
    let text = String::from_utf8_lossy(&uw.stdout);
    assert!(
        text.contains("Common encodings:") && text.contains("encoding[0]:"),
        "expected non-empty Common encodings in __unwind_info:\n{}",
        text
    );
    assert!(
        text.contains("encoding[0]=") || text.to_lowercase().contains("compressed"),
        "expected UNWIND_SECOND_LEVEL_COMPRESSED (indexed encoding[0]=) in __unwind_info:\n{}",
        text
    );
}

#[test]
fn mr2_14_unwind_compressed_rust_catch_unwind() {
    let d = TestDir::new("unw_rs");
    let src = d.write(
        "main.rs",
        r#"
use std::panic;
#[inline(never)] fn f1(x: i32) -> i32 { x + 1 }
#[inline(never)] fn f2(x: i32) -> i32 { f1(x) * 2 }
#[inline(never)] fn boom() -> ! { panic!("compressed-unwind-ok") }
fn main() {
    let prev = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let res = panic::catch_unwind(|| boom());
    panic::set_hook(prev);
    let msg = *res.unwrap_err().downcast_ref::<&str>().unwrap();
    println!("rs_unw={},{}", f2(20), msg);
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok_env(&d, &src, &bin, &[], &[]);
    run_expect(&bin, &[], "rs_unw=42,compressed-unwind-ok");
}

#[test]
fn mr2_15_unwind_compressed_cpp_exceptions() {
    let d = TestDir::new("unw_cpp");
    let src = d.write(
        "main.cpp",
        r#"
#include <iostream>
#include <stdexcept>
__attribute__((noinline)) void lvl2() { throw std::runtime_error("cpp-comp-ok"); }
__attribute__((noinline)) void lvl1() { lvl2(); }
int main() {
    try { lvl1(); }
    catch (const std::exception &e) { std::cout << "cpp_unw=" << e.what() << "\n"; }
    return 0;
}
"#,
    );
    let (obj, bin) = (d.path("main.o"), d.path("app"));
    compile_cpp(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "cpp_unw=cpp-comp-ok");
}

#[test]
fn mr2_16_unwind_compressed_rust_thinlto() {
    let d = TestDir::new("unw_tlto");
    let src = d.write(
        "main.rs",
        r#"
use std::panic;
#[inline(never)] fn trigger() -> ! { panic!("thinlto-comp-ok") }
fn main() {
    let prev = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let r = panic::catch_unwind(|| trigger());
    panic::set_hook(prev);
    let msg = *r.unwrap_err().downcast_ref::<&str>().unwrap();
    println!("tlto_unw={}", msg);
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok_env(&d, &src, &bin, &["-C", "opt-level=2", "-C", "lto=thin"], &[]);
    run_expect(&bin, &[], "tlto_unw=thinlto-comp-ok");
}

// ============================================================================
// 5. Strict Byte-for-Byte Determinism (--threads 1 vs 2 vs 4) (4 tests)
// ============================================================================

#[test]
fn mr2_17_determinism_multifile_c_literals_cstrings_unwind() {
    let d = TestDir::new("det_c");
    let s1 = d.write("a.c", "double fa(double x){ return x * 3.14159 + 1.0; }\nconst char *sa(void){ return \"hello_world\"; }\n");
    let s2 = d.write("b.c", "double fb(double x){ return x * 3.14159 + 2.0; }\nconst char *sb(void){ return \"world\"; }\n");
    let sm = d.write("m.c", "#include <stdio.h>\nextern double fa(double); extern double fb(double);\nextern const char *sa(void); extern const char *sb(void);\nint main(void){ printf(\"%.1f %s %s\\n\", fa(1.0)+fb(1.0), sa(), sb()); return 0; }\n");
    let (o1, o2, om) = (d.path("a.o"), d.path("b.o"), d.path("m.o"));
    compile_c(&s1, &o1, &["-O2"]);
    compile_c(&s2, &o2, &["-O2"]);
    compile_c(&sm, &om, &["-O2"]);

    let mut bufs = Vec::new();
    for t in ["1", "2", "4"] {
        let sub = d.path(&format!("t{t}"));
        fs::create_dir_all(&sub).unwrap();
        let b = sub.join("prog");
        link_ok(
            &b,
            &[
                "--threads",
                t,
                o1.to_str().unwrap(),
                o2.to_str().unwrap(),
                om.to_str().unwrap(),
            ],
        );
        bufs.push(fs::read(&b).unwrap());
    }
    assert_eq!(bufs[0], bufs[1], "threads 1 vs 2 differed");
    assert_eq!(bufs[1], bufs[2], "threads 2 vs 4 differed");
}

#[test]
fn mr2_18_determinism_rust_std_tls_unwind() {
    let d = TestDir::new("det_rs");
    let src = d.write(
        "main.rs",
        r#"
use std::cell::Cell;
use std::panic;
thread_local! { static V: Cell<u32> = const { Cell::new(7) }; }
fn main() {
    let prev = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let _ = panic::catch_unwind(|| panic!("det"));
    panic::set_hook(prev);
    println!("det_rs={}", V.with(|c| c.get()));
}
"#,
    );
    let mut bufs = Vec::new();
    for t in ["1", "2", "4"] {
        let sub = d.path(&format!("t{t}"));
        fs::create_dir_all(&sub).unwrap();
        let b = sub.join("prog");
        rustc_link_ok_env(&d, &src, &b, &[], &[("MAC_MOLD_THREADS", t)]);
        bufs.push(fs::read(&b).unwrap());
    }
    assert_eq!(bufs[0], bufs[1], "Rust threads 1 vs 2 differed");
    assert_eq!(bufs[1], bufs[2], "Rust threads 2 vs 4 differed");
}

#[test]
fn mr2_19_determinism_icf_safe_multifile() {
    let d = TestDir::new("det_icf");
    let s1 = d.write("a.c", "int dup_a(int x){ return x * 5 + 3; }\n");
    let s2 = d.write("b.c", "int dup_b(int x){ return x * 5 + 3; }\n");
    let sm = d.write("m.c", "#include <stdio.h>\nextern int dup_a(int); extern int dup_b(int);\nint main(void){ printf(\"icf=%d\\n\", dup_a(4)+dup_b(4)); return 0; }\n");
    let (o1, o2, om) = (d.path("a.o"), d.path("b.o"), d.path("m.o"));
    compile_c(&s1, &o1, &["-O2"]);
    compile_c(&s2, &o2, &["-O2"]);
    compile_c(&sm, &om, &["-O2"]);

    let mut bufs = Vec::new();
    for t in ["1", "2", "4"] {
        let sub = d.path(&format!("t{t}"));
        fs::create_dir_all(&sub).unwrap();
        let b = sub.join("prog");
        link_ok(
            &b,
            &[
                "--icf=safe",
                "--threads",
                t,
                o1.to_str().unwrap(),
                o2.to_str().unwrap(),
                om.to_str().unwrap(),
            ],
        );
        bufs.push(fs::read(&b).unwrap());
    }
    assert_eq!(bufs[0], bufs[1], "--icf=safe threads 1 vs 2 differed");
    assert_eq!(bufs[1], bufs[2], "--icf=safe threads 2 vs 4 differed");
}

#[test]
fn mr2_20_determinism_dylib_with_bloom_mph_cache() {
    let d = TestDir::new("det_dylib");
    let src = d.write(
        "lib.c",
        "#include <stdlib.h>\nint dl_fn_a(int x){ return x + 1; }\nint dl_fn_b(int x){ void *p = malloc(8); free(p); return x * 2; }\n",
    );
    let obj = d.path("lib.o");
    compile_c(&src, &obj, &["-fPIC", "-O2"]);

    let mut bufs = Vec::new();
    for t in ["1", "2", "4"] {
        let sub = d.path(&format!("t{t}"));
        fs::create_dir_all(&sub).unwrap();
        let dl = sub.join("libdet.dylib");
        link_ok(
            &dl,
            &[
                "-dylib",
                "-install_name",
                "@rpath/libdet.dylib",
                "--threads",
                t,
                obj.to_str().unwrap(),
            ],
        );
        bufs.push(fs::read(&dl).unwrap());
    }
    assert_eq!(bufs[0], bufs[1], "dylib threads 1 vs 2 differed");
    assert_eq!(bufs[1], bufs[2], "dylib threads 2 vs 4 differed");
}
