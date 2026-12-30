//! Exhaustive Round 1 — End-to-End Link & Run Tests (30 tests):
//! - 12 ARM64 Relocation tests
//! - 6 Alignment edge-case tests
//! - 12 Symbol Resolution edge-case tests

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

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
            .expect("xcrun --show-sdk-path failed");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    })
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mac_mold_r1_link_{}_{}_{}",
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
        fs::write(&p, content).unwrap();
        p
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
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
    let out = cmd.output().expect("failed to run clang");
    assert!(
        out.status.success(),
        "clang failed on {}:\n{}",
        src.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn compile_asm(src: &Path, obj: &Path) {
    let out = Command::new("clang")
        .args(["-arch", "arm64", "-c"])
        .arg(src)
        .arg("-o")
        .arg(obj)
        .output()
        .expect("failed to run clang for asm");
    assert!(
        out.status.success(),
        "clang asm failed on {}:\n{}",
        src.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn link_raw(out_bin: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(mac_mold_bin());
    cmd.env("MAC_MOLD_THREADS", "2");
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
    cmd.output().expect("failed to spawn mac-mold")
}

fn link_ok(out_bin: &Path, args: &[&str]) {
    let out = link_raw(out_bin, args);
    assert!(
        out.status.success(),
        "mac-mold failed (exit {:?}):\nstderr:\n{}\nstdout:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    // Verify codesign on every produced Mach-O
    let cs = Command::new("codesign")
        .args(["--verify", "--strict"])
        .arg(out_bin)
        .output()
        .expect("codesign failed to spawn");
    assert!(
        cs.status.success(),
        "codesign --verify failed on {}:\n{}",
        out_bin.display(),
        String::from_utf8_lossy(&cs.stderr)
    );
}

fn run_expect(bin: &Path, expected_stdout: &str) {
    let out = Command::new(bin).output().expect("failed to execute binary");
    assert!(
        out.status.success(),
        "binary {} failed with {:?}:\nstderr:\n{}\nstdout:\n{}",
        bin.display(),
        out.status,
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let actual = String::from_utf8_lossy(&out.stdout);
    assert_eq!(actual.trim(), expected_stdout.trim());
}

fn dyld_exports(bin: &Path) -> String {
    let out = Command::new("dyld_info")
        .args(["-exports"])
        .arg(bin)
        .output()
        .expect("failed to run dyld_info");
    assert!(
        out.status.success(),
        "dyld_info -exports failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

// ============================================================================
// ARM64 Relocations (12 tests)
// ============================================================================

#[test]
fn link_01_reloc_unsigned_4b_and_8b() {
    let d = TestDir::new("u48");
    let s1 = d.write(
        "data.c",
        r#"
#include <stdint.h>
int target_fn(int x) { return x * 3 + 1; }
int target_var = 42;
"#,
    );
    let s2 = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
extern int target_fn(int x);
extern int target_var;
typedef int (*fn_t)(int);
fn_t fn_table[2] = { target_fn, target_fn };
int *var_ptr = &target_var;
int main(void) {
    printf("u8=%d var=%d\n", fn_table[0](10) + fn_table[1](5), *var_ptr);
    return 0;
}
"#,
    );
    let o1 = d.path("data.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "u8=47 var=42");
}

#[test]
fn link_02_reloc_subtractor_positive_and_negative() {
    let d = TestDir::new("sub");
    let asm = d.write(
        "sub.s",
        r#"
.text
.p2align 2
.globl _lbl_a
_lbl_a:
    nop
    nop
    nop
.globl _lbl_b
_lbl_b:
    ret

.section __DATA,__const
.p2align 3
.globl _diff_pos_64
_diff_pos_64:
    .quad _lbl_b - _lbl_a
.globl _diff_neg_64
_diff_neg_64:
    .quad _lbl_a - _lbl_b
.globl _diff_pos_32
_diff_pos_32:
    .long _lbl_b - _lbl_a
.globl _diff_neg_32
_diff_neg_32:
    .long _lbl_a - _lbl_b
"#,
    );
    let main_c = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
extern int64_t diff_pos_64;
extern int64_t diff_neg_64;
extern int32_t diff_pos_32;
extern int32_t diff_neg_32;
int main(void) {
    printf("sub:%lld,%lld,%d,%d\n",
           (long long)diff_pos_64, (long long)diff_neg_64,
           (int)diff_pos_32, (int)diff_neg_32);
    return 0;
}
"#,
    );
    let o1 = d.path("sub.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_asm(&asm, &o1);
    compile_c(&main_c, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "sub:12,-12,12,-12");
}

#[test]
fn link_03_reloc_subtractor_cross_section_jump_table() {
    let d = TestDir::new("jmptbl");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
__attribute__((noinline))
int dispatch(int k) {
    switch (k) {
        case 0: return 101;
        case 1: return 202;
        case 2: return 303;
        case 3: return 404;
        case 4: return 505;
        case 5: return 606;
        case 6: return 707;
        case 7: return 808;
        case 8: return 909;
        default: return -1;
    }
}
int main(void) {
    int sum = 0;
    for (int i = 0; i < 9; i++) sum += dispatch(i);
    printf("jmptbl=%d\n", sum);
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &["-O2"]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, "jmptbl=4545");
}

#[test]
fn link_04_reloc_branch26_forward_backward_indirect() {
    let d = TestDir::new("br26");
    let s1 = d.write(
        "a.c",
        r#"
extern int fn_b(int x);
int fn_a(int x) { return x <= 0 ? 1 : fn_b(x - 1) + 2; }
"#,
    );
    let s2 = d.write(
        "b.c",
        r#"
extern int fn_a(int x);
int fn_b(int x) { return x <= 0 ? 3 : fn_a(x - 1) + 5; }
"#,
    );
    let s3 = d.write(
        "main.c",
        r#"
#include <stdio.h>
extern int fn_a(int x);
int main(void) {
    int (*volatile fp)(int) = fn_a;
    printf("br26=%d\n", fp(4));
    return 0;
}
"#,
    );
    let o1 = d.path("a.o");
    let o2 = d.path("b.o");
    let o3 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &["-O2"]);
    compile_c(&s2, &o2, &["-O2"]);
    compile_c(&s3, &o3, &["-O2"]);
    link_ok(
        &bin,
        &[o1.to_str().unwrap(), o2.to_str().unwrap(), o3.to_str().unwrap()],
    );
    run_expect(&bin, "br26=15");
}

#[test]
fn link_05_reloc_page21_pageoff12_all_widths() {
    let d = TestDir::new("widths");
    let asm = d.write(
        "widths.s",
        r#"
.section __DATA,__data
.p2align 4
.globl _v_u8
_v_u8:  .byte 0x2A
.p2align 1
.globl _v_u16
_v_u16: .short 0x1234
.p2align 2
.globl _v_u32
_v_u32: .long 0x00102030
.p2align 3
.globl _v_u64
_v_u64: .quad 0x0000000100000002
.p2align 4
.globl _v_u128
_v_u128:
    .quad 11
    .quad 22

.text
.p2align 2
.globl _read_all_widths
_read_all_widths:
    adrp x9, _v_u8@PAGE
    ldrb w0, [x9, _v_u8@PAGEOFF]

    adrp x9, _v_u16@PAGE
    ldrh w1, [x9, _v_u16@PAGEOFF]
    add x0, x0, x1

    adrp x9, _v_u32@PAGE
    ldr w1, [x9, _v_u32@PAGEOFF]
    add x0, x0, x1

    adrp x9, _v_u64@PAGE
    ldr x1, [x9, _v_u64@PAGEOFF]
    add x0, x0, x1

    adrp x9, _v_u128@PAGE
    ldr q0, [x9, _v_u128@PAGEOFF]
    umov x1, v0.d[0]
    umov x2, v0.d[1]
    add x0, x0, x1
    add x0, x0, x2

    // Also test add PAGEOFF12
    adrp x9, _v_u8@PAGE
    add x9, x9, _v_u8@PAGEOFF
    ldrb w3, [x9]
    add x0, x0, x3
    ret
"#,
    );
    let main_c = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
extern uint64_t read_all_widths(void);
int main(void) {
    uint64_t expected = 0x2AULL + 0x1234ULL + 0x00102030ULL + 0x0000000100000002ULL + 11ULL + 22ULL + 0x2AULL;
    uint64_t got = read_all_widths();
    printf("widths:%s\n", got == expected ? "ok" : "mismatch");
    return got == expected ? 0 : 1;
}
"#,
    );
    let o1 = d.path("widths.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_asm(&asm, &o1);
    compile_c(&main_c, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "widths:ok");
}

#[test]
fn link_06_reloc_got_load_page21_pageoff12() {
    let d = TestDir::new("got");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
extern char **environ;
int main(void) {
    /* __stdoutp and environ are external dylib data symbols accessed via GOT_LOAD */
    fprintf(stdout, "got:%s\n", (environ != NULL && stdout != NULL) ? "ok" : "fail");
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &["-O2"]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, "got:ok");
}

#[test]
fn link_07_reloc_pointer_to_got() {
    let d = TestDir::new("ptrtogot");
    let asm = d.write(
        "ptg.s",
        r#"
.section __DATA,__const
.p2align 2
.globl _rel_got_puts
_rel_got_puts:
    .long _puts@GOT - .
"#,
    );
    let main_c = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
extern int32_t rel_got_puts;
typedef int (*puts_fn)(const char *);
int main(void) {
    /* Dereference PC-relative pointer-to-GOT slot */
    uintptr_t slot_addr = (uintptr_t)&rel_got_puts + (intptr_t)rel_got_puts;
    puts_fn fn = *(puts_fn *)slot_addr;
    fn("ptrtogot:ok");
    return 0;
}
"#,
    );
    let o1 = d.path("ptg.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_asm(&asm, &o1);
    compile_c(&main_c, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "ptrtogot:ok");
}

#[test]
fn link_08_reloc_tlvp_load_and_add_relaxation() {
    let d = TestDir::new("tlvp");
    let s1 = d.write(
        "tls_def.c",
        r#"
_Thread_local int tls_init = 55;
_Thread_local int tls_zero;
"#,
    );
    let s2 = d.write(
        "main.c",
        r#"
#include <pthread.h>
#include <stdio.h>
extern _Thread_local int tls_init;
extern _Thread_local int tls_zero;
static void *worker(void *arg) {
    (void)arg;
    tls_init += 10;
    tls_zero += 7;
    return (void *)(long)(tls_init * 100 + tls_zero);
}
int main(void) {
    tls_init += 1;
    tls_zero += 2;
    pthread_t th;
    void *ret = NULL;
    pthread_create(&th, NULL, worker, NULL);
    pthread_join(th, &ret);
    printf("tlvp:main=%d,%d worker=%ld\n", tls_init, tls_zero, (long)ret);
    return 0;
}
"#,
    );
    let o1 = d.path("tls_def.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &["-O2"]);
    compile_c(&s2, &o2, &["-O2"]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "tlvp:main=56,2 worker=6507");
}

#[test]
fn link_09_reloc_addend_positive() {
    let d = TestDir::new("addpos");
    let s1 = d.write(
        "arr.c",
        r#"
int big_arr[1024] = { [500] = 12345, [1000] = 67890 };
"#,
    );
    let s2 = d.write(
        "main.c",
        r#"
#include <stdio.h>
extern int big_arr[];
int main(void) {
    printf("addpos=%d,%d\n", big_arr[500], big_arr[1000]);
    return 0;
}
"#,
    );
    let o1 = d.path("arr.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &["-O2"]);
    compile_c(&s2, &o2, &["-O2"]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "addpos=12345,67890");
}

#[test]
fn link_10_reloc_addend_negative() {
    let d = TestDir::new("addneg");
    let s1 = d.write(
        "def.c",
        r#"
#include <stdint.h>
struct Block {
    uint64_t before[2];
    uint64_t anchor[2];
};
__attribute__((visibility("hidden")))
struct Block blk = {
    .before = { 0x1111222233334444ULL, 0x5555666677778888ULL },
    .anchor = { 999ULL, 1000ULL },
};
/* Export pointer to anchor[0] so negative indexing reaches before[0] */
__attribute__((visibility("hidden")))
uint64_t *anchor_ptr = &blk.anchor[0];
"#,
    );
    let s2 = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
__attribute__((visibility("hidden")))
extern uint64_t *anchor_ptr;
__attribute__((noinline))
uint64_t read_before(uint64_t *p) {
    return p[-2];
}
int main(void) {
    uint64_t v = read_before(anchor_ptr);
    printf("addneg=%llx\n", (unsigned long long)v);
    return 0;
}
"#,
    );
    let o1 = d.path("def.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &["-O2"]);
    compile_c(&s2, &o2, &["-O2"]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "addneg=1111222233334444");
}

#[test]
fn link_11_reloc_cstring_and_literal_pools() {
    let d = TestDir::new("litpool");
    let s1 = d.write(
        "lit.c",
        r#"
double get_pi(void) { return 3.14159265358979; }
float get_e(void) { return 2.71828f; }
const char *get_str(void) { return "literal-pool-ok"; }
"#,
    );
    let s2 = d.write(
        "main.c",
        r#"
#include <stdio.h>
extern double get_pi(void);
extern float get_e(void);
extern const char *get_str(void);
int main(void) {
    printf("%.4f %.3f %s\n", get_pi(), (double)get_e(), get_str());
    return 0;
}
"#,
    );
    let o1 = d.path("lit.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &["-O2"]);
    compile_c(&s2, &o2, &["-O2"]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "3.1416 2.718 literal-pool-ok");
}

#[test]
fn link_12_reloc_internal_static_and_local_labels() {
    let d = TestDir::new("local");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
static int local_table[4] = { 3, 1, 4, 1 };
static __attribute__((noinline)) int sum_local(void) {
    int s = 0;
    for (int i = 0; i < 4; i++) s += local_table[i];
    return s;
}
int main(void) {
    printf("local=%d\n", sum_local());
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &["-O2"]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, "local=9");
}

// ============================================================================
// Alignment Edge Cases (6 tests)
// ============================================================================

#[test]
fn link_13_align_1_and_8_bytes() {
    let d = TestDir::new("al1_8");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
char a1 __attribute__((aligned(1))) = 7;
uint64_t a8 __attribute__((aligned(8))) = 88;
int main(void) {
    int ok = (((uintptr_t)&a1 % 1) == 0) && (((uintptr_t)&a8 % 8) == 0);
    printf("al1_8=%s:%d,%llu\n", ok ? "ok" : "fail", (int)a1, (unsigned long long)a8);
    return ok ? 0 : 1;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, "al1_8=ok:7,88");
}

#[test]
fn link_14_align_16_and_64_bytes() {
    let d = TestDir::new("al16_64");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
char pad1 = 1;
int a16 __attribute__((aligned(16))) = 16;
char pad2 = 2;
int a64 __attribute__((aligned(64))) = 64;
int main(void) {
    int ok = (((uintptr_t)&a16 % 16) == 0) && (((uintptr_t)&a64 % 64) == 0);
    printf("al16_64=%s\n", ok ? "ok" : "fail");
    return ok ? 0 : 1;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, "al16_64=ok");
}

#[test]
fn link_15_align_256_bytes() {
    let d = TestDir::new("al256");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
char pad = 1;
int a256 __attribute__((aligned(256))) = 256;
int b256 __attribute__((aligned(256)));
int main(void) {
    int ok = (((uintptr_t)&a256 % 256) == 0) && (((uintptr_t)&b256 % 256) == 0);
    printf("al256=%s\n", ok ? "ok" : "fail");
    return ok ? 0 : 1;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, "al256=ok");
}

#[test]
fn link_16_align_4096_bytes() {
    let d = TestDir::new("al4096");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
char pad = 1;
int a4096 __attribute__((aligned(4096))) = 4096;
int b4096 __attribute__((aligned(4096)));
int main(void) {
    int ok = (((uintptr_t)&a4096 % 4096) == 0) && (((uintptr_t)&b4096 % 4096) == 0);
    printf("al4096=%s\n", ok ? "ok" : "fail");
    return ok ? 0 : 1;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, "al4096=ok");
}

#[test]
fn link_17_align_16384_bytes_page() {
    let d = TestDir::new("al16384");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
char pad = 1;
int a16k __attribute__((aligned(16384))) = 16384;
int b16k __attribute__((aligned(16384)));
int main(void) {
    int ok = (((uintptr_t)&a16k % 16384) == 0) && (((uintptr_t)&b16k % 16384) == 0);
    printf("al16k=%s\n", ok ? "ok" : "fail");
    return ok ? 0 : 1;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, "al16k=ok");
}

#[test]
fn link_18_align_mixed_sections_text_const_data_bss() {
    let d = TestDir::new("almix");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
__attribute__((aligned(64), noinline)) int aligned_fn(void) { return 7; }
const int aligned_ro __attribute__((aligned(128))) = 128;
int aligned_rw __attribute__((aligned(512))) = 512;
int aligned_bss __attribute__((aligned(1024)));
int main(void) {
    int ok = (((uintptr_t)&aligned_fn % 64) == 0)
          && (((uintptr_t)&aligned_ro % 128) == 0)
          && (((uintptr_t)&aligned_rw % 512) == 0)
          && (((uintptr_t)&aligned_bss % 1024) == 0);
    printf("almix=%s:%d\n", ok ? "ok" : "fail", aligned_fn() + aligned_ro + aligned_rw + aligned_bss);
    return ok ? 0 : 1;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, "almix=ok:647");
}

// ============================================================================
// Symbol Resolution Edge Cases (12 tests)
// ============================================================================

#[test]
fn link_19_sym_common_tentative_two_objs() {
    let d = TestDir::new("common2");
    let s1 = d.write(
        "a.c",
        r#"
int g_shared;
void set_shared(int v) { g_shared = v; }
"#,
    );
    let s2 = d.write(
        "main.c",
        r#"
#include <stdio.h>
int g_shared;
extern void set_shared(int v);
int main(void) {
    set_shared(321);
    printf("common=%d\n", g_shared);
    return 0;
}
"#,
    );
    let o1 = d.path("a.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &["-fcommon"]);
    compile_c(&s2, &o2, &["-fcommon"]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "common=321");
}

#[test]
fn link_20_sym_strong_overrides_common() {
    let d = TestDir::new("str_com");
    let s1 = d.write("a.c", "int g_val;\n");
    let s2 = d.write(
        "main.c",
        r#"
#include <stdio.h>
int g_val = 777;
int main(void) {
    printf("str_com=%d\n", g_val);
    return 0;
}
"#,
    );
    let o1 = d.path("a.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &["-fcommon"]);
    compile_c(&s2, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "str_com=777");
}

#[test]
fn link_21_sym_strong_overrides_weak_def() {
    let d = TestDir::new("str_weak");
    let s1 = d.write(
        "a.c",
        "__attribute__((weak)) int pick_me(void) { return 1; }\n",
    );
    let s2 = d.write(
        "main.c",
        r#"
#include <stdio.h>
int pick_me(void) { return 99; }
int main(void) {
    printf("str_weak=%d\n", pick_me());
    return 0;
}
"#,
    );
    let o1 = d.path("a.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "str_weak=99");
}

#[test]
fn link_22_sym_weak_def_vs_weak_def() {
    let d = TestDir::new("weak_weak");
    let s1 = d.write(
        "a.c",
        "__attribute__((weak)) int both_weak(void) { return 42; }\n",
    );
    let s2 = d.write(
        "main.c",
        r#"
#include <stdio.h>
__attribute__((weak)) int both_weak(void) { return 42; }
int main(void) {
    printf("weak_weak=%d\n", both_weak());
    return 0;
}
"#,
    );
    let o1 = d.path("a.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, "weak_weak=42");
}

#[test]
fn link_23_sym_duplicate_strong_errors_cleanly() {
    let d = TestDir::new("dup_err");
    let s1 = d.write("a.c", "int dup_fn(void) { return 1; }\n");
    let s2 = d.write(
        "main.c",
        "int dup_fn(void) { return 2; }\nint main(void) { return dup_fn(); }\n",
    );
    let o1 = d.path("a.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    let out = link_raw(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    assert!(!out.status.success(), "duplicate strong symbol must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("duplicate") && stderr.contains("dup_fn"),
        "expected duplicate symbol diagnostic, got:\n{}",
        stderr
    );
}

#[test]
fn link_24_sym_undefined_symbol_errors_cleanly() {
    let d = TestDir::new("undef_err");
    let src = d.write(
        "main.c",
        "extern int definitely_missing_xyz(void);\nint main(void) { return definitely_missing_xyz(); }\n",
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    let out = link_raw(&bin, &[obj.to_str().unwrap()]);
    assert!(!out.status.success(), "undefined symbol must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("undefined") && stderr.contains("definitely_missing_xyz"),
        "expected undefined symbol diagnostic, got:\n{}",
        stderr
    );
}

#[test]
fn link_25_sym_undefined_dynamic_lookup() {
    let d = TestDir::new("dynlookup");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
extern int absent_dyn_sym(void) __attribute__((weak_import));
int main(void) {
    printf("dynlookup=%s\n", absent_dyn_sym == NULL ? "null" : "nonnull");
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-undefined", "dynamic_lookup"]);
    run_expect(&bin, "dynlookup=null");
}

#[test]
fn link_26_sym_u_flag_allowed_undefined() {
    let d = TestDir::new("u_flag");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
extern int opt_missing_fn(void) __attribute__((weak_import));
int main(void) {
    printf("uflag=%s\n", opt_missing_fn == NULL ? "null" : "nonnull");
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-U", "_opt_missing_fn"]);
    run_expect(&bin, "uflag=null");
}

#[test]
fn link_27_sym_exported_symbols_list() {
    let d = TestDir::new("explist");
    let src = d.write(
        "lib.c",
        r#"
int public_api(void) { return 1; }
int internal_helper(void) { return 2; }
"#,
    );
    let list = d.write("exports.txt", "_public_api\n");
    let obj = d.path("lib.o");
    let dylib = d.path("libexp.dylib");
    compile_c(&src, &obj, &["-fPIC"]);
    link_ok(
        &dylib,
        &[
            "-dylib",
            "-install_name",
            "@rpath/libexp.dylib",
            "-exported_symbols_list",
            list.to_str().unwrap(),
            obj.to_str().unwrap(),
        ],
    );
    let exp = dyld_exports(&dylib);
    assert!(exp.contains("_public_api"), "missing _public_api in:\n{}", exp);
    assert!(
        !exp.contains("_internal_helper"),
        "_internal_helper should NOT be exported:\n{}",
        exp
    );
}

#[test]
fn link_28_sym_unexported_symbols_list() {
    let d = TestDir::new("unexplist");
    let src = d.write(
        "lib.c",
        r#"
int visible_api(void) { return 1; }
int secret_api(void) { return 2; }
"#,
    );
    let list = d.write("unexports.txt", "_secret_api\n");
    let obj = d.path("lib.o");
    let dylib = d.path("libunexp.dylib");
    compile_c(&src, &obj, &["-fPIC"]);
    link_ok(
        &dylib,
        &[
            "-dylib",
            "-install_name",
            "@rpath/libunexp.dylib",
            "-unexported_symbols_list",
            list.to_str().unwrap(),
            obj.to_str().unwrap(),
        ],
    );
    let exp = dyld_exports(&dylib);
    assert!(exp.contains("_visible_api"), "missing _visible_api in:\n{}", exp);
    assert!(
        !exp.contains("_secret_api"),
        "_secret_api should NOT be exported:\n{}",
        exp
    );
}

#[test]
fn link_29_sym_custom_entry_point() {
    let d = TestDir::new("custom_entry");
    let src = d.write(
        "entry.c",
        r#"
#include <stdio.h>
#include <stdlib.h>
int custom_entry(void) {
    printf("custom_entry=ok\n");
    fflush(stdout);
    exit(0);
}
"#,
    );
    let obj = d.path("entry.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-e", "_custom_entry", obj.to_str().unwrap()]);
    run_expect(&bin, "custom_entry=ok");
}

#[test]
fn link_30_sym_hidden_visibility_and_private_external() {
    let d = TestDir::new("hidden");
    let s1 = d.write(
        "hidden_def.c",
        r#"
__attribute__((visibility("hidden"))) int hidden_helper(int x) { return x + 10; }
"#,
    );
    let s2 = d.write(
        "pub_api.c",
        r#"
extern int hidden_helper(int x);
int public_entry(int x) { return hidden_helper(x) * 2; }
"#,
    );
    let o1 = d.path("hidden_def.o");
    let o2 = d.path("pub_api.o");
    let dylib = d.path("libhid.dylib");
    compile_c(&s1, &o1, &["-fPIC"]);
    compile_c(&s2, &o2, &["-fPIC"]);
    link_ok(
        &dylib,
        &[
            "-dylib",
            "-install_name",
            "@rpath/libhid.dylib",
            o1.to_str().unwrap(),
            o2.to_str().unwrap(),
        ],
    );
    let exp = dyld_exports(&dylib);
    assert!(exp.contains("_public_entry"), "missing _public_entry in:\n{}", exp);
    assert!(
        !exp.contains("_hidden_helper"),
        "_hidden_helper (N_PEXT) must NOT be exported:\n{}",
        exp
    );
}
