//! Exhaustive Round 2 — Deep Mach-O / ld64 Engine Torture Tests (50 tests):
//!  1. Linker-synthesized special symbols (8 tests: r2_01..r2_08)
//!  2. -dead_strip & Archive extraction (10 tests: r2_09..r2_18)
//!  3. LC_DYLD_CHAINED_FIXUPS & LC_DYLD_EXPORTS_TRIE stress (10 tests: r2_19..r2_28)
//!  4. Dylibs, Versioning, Flags & CodeSign/Determinism (12 tests: r2_29..r2_40)
//!  5. Special Mach-O sections & TLS (10 tests: r2_41..r2_50)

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
            "mac_mold_r2_{}_{}_{}",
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

fn make_archive(ar_path: &Path, objs: &[&Path]) {
    let mut cmd = Command::new("ar");
    cmd.arg("rcs").arg(ar_path);
    for o in objs {
        cmd.arg(o);
    }
    let out = cmd.output().expect("failed to run ar");
    assert!(
        out.status.success(),
        "ar rcs failed:\n{}",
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
    link_ok_opts(out_bin, args, true);
}

fn link_ok_opts(out_bin: &Path, args: &[&str], verify_codesign: bool) {
    let out = link_raw(out_bin, args);
    assert!(
        out.status.success(),
        "mac-mold failed (exit {:?}):\nstderr:\n{}\nstdout:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    if verify_codesign {
        let cs = Command::new("codesign")
            .args(["--verify", "--strict"])
            .arg(out_bin)
            .output()
            .expect("codesign failed");
        assert!(
            cs.status.success(),
            "codesign --verify failed on {}:\n{}",
            out_bin.display(),
            String::from_utf8_lossy(&cs.stderr)
        );
    }
}

fn run_expect(bin: &Path, args: &[&str], expected_stdout: &str) {
    let out = Command::new(bin)
        .args(args)
        .output()
        .expect("failed to execute binary");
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

fn tool_stdout(tool: &str, args: &[&str], bin: &Path) -> String {
    let out = Command::new(tool)
        .args(args)
        .arg(bin)
        .output()
        .expect("tool failed to spawn");
    assert!(
        out.status.success(),
        "{} {:?} failed:\n{}",
        tool,
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

// ============================================================================
// 1. Linker-synthesized special symbols (8 tests)
// ============================================================================

#[test]
fn r2_01_section_start_end_custom_data() {
    let d = TestDir::new("sec_data");
    let s1 = d.write(
        "a.c",
        r#"
#include <stdint.h>
__attribute__((used, section("__DATA,__mysec")))
uint64_t entry_a = 100;
"#,
    );
    let s2 = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
__attribute__((used, section("__DATA,__mysec")))
uint64_t entry_b = 200;

extern uint64_t mysec_start __asm("section$start$__DATA$__mysec");
extern uint64_t mysec_end   __asm("section$end$__DATA$__mysec");

int main(void) {
    uint64_t sum = 0;
    size_t count = 0;
    for (uint64_t *p = &mysec_start; p < &mysec_end; ++p) {
        sum += *p;
        count++;
    }
    printf("sec_data:count=%zu sum=%llu\n", count, (unsigned long long)sum);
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
    run_expect(&bin, &[], "sec_data:count=2 sum=300");
}

#[test]
fn r2_02_section_start_end_custom_text_ro() {
    let d = TestDir::new("sec_ro");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
__attribute__((used, section("__TEXT,__myro")))
const uint32_t ro_vals[3] = { 10, 20, 30 };

extern const uint32_t myro_start __asm("section$start$__TEXT$__myro");
extern const uint32_t myro_end   __asm("section$end$__TEXT$__myro");

int main(void) {
    uint32_t sum = 0;
    for (const uint32_t *p = &myro_start; p < &myro_end; ++p) sum += *p;
    printf("sec_ro:sum=%u\n", sum);
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "sec_ro:sum=60");
}

#[test]
fn r2_03_segment_start_end_text() {
    let d = TestDir::new("seg_text");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
extern char text_start __asm("segment$start$__TEXT");
extern char text_end   __asm("segment$end$__TEXT");
int main(void) {
    uintptr_t s = (uintptr_t)&text_start;
    uintptr_t e = (uintptr_t)&text_end;
    uintptr_t m = (uintptr_t)&main;
    uint32_t magic = *(const uint32_t *)s;
    int ok = (s < m) && (m < e) && (magic == 0xfeedfacfu);
    printf("seg_text=%s\n", ok ? "ok" : "fail");
    return ok ? 0 : 1;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "seg_text=ok");
}

#[test]
fn r2_04_segment_start_end_data() {
    let d = TestDir::new("seg_data");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
int some_global = 123;
extern char data_start __asm("segment$start$__DATA");
extern char data_end   __asm("segment$end$__DATA");
int main(void) {
    uintptr_t s = (uintptr_t)&data_start;
    uintptr_t e = (uintptr_t)&data_end;
    uintptr_t g = (uintptr_t)&some_global;
    int ok = (s <= g) && (g < e);
    printf("seg_data=%s\n", ok ? "ok" : "fail");
    return ok ? 0 : 1;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "seg_data=ok");
}

#[test]
fn r2_05_dso_handle_in_exe() {
    let d = TestDir::new("dso_exe");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
extern void *__dso_handle;
extern int __cxa_atexit(void (*func)(void *), void *arg, void *dso_handle);
static void on_exit_cb(void *arg) {
    printf("dso_exit:%s\n", (const char *)arg);
}
int main(void) {
    __cxa_atexit(on_exit_cb, (void *)"ok", &__dso_handle);
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "dso_exit:ok");
}

#[test]
fn r2_06_mh_execute_header_magic() {
    let d = TestDir::new("mh_exe");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <mach-o/ldsyms.h>
int main(void) {
    int ok = (_mh_execute_header.magic == MH_MAGIC_64)
          && (_mh_execute_header.filetype == MH_EXECUTE);
    printf("mh_exe=%s\n", ok ? "ok" : "fail");
    return ok ? 0 : 1;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "mh_exe=ok");
}

#[test]
fn r2_07_mh_dylib_header_in_dylib() {
    let d = TestDir::new("mh_dylib");
    let lib_src = d.write(
        "lib.c",
        r#"
#include <mach-o/ldsyms.h>
int check_dylib_header(void) {
    return (_mh_dylib_header.magic == MH_MAGIC_64 && _mh_dylib_header.filetype == MH_DYLIB) ? 1 : 0;
}
"#,
    );
    let main_src = d.write(
        "main.c",
        r#"
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
    int (*fn)(void) = (int (*)(void))dlsym(h, "check_dylib_header");
    if (!fn) { fprintf(stderr, "dlsym: %s\n", dlerror()); return 1; }
    printf("mh_dylib=%s\n", fn() ? "ok" : "fail");
    dlclose(h);
    return 0;
}
"#,
    );
    let lo = d.path("lib.o");
    let mo = d.path("main.o");
    let dylib = d.path("libhdr.dylib");
    let bin = d.path("app");
    compile_c(&lib_src, &lo, &["-fPIC"]);
    compile_c(&main_src, &mo, &[]);
    link_ok(
        &dylib,
        &[
            "-dylib",
            "-install_name",
            "@rpath/libhdr.dylib",
            lo.to_str().unwrap(),
        ],
    );
    link_ok(&bin, &[mo.to_str().unwrap()]);
    run_expect(&bin, &[dylib.to_str().unwrap()], "mh_dylib=ok");
}

#[test]
fn r2_08_dso_handle_in_dylib() {
    let d = TestDir::new("dso_dylib");
    let lib_src = d.write(
        "lib.c",
        r#"
#include <stdint.h>
extern void *__dso_handle;
uintptr_t get_lib_dso(void) { return (uintptr_t)&__dso_handle; }
"#,
    );
    let main_src = d.write(
        "main.c",
        r#"
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
extern void *__dso_handle;
int main(int argc, char **argv) {
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) return 1;
    uintptr_t (*fn)(void) = (uintptr_t (*)(void))dlsym(h, "get_lib_dso");
    uintptr_t lib_dso = fn();
    uintptr_t exe_dso = (uintptr_t)&__dso_handle;
    printf("dso_distinct=%s\n", (lib_dso != 0 && exe_dso != 0 && lib_dso != exe_dso) ? "ok" : "fail");
    dlclose(h);
    return 0;
}
"#,
    );
    let lo = d.path("lib.o");
    let mo = d.path("main.o");
    let dylib = d.path("libdso.dylib");
    let bin = d.path("app");
    compile_c(&lib_src, &lo, &["-fPIC"]);
    compile_c(&main_src, &mo, &[]);
    link_ok(
        &dylib,
        &[
            "-dylib",
            "-install_name",
            "@rpath/libdso.dylib",
            lo.to_str().unwrap(),
        ],
    );
    link_ok(&bin, &[mo.to_str().unwrap()]);
    run_expect(&bin, &[dylib.to_str().unwrap()], "dso_distinct=ok");
}

// ============================================================================
// 2. -dead_strip & Archive extraction (10 tests)
// ============================================================================

#[test]
fn r2_09_dead_strip_removes_unused_fn() {
    let d = TestDir::new("ds_unused");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
int dead_unreachable_fn(void) { return 999; }
int main(void) { printf("alive\n"); return 0; }
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-dead_strip", obj.to_str().unwrap()]);
    let syms = tool_stdout("nm", &[], &bin);
    assert!(
        !syms.contains("dead_unreachable_fn"),
        "dead_unreachable_fn should be stripped:\n{}",
        syms
    );
    run_expect(&bin, &[], "alive");
}

#[test]
fn r2_10_dead_strip_removes_dead_cycle() {
    let d = TestDir::new("ds_cycle");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
int cycle_b(int x);
int cycle_a(int x) { return x > 0 ? cycle_b(x - 1) : 0; }
int cycle_b(int x) { return x > 0 ? cycle_a(x - 1) : 1; }
int main(void) { printf("cycle_stripped\n"); return 0; }
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-dead_strip", obj.to_str().unwrap()]);
    let syms = tool_stdout("nm", &[], &bin);
    assert!(!syms.contains("cycle_a"), "cycle_a should be stripped");
    assert!(!syms.contains("cycle_b"), "cycle_b should be stripped");
    run_expect(&bin, &[], "cycle_stripped");
}

#[test]
fn r2_11_dead_strip_preserves_attr_used() {
    let d = TestDir::new("ds_used");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
__attribute__((used)) int kept_by_used_attr(void) { return 7; }
int main(void) { printf("ok\n"); return 0; }
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-dead_strip", obj.to_str().unwrap()]);
    let syms = tool_stdout("nm", &[], &bin);
    assert!(
        syms.contains("kept_by_used_attr"),
        "__attribute__((used)) symbol must survive -dead_strip:\n{}",
        syms
    );
    run_expect(&bin, &[], "ok");
}

#[test]
fn r2_12_dead_strip_preserves_mod_init_func() {
    let d = TestDir::new("ds_ctor");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
static int init_ran = 0;
__attribute__((constructor)) static void my_init(void) { init_ran = 42; }
int main(void) { printf("init=%d\n", init_ran); return 0; }
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-dead_strip", obj.to_str().unwrap()]);
    run_expect(&bin, &[], "init=42");
}

#[test]
fn r2_13_dead_strip_preserves_u_forced_sym() {
    let d = TestDir::new("ds_u");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
int kept_by_u_flag(void) { return 123; }
int main(void) { printf("u_ok\n"); return 0; }
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-dead_strip", "-u", "_kept_by_u_flag", obj.to_str().unwrap()]);
    let syms = tool_stdout("nm", &[], &bin);
    assert!(
        syms.contains("kept_by_u_flag"),
        "-u symbol must survive -dead_strip:\n{}",
        syms
    );
    run_expect(&bin, &[], "u_ok");
}

#[test]
fn r2_14_dead_strip_preserves_exported_symbols_list() {
    let d = TestDir::new("ds_exp");
    let src = d.write(
        "lib.c",
        r#"
int exported_root(void) { return 10; }
int dead_unexported(void) { return 20; }
"#,
    );
    let exp = d.write("exp.txt", "_exported_root\n");
    let obj = d.path("lib.o");
    let dylib = d.path("libds.dylib");
    compile_c(&src, &obj, &["-fPIC"]);
    link_ok(
        &dylib,
        &[
            "-dylib",
            "-dead_strip",
            "-install_name",
            "@rpath/libds.dylib",
            "-exported_symbols_list",
            exp.to_str().unwrap(),
            obj.to_str().unwrap(),
        ],
    );
    let syms = tool_stdout("nm", &[], &dylib);
    assert!(syms.contains("exported_root"));
    assert!(
        !syms.contains("dead_unexported"),
        "dead_unexported should be stripped"
    );
}

#[test]
fn r2_15_all_load_pulls_archive_ctor() {
    let d = TestDir::new("all_load");
    let lib_src = d.write(
        "ar_ctor.c",
        r#"
extern int g_flag;
__attribute__((constructor)) static void set_flag(void) { g_flag = 88; }
"#,
    );
    let main_src = d.write(
        "main.c",
        r#"
#include <stdio.h>
int g_flag = 0;
int main(void) { printf("all_load=%d\n", g_flag); return 0; }
"#,
    );
    let lo = d.path("ar_ctor.o");
    let mo = d.path("main.o");
    let ar = d.path("libarctor.a");
    let bin = d.path("app");
    compile_c(&lib_src, &lo, &[]);
    compile_c(&main_src, &mo, &[]);
    make_archive(&ar, &[&lo]);
    link_ok(&bin, &["-all_load", mo.to_str().unwrap(), ar.to_str().unwrap()]);
    run_expect(&bin, &[], "all_load=88");
}

#[test]
fn r2_16_force_load_pulls_specific_archive() {
    let d = TestDir::new("force_load");
    let a_src = d.write(
        "a.c",
        r#"
extern int g_sum;
__attribute__((constructor)) static void init_a(void) { g_sum += 10; }
"#,
    );
    let b_src = d.write(
        "b.c",
        r#"
extern int g_sum;
__attribute__((constructor)) static void init_b(void) { g_sum += 100; }
"#,
    );
    let main_src = d.write(
        "main.c",
        r#"
#include <stdio.h>
int g_sum = 0;
int main(void) { printf("force=%d\n", g_sum); return 0; }
"#,
    );
    let ao = d.path("a.o");
    let bo = d.path("b.o");
    let mo = d.path("main.o");
    let ara = d.path("liba.a");
    let arb = d.path("libb.a");
    let bin = d.path("app");
    compile_c(&a_src, &ao, &[]);
    compile_c(&b_src, &bo, &[]);
    compile_c(&main_src, &mo, &[]);
    make_archive(&ara, &[&ao]);
    make_archive(&arb, &[&bo]);
    link_ok(
        &bin,
        &[
            mo.to_str().unwrap(),
            "-force_load",
            ara.to_str().unwrap(),
            arb.to_str().unwrap(),
        ],
    );
    run_expect(&bin, &[], "force=10");
}

#[test]
fn r2_17_archive_skips_unreferenced_member_with_undef() {
    let d = TestDir::new("ar_skip");
    let good = d.write("good.c", "int good_fn(void) { return 5; }\n");
    let bad = d.write(
        "bad.c",
        "extern int nonexistent_sym(void); int bad_fn(void) { return nonexistent_sym(); }\n",
    );
    let main_src = d.write(
        "main.c",
        "#include <stdio.h>\nextern int good_fn(void);\nint main(void) { printf(\"skip=%d\\n\", good_fn()); return 0; }\n",
    );
    let go = d.path("good.o");
    let bo = d.path("bad.o");
    let mo = d.path("main.o");
    let ar = d.path("libmix.a");
    let bin = d.path("app");
    compile_c(&good, &go, &[]);
    compile_c(&bad, &bo, &[]);
    compile_c(&main_src, &mo, &[]);
    make_archive(&ar, &[&go, &bo]);
    link_ok(&bin, &[mo.to_str().unwrap(), ar.to_str().unwrap()]);
    run_expect(&bin, &[], "skip=5");
}

#[test]
fn r2_18_archive_transitive_three_archives() {
    let d = TestDir::new("ar_trans3");
    let c_src = d.write("c.c", "int fn_c(int x) { return x * 2; }\n");
    let b_src = d.write("b.c", "extern int fn_c(int); int fn_b(int x) { return fn_c(x) + 3; }\n");
    let a_src = d.write("a.c", "extern int fn_b(int); int fn_a(int x) { return fn_b(x) + 1; }\n");
    let m_src = d.write(
        "main.c",
        "#include <stdio.h>\nextern int fn_a(int);\nint main(void) { printf(\"trans3=%d\\n\", fn_a(10)); return 0; }\n",
    );
    let co = d.path("c.o");
    let bo = d.path("b.o");
    let ao = d.path("a.o");
    let mo = d.path("main.o");
    let arc = d.path("libc_arc.a");
    let arb = d.path("libb_arc.a");
    let ara = d.path("liba_arc.a");
    let bin = d.path("app");
    compile_c(&c_src, &co, &[]);
    compile_c(&b_src, &bo, &[]);
    compile_c(&a_src, &ao, &[]);
    compile_c(&m_src, &mo, &[]);
    make_archive(&arc, &[&co]);
    make_archive(&arb, &[&bo]);
    make_archive(&ara, &[&ao]);
    // Pass archives in reverse order too to verify fixed-point loop!
    link_ok(
        &bin,
        &[
            mo.to_str().unwrap(),
            arc.to_str().unwrap(),
            arb.to_str().unwrap(),
            ara.to_str().unwrap(),
        ],
    );
    run_expect(&bin, &[], "trans3=24");
}

// ============================================================================
// 3. LC_DYLD_CHAINED_FIXUPS & LC_DYLD_EXPORTS_TRIE stress (10 tests)
// ============================================================================

#[test]
fn r2_19_fixups_multipage_sparse_none_gap() {
    let d = TestDir::new("fx_sparse");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
static int target_val = 777;
/* Force >48KB __DATA: page 0 has ptr_first, page 1 is pure padding (NO fixups), page 2+ has ptr_last */
struct SparseData {
    int *ptr_first;
    uint8_t gap[32768];
    int *ptr_last;
};
struct SparseData sd = {
    .ptr_first = &target_val,
    .gap = { 1 },
    .ptr_last = &target_val,
};
int main(void) {
    printf("sparse=%d,%d\n", *sd.ptr_first, *sd.ptr_last);
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "sparse=777,777");
}

#[test]
fn r2_20_fixups_mixed_rebase_and_bind_same_page() {
    let d = TestDir::new("fx_mix");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdlib.h>
static int local_x = 12;
typedef int (*puts_t)(const char *);
void *ptrs[4] = { &local_x, (void *)puts, (void *)malloc, &local_x };
int main(void) {
    int v = *(int *)ptrs[0] + *(int *)ptrs[3];
    puts_t p = (puts_t)ptrs[1];
    if (v == 24 && ptrs[2] != NULL) p("mix_ok");
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "mix_ok");
}

#[test]
fn r2_21_fixups_weak_bind_same_page() {
    let d = TestDir::new("fx_weak");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
extern int absent_opt_fn(void) __attribute__((weak_import));
static int local_v = 55;
void *table[3] = { &local_v, (void *)absent_opt_fn, (void *)printf };
int main(void) {
    printf("weak_page=%d,%s,%s\n",
           *(int *)table[0],
           table[1] == NULL ? "null" : "nonnull",
           table[2] != NULL ? "ok" : "fail");
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-U", "_absent_opt_fn"]);
    run_expect(&bin, &[], "weak_page=55,null,ok");
}

#[test]
fn r2_22_fixups_positive_addend_in_data() {
    let d = TestDir::new("fx_posadd");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
int g_arr[10] = { 0, 10, 20, 30, 40, 50, 60, 70, 80, 90 };
int *p_five = &g_arr[5];
int main(void) {
    printf("posadd=%d\n", *p_five);
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "posadd=50");
}

#[test]
fn r2_23_fixups_negative_addend_in_data() {
    let d = TestDir::new("fx_negadd");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
struct Pair { int before; int target; };
struct Pair g_pair = { 444, 555 };
int *p_before = &g_pair.target - 1;
int main(void) {
    printf("negadd=%d\n", *p_before);
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "negadd=444");
}

#[test]
fn r2_24_fixups_fnptr_table_data_const() {
    let d = TestDir::new("fx_dc");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
static int f1(int x) { return x + 1; }
static int f2(int x) { return x * 2; }
typedef int (*op_t)(int);
static const op_t const_ops[2] = { f1, f2 };
int main(void) {
    printf("dc=%d,%d\n", const_ops[0](10), const_ops[1](10));
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &["-O2"]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "dc=11,20");
}

#[test]
fn r2_25_fixups_fnptr_table_writable_data() {
    let d = TestDir::new("fx_dw");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
static int f1(int x) { return x + 5; }
static int f2(int x) { return x * 3; }
typedef int (*op_t)(int);
op_t rw_ops[2] = { f1, f2 };
int main(void) {
    op_t tmp = rw_ops[0];
    rw_ops[0] = rw_ops[1];
    rw_ops[1] = tmp;
    printf("dw=%d,%d\n", rw_ops[0](4), rw_ops[1](4));
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "dw=12,9");
}

#[test]
fn r2_26_exports_trie_deep_shared_prefixes() {
    let d = TestDir::new("trie_pfx");
    let lib_src = d.write(
        "lib.c",
        r#"
int p(void) { return 1; }
int pa(void) { return 2; }
int pab(void) { return 3; }
int pac(void) { return 4; }
int pb(void) { return 5; }
int pba(void) { return 6; }
int pbaa(void) { return 7; }
int z(void) { return 8; }
"#,
    );
    let main_src = d.write(
        "main.c",
        r#"
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) { fprintf(stderr, "%s\n", dlerror()); return 1; }
    const char *names[] = { "p", "pa", "pab", "pac", "pb", "pba", "pbaa", "z" };
    int sum = 0;
    for (int i = 0; i < 8; i++) {
        int (*fn)(void) = (int (*)(void))dlsym(h, names[i]);
        if (!fn) { fprintf(stderr, "missing %s\n", names[i]); return 1; }
        sum += fn();
    }
    printf("trie_pfx=%d\n", sum);
    dlclose(h);
    return 0;
}
"#,
    );
    let lo = d.path("lib.o");
    let mo = d.path("main.o");
    let dylib = d.path("libpfx.dylib");
    let bin = d.path("app");
    compile_c(&lib_src, &lo, &["-fPIC"]);
    compile_c(&main_src, &mo, &[]);
    link_ok(
        &dylib,
        &["-dylib", "-install_name", "@rpath/libpfx.dylib", lo.to_str().unwrap()],
    );
    link_ok(&bin, &[mo.to_str().unwrap()]);
    run_expect(&bin, &[dylib.to_str().unwrap()], "trie_pfx=36");
}

#[test]
fn r2_27_exports_trie_single_symbol() {
    let d = TestDir::new("trie_1");
    let lib_src = d.write("lib.c", "int only_one(void) { return 42; }\n");
    let main_src = d.write(
        "main.c",
        r#"
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    void *h = dlopen(argv[1], RTLD_NOW);
    int (*fn)(void) = (int (*)(void))dlsym(h, "only_one");
    printf("one=%d\n", fn ? fn() : -1);
    dlclose(h);
    return 0;
}
"#,
    );
    let lo = d.path("lib.o");
    let mo = d.path("main.o");
    let dylib = d.path("libone.dylib");
    let bin = d.path("app");
    compile_c(&lib_src, &lo, &["-fPIC"]);
    compile_c(&main_src, &mo, &[]);
    link_ok(
        &dylib,
        &["-dylib", "-install_name", "@rpath/libone.dylib", lo.to_str().unwrap()],
    );
    link_ok(&bin, &[mo.to_str().unwrap()]);
    run_expect(&bin, &[dylib.to_str().unwrap()], "one=42");
}

#[test]
fn r2_28_exports_trie_many_symbols_200() {
    let d = TestDir::new("trie_200");
    let mut lib_code = String::new();
    for i in 0..200 {
        lib_code.push_str(&format!("int sym_{:03}(void) {{ return {}; }}\n", i, i + 1));
    }
    let lib_src = d.write("lib.c", &lib_code);
    let main_src = d.write(
        "main.c",
        r#"
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) return 1;
    int (*f0)(void) = (int (*)(void))dlsym(h, "sym_000");
    int (*f99)(void) = (int (*)(void))dlsym(h, "sym_099");
    int (*f199)(void) = (int (*)(void))dlsym(h, "sym_199");
    printf("trie200=%d,%d,%d\n", f0(), f99(), f199());
    dlclose(h);
    return 0;
}
"#,
    );
    let lo = d.path("lib.o");
    let mo = d.path("main.o");
    let dylib = d.path("lib200.dylib");
    let bin = d.path("app");
    compile_c(&lib_src, &lo, &["-fPIC"]);
    compile_c(&main_src, &mo, &[]);
    link_ok(
        &dylib,
        &["-dylib", "-install_name", "@rpath/lib200.dylib", lo.to_str().unwrap()],
    );
    link_ok(&bin, &[mo.to_str().unwrap()]);
    run_expect(&bin, &[dylib.to_str().unwrap()], "trie200=1,100,200");
}

// ============================================================================
// 4. Dylibs, Versioning, Flags & CodeSign/Determinism (12 tests)
// ============================================================================

#[test]
fn r2_29_dylib_current_and_compat_version() {
    let d = TestDir::new("dylib_ver");
    let src = d.write("lib.c", "int ver_fn(void) { return 1; }\n");
    let obj = d.path("lib.o");
    let dylib = d.path("libver.dylib");
    compile_c(&src, &obj, &["-fPIC"]);
    link_ok(
        &dylib,
        &[
            "-dylib",
            "-install_name",
            "@rpath/libver.dylib",
            "-current_version",
            "3.2.1",
            "-compatibility_version",
            "2.0.0",
            obj.to_str().unwrap(),
        ],
    );
    let ol = tool_stdout("otool", &["-L"], &dylib);
    assert!(
        ol.contains("compatibility version 2.0.0") && ol.contains("current version 3.2.1"),
        "unexpected otool -L output:\n{}",
        ol
    );
}

#[test]
fn r2_30_multiple_rpaths() {
    let d = TestDir::new("multi_rpath");
    let lib_src = d.write("lib.c", "int rpath_fn(void) { return 64; }\n");
    let main_src = d.write(
        "main.c",
        "#include <stdio.h>\nextern int rpath_fn(void);\nint main(void) { printf(\"rpath=%d\\n\", rpath_fn()); return 0; }\n",
    );
    let lo = d.path("lib.o");
    let mo = d.path("main.o");
    let sub2 = d.path("sub2");
    fs::create_dir_all(&sub2).unwrap();
    let dylib = sub2.join("librp.dylib");
    let bin = d.path("app");
    compile_c(&lib_src, &lo, &["-fPIC"]);
    compile_c(&main_src, &mo, &[]);
    link_ok(
        &dylib,
        &["-dylib", "-install_name", "@rpath/librp.dylib", lo.to_str().unwrap()],
    );
    link_ok(
        &bin,
        &[
            mo.to_str().unwrap(),
            "-L",
            sub2.to_str().unwrap(),
            "-lrp",
            "-rpath",
            "@executable_path/sub1",
            "-rpath",
            "@executable_path/sub2",
        ],
    );
    run_expect(&bin, &[], "rpath=64");
}

#[test]
fn r2_31_reexport_library() {
    let d = TestDir::new("reexport");
    let inner_src = d.write("inner.c", "int inner_fn(int x) { return x + 100; }\n");
    let umb_src = d.write("umb.c", "int umb_fn(void) { return 1; }\n");
    let main_src = d.write(
        "main.c",
        "#include <stdio.h>\nextern int inner_fn(int);\nint main(void) { printf(\"reexp=%d\\n\", inner_fn(23)); return 0; }\n",
    );
    let io = d.path("inner.o");
    let uo = d.path("umb.o");
    let mo = d.path("main.o");
    let inner_dl = d.path("libinner.dylib");
    let umb_dl = d.path("libumb.dylib");
    let bin = d.path("app");
    compile_c(&inner_src, &io, &["-fPIC"]);
    compile_c(&umb_src, &uo, &["-fPIC"]);
    compile_c(&main_src, &mo, &[]);
    link_ok(
        &inner_dl,
        &["-dylib", "-install_name", "@rpath/libinner.dylib", io.to_str().unwrap()],
    );
    link_ok(
        &umb_dl,
        &[
            "-dylib",
            "-install_name",
            "@rpath/libumb.dylib",
            "-reexport_library",
            inner_dl.to_str().unwrap(),
            uo.to_str().unwrap(),
        ],
    );
    link_ok(
        &bin,
        &[
            mo.to_str().unwrap(),
            "-L",
            d.0.to_str().unwrap(),
            "-lumb",
            "-rpath",
            "@executable_path",
        ],
    );
    run_expect(&bin, &[], "reexp=123");
}

#[test]
fn r2_32_weak_library_missing_at_runtime() {
    let d = TestDir::new("weak_lib");
    let opt_src = d.write("opt.c", "int opt_lib_fn(void) { return 55; }\n");
    let main_src = d.write(
        "main.c",
        r#"
#include <stdio.h>
extern int opt_lib_fn(void) __attribute__((weak_import));
int main(void) {
    printf("weak_lib=%s\n", opt_lib_fn == NULL ? "missing_ok" : "present");
    return 0;
}
"#,
    );
    let oo = d.path("opt.o");
    let mo = d.path("main.o");
    let opt_dl = d.path("libopt.dylib");
    let bin = d.path("app");
    compile_c(&opt_src, &oo, &["-fPIC"]);
    compile_c(&main_src, &mo, &[]);
    link_ok(
        &opt_dl,
        &["-dylib", "-install_name", "@rpath/libopt.dylib", oo.to_str().unwrap()],
    );
    link_ok(
        &bin,
        &[
            mo.to_str().unwrap(),
            "-weak_library",
            opt_dl.to_str().unwrap(),
            "-rpath",
            "@executable_path",
        ],
    );
    // Delete optional dylib before running!
    fs::remove_file(&opt_dl).unwrap();
    run_expect(&bin, &[], "weak_lib=missing_ok");
}

#[test]
fn r2_33_flat_namespace_flag() {
    let d = TestDir::new("flat_ns");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void) { printf(\"flat=ok\\n\"); return 0; }\n",
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-flat_namespace", obj.to_str().unwrap()]);
    let hv = tool_stdout("otool", &["-hv"], &bin);
    assert!(
        !hv.contains("TWOLEVEL"),
        "-flat_namespace should omit TWOLEVEL:\n{}",
        hv
    );
    run_expect(&bin, &[], "flat=ok");
}

#[test]
fn r2_34_dlsym_rtld_default_on_exe_symbol() {
    let d = TestDir::new("rtld_def");
    let src = d.write(
        "main.c",
        r#"
#include <dlfcn.h>
#include <stdio.h>
int exported_self_fn(void) { return 314; }
int main(void) {
    int (*fn)(void) = (int (*)(void))dlsym(RTLD_DEFAULT, "exported_self_fn");
    printf("self=%d\n", fn ? fn() : -1);
    return fn ? 0 : 1;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-export_dynamic", obj.to_str().unwrap()]);
    run_expect(&bin, &[], "self=314");
}

#[test]
fn r2_35_no_adhoc_codesign_omits_lc() {
    let d = TestDir::new("no_cs");
    let src = d.write("main.c", "int main(void) { return 0; }\n");
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok_opts(&bin, &["-no_adhoc_codesign", obj.to_str().unwrap()], false);
    let ol = tool_stdout("otool", &["-l"], &bin);
    assert!(
        !ol.contains("LC_CODE_SIGNATURE"),
        "-no_adhoc_codesign must omit LC_CODE_SIGNATURE"
    );
}

#[test]
fn r2_36_no_uuid_omits_lc() {
    let d = TestDir::new("no_uuid");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void) { printf(\"nouuid=ok\\n\"); return 0; }\n",
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-no_uuid", obj.to_str().unwrap()]);
    let ol = tool_stdout("otool", &["-l"], &bin);
    assert!(!ol.contains("LC_UUID"), "-no_uuid must omit LC_UUID");
    run_expect(&bin, &[], "nouuid=ok");
}

#[test]
fn r2_37_headerpad_0x400() {
    let d = TestDir::new("hdrpad");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void) { printf(\"hdrpad=ok\\n\"); return 0; }\n",
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-headerpad", "0x400", obj.to_str().unwrap()]);
    run_expect(&bin, &[], "hdrpad=ok");
}

#[test]
fn r2_38_deterministic_byte_for_byte_output() {
    let d = TestDir::new("determ");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void) { printf(\"det\\n\"); return 0; }\n",
    );
    let obj = d.path("main.o");
    let bin1 = d.path("app1");
    let bin2 = d.path("app2");
    compile_c(&src, &obj, &[]);
    link_ok(&bin1, &[obj.to_str().unwrap()]);
    link_ok(&bin2, &[obj.to_str().unwrap()]);
    // Note: CodeDirectory identifier uses output basename, so link to same basename in two subdirs!
    let d1 = d.path("sub1");
    let d2 = d.path("sub2");
    fs::create_dir_all(&d1).unwrap();
    fs::create_dir_all(&d2).unwrap();
    let b1 = d1.join("same_name");
    let b2 = d2.join("same_name");
    link_ok(&b1, &[obj.to_str().unwrap()]);
    link_ok(&b2, &[obj.to_str().unwrap()]);
    assert_eq!(
        fs::read(&b1).unwrap(),
        fs::read(&b2).unwrap(),
        "two identical links must produce byte-for-byte identical output"
    );
}

#[test]
fn r2_39_inplace_overwrite_executed_signed_binary() {
    let d = TestDir::new("overwrite");
    let s1 = d.write("v1.c", "#include <stdio.h>\nint main(void) { printf(\"v1\\n\"); return 0; }\n");
    let s2 = d.write("v2.c", "#include <stdio.h>\nint main(void) { printf(\"v2\\n\"); return 0; }\n");
    let o1 = d.path("v1.o");
    let o2 = d.path("v2.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap()]);
    run_expect(&bin, &[], "v1");
    // Re-link directly over the already-executed signed binary!
    link_ok(&bin, &[o2.to_str().unwrap()]);
    run_expect(&bin, &[], "v2");
}

#[test]
fn r2_40_codesign_exact_4kb_and_multipage() {
    let d = TestDir::new("cs_multi");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
const unsigned char big_const[20480] = { [0] = 7, [20479] = 9 };
int main(void) {
    printf("cs=%u,%u\n", big_const[0], big_const[20479]);
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    let cs = Command::new("codesign")
        .args(["--verify", "--strict", "--verbose=4"])
        .arg(&bin)
        .output()
        .unwrap();
    assert!(
        cs.status.success(),
        "codesign --verbose=4 failed:\n{}",
        String::from_utf8_lossy(&cs.stderr)
    );
    run_expect(&bin, &[], "cs=7,9");
}

// ============================================================================
// 5. Special Mach-O sections & TLS (10 tests)
// ============================================================================

#[test]
fn r2_41_custom_segment_and_section() {
    let d = TestDir::new("myseg");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
__attribute__((section("__MYSEG,__mydata")))
int custom_seg_var = 1337;
int main(void) {
    custom_seg_var += 1;
    printf("myseg=%d\n", custom_seg_var);
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    let ol = tool_stdout("otool", &["-l"], &bin);
    assert!(ol.contains("segname __MYSEG"), "missing __MYSEG in otool -l");
    run_expect(&bin, &[], "myseg=1338");
}

#[test]
fn r2_42_literal4_literal8_literal16_simd() {
    let d = TestDir::new("simd_lit");
    let src = d.write(
        "main.c",
        r#"
#include <arm_neon.h>
#include <stdio.h>
__attribute__((noinline))
int compute_simd(void) {
    float f = 1.5f;
    double dbl = 2.5;
    int32x4_t v = { 10, 20, 30, 40 };
    int32x4_t w = { 1, 2, 3, 4 };
    int32x4_t r = vaddq_s32(v, w);
    int sum = vgetq_lane_s32(r, 0) + vgetq_lane_s32(r, 1)
            + vgetq_lane_s32(r, 2) + vgetq_lane_s32(r, 3);
    return sum + (int)(f + dbl);
}
int main(void) {
    printf("simd=%d\n", compute_simd());
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &["-O2"]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "simd=114");
}

#[test]
fn r2_43_large_bss_over_64kb_zeroed() {
    let d = TestDir::new("big_bss");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
static uint8_t huge_bss[81920];
int main(void) {
    uint64_t nonzero = 0;
    for (size_t i = 0; i < sizeof(huge_bss); ++i) nonzero += huge_bss[i];
    huge_bss[81919] = 42;
    printf("bss=%llu,%u\n", (unsigned long long)nonzero, huge_bss[81919]);
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "bss=0,42");
}

#[test]
fn r2_44_common_across_three_objs() {
    let d = TestDir::new("com3");
    let s1 = d.write("a.c", "int g_tri; void add_a(void) { g_tri += 10; }\n");
    let s2 = d.write("b.c", "int g_tri; void add_b(void) { g_tri += 20; }\n");
    let s3 = d.write(
        "main.c",
        "#include <stdio.h>\nint g_tri;\nextern void add_a(void);\nextern void add_b(void);\nint main(void) { add_a(); add_b(); g_tri += 3; printf(\"tri=%d\\n\", g_tri); return 0; }\n",
    );
    let o1 = d.path("a.o");
    let o2 = d.path("b.o");
    let o3 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &["-fcommon"]);
    compile_c(&s2, &o2, &["-fcommon"]);
    compile_c(&s3, &o3, &["-fcommon"]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap(), o3.to_str().unwrap()]);
    run_expect(&bin, &[], "tri=33");
}

#[test]
fn r2_45_tls_init_and_zero_two_threads() {
    let d = TestDir::new("tls2");
    let src = d.write(
        "main.c",
        r#"
#include <pthread.h>
#include <stdio.h>
_Thread_local int tl_a = 100;
_Thread_local int tl_b = 0;
static void *run_t(void *arg) {
    long id = (long)arg;
    tl_a += (int)id;
    tl_b += (int)(id * 10);
    return (void *)(long)(tl_a * 1000 + tl_b);
}
int main(void) {
    pthread_t t1, t2;
    void *r1 = NULL, *r2 = NULL;
    pthread_create(&t1, NULL, run_t, (void *)1);
    pthread_create(&t2, NULL, run_t, (void *)2);
    pthread_join(t1, &r1);
    pthread_join(t2, &r2);
    printf("tls2=%d,%d,%ld,%ld\n", tl_a, tl_b, (long)r1, (long)r2);
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "tls2=100,0,101010,102020");
}

#[test]
fn r2_46_mod_init_and_term_multiple_priorities() {
    let d = TestDir::new("init_term");
    let s1 = d.write(
        "a.c",
        r#"
extern int g_init_bits;
__attribute__((constructor)) static void c_a(void) { g_init_bits |= 1; }
"#,
    );
    let s2 = d.write(
        "main.c",
        r#"
#include <stdio.h>
int g_init_bits = 0;
__attribute__((constructor)) static void c_m(void) { g_init_bits |= 2; }
__attribute__((destructor)) static void d_m(void) { printf("term=ok\n"); }
int main(void) { printf("init=%d\n", g_init_bits); return 0; }
"#,
    );
    let o1 = d.path("a.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, &[], "init=3\nterm=ok");
}

#[test]
fn r2_47_cstring_literals_null_terminated() {
    let d = TestDir::new("cstr");
    let s1 = d.write(
        "a.c",
        r#"
const char *s_empty(void) { return ""; }
const char *s_hello(void) { return "hello"; }
"#,
    );
    let s2 = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <string.h>
extern const char *s_empty(void);
extern const char *s_hello(void);
int main(void) {
    printf("cstr=%zu,%zu,%s\n", strlen(s_empty()), strlen(s_hello()), s_hello());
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
    run_expect(&bin, &[], "cstr=0,5,hello");
}

#[test]
fn r2_48_empty_object_file() {
    let d = TestDir::new("empty_o");
    let empty_c = d.write("empty.c", "/* intentionally empty */\n");
    let main_c = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void) { printf(\"empty_o=ok\\n\"); return 0; }\n",
    );
    let eo = d.path("empty.o");
    let mo = d.path("main.o");
    let bin = d.path("app");
    compile_c(&empty_c, &eo, &[]);
    compile_c(&main_c, &mo, &[]);
    link_ok(&bin, &[eo.to_str().unwrap(), mo.to_str().unwrap()]);
    run_expect(&bin, &[], "empty_o=ok");
}

#[test]
fn r2_49_empty_archive_file() {
    let d = TestDir::new("empty_a");
    let ar = d.write("libempty.a", "!<arch>\n");
    let main_c = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void) { printf(\"empty_a=ok\\n\"); return 0; }\n",
    );
    let mo = d.path("main.o");
    let bin = d.path("app");
    compile_c(&main_c, &mo, &[]);
    link_ok(&bin, &[mo.to_str().unwrap(), ar.to_str().unwrap()]);
    run_expect(&bin, &[], "empty_a=ok");
}

#[test]
fn r2_50_duplicate_archive_on_cli() {
    let d = TestDir::new("dup_a");
    let lib_c = d.write("lib.c", "int dup_ar_fn(void) { return 77; }\n");
    let main_c = d.write(
        "main.c",
        "#include <stdio.h>\nextern int dup_ar_fn(void);\nint main(void) { printf(\"dupar=%d\\n\", dup_ar_fn()); return 0; }\n",
    );
    let lo = d.path("lib.o");
    let mo = d.path("main.o");
    let ar = d.path("libdup.a");
    let bin = d.path("app");
    compile_c(&lib_c, &lo, &[]);
    compile_c(&main_c, &mo, &[]);
    make_archive(&ar, &[&lo]);
    link_ok(
        &bin,
        &[mo.to_str().unwrap(), ar.to_str().unwrap(), ar.to_str().unwrap()],
    );
    run_expect(&bin, &[], "dupar=77");
}
