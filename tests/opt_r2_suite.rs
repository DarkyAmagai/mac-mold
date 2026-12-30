//! Deep Optimization Round B Test Suite (EXACTLY 65 tests):
//! - 50 normal C/Mach-O/ABI/linker tests (`opt_r2_norm_01`..`opt_r2_norm_50`)
//! - 10 pure Rust tests (`opt_r2_rust_01`..`opt_r2_rust_10`)
//! -  5 Rust external modules / multi-crate workspace tests (`opt_r2_ext_01`..`opt_r2_ext_05`)

use std::fs;
use std::os::unix::fs::symlink;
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
            .expect("xcrun failed");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    })
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mac_mold_opt_r2_{}_{}_{}",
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

fn make_archive(ar_path: &Path, objs: &[&Path]) {
    let mut cmd = Command::new("ar");
    cmd.arg("rcs").arg(ar_path);
    for o in objs {
        cmd.arg(o);
    }
    let out = cmd.output().expect("ar failed");
    assert!(out.status.success(), "ar rcs failed");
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
    cmd.output().expect("mac-mold spawn failed")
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

fn rustc_link_ok(d: &TestDir, src: &Path, out_bin: &Path, extra: &[&str]) {
    let linker = d.safe_linker();
    let mut cmd = Command::new("rustc");
    cmd.env("MAC_MOLD_THREADS", "2");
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

fn c_single_run(tag: &str, code: &str, cflags: &[&str], expected: &str) {
    let d = TestDir::new(tag);
    let src = d.write("main.c", code);
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, cflags);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], expected);
}

fn rust_single_run(tag: &str, code: &str, extra: &[&str], expected: &str) {
    let d = TestDir::new(tag);
    let src = d.write("main.rs", code);
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, extra);
    run_expect(&bin, &[], expected);
}

// ============================================================================
// PART 1: 50 Normal C/Mach-O/ABI/Linker Tests (opt_r2_norm_01..50)
// ============================================================================

#[test]
fn opt_r2_norm_01_dlopen_rtld_local_vs_global() {
    let d = TestDir::new("b01");
    let ls = d.write("lib.c", "int dyn_val(void) { return 77; }\n");
    let ms = d.write(
        "m.c",
        r#"
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    void *h1 = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    int has_def_local = dlsym(RTLD_DEFAULT, "dyn_val") != NULL;
    void *h2 = dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL);
    int (*fn)(void) = (int(*)(void))dlsym(RTLD_DEFAULT, "dyn_val");
    printf("b01=%d,%d\n", has_def_local, fn ? fn() : -1);
    dlclose(h2); dlclose(h1); return 0;
}
"#,
    );
    let (lo, mo, dl, bin) = (d.path("l.o"), d.path("m.o"), d.path("liblg.dylib"), d.path("app"));
    compile_c(&ls, &lo, &["-fPIC"]);
    compile_c(&ms, &mo, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/liblg.dylib", lo.to_str().unwrap()]);
    link_ok(&bin, &[mo.to_str().unwrap()]);
    run_expect(&bin, &[dl.to_str().unwrap()], "b01=0,77");
}

#[test]
fn opt_r2_norm_02_dlsym_rtld_next_interposition() {
    c_single_run(
        "b02",
        r#"
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
    void *p = dlsym(RTLD_NEXT, "strlen");
    printf("b02=%d\n", p != NULL ? 1 : 0);
    return 0;
}
"#,
        &[],
        "b02=1",
    );
}

#[test]
fn opt_r2_norm_03_weak_def_overridden_by_archive() {
    let d = TestDir::new("b03");
    let asrc = d.write("ar.c", "int strong_from_ar(void) { return 88; }\nint ar_anchor(void) { return 1; }\n");
    let msrc = d.write("m.c", "#include <stdio.h>\n__attribute__((weak)) int strong_from_ar(void) { return 11; }\nextern int ar_anchor(void);\nint main(void){ printf(\"b03=%d,%d\\n\", strong_from_ar(), ar_anchor()); return 0; }\n");
    let (ao, mo, ar, bin) = (d.path("a.o"), d.path("m.o"), d.path("libw.a"), d.path("app"));
    compile_c(&asrc, &ao, &[]);
    compile_c(&msrc, &mo, &[]);
    make_archive(&ar, &[&ao]);
    link_ok(&bin, &[mo.to_str().unwrap(), ar.to_str().unwrap()]);
    run_expect(&bin, &[], "b03=88,1");
}

#[test]
fn opt_r2_norm_04_weak_def_overridden_by_dylib() {
    let d = TestDir::new("b04");
    let ls = d.write("lib.c", "int shared_sym(void) { return 55; }\n");
    let ms = d.write("m.c", "#include <stdio.h>\n__attribute__((weak)) int shared_sym(void) { return 11; }\nint main(void){ printf(\"b04=%d\\n\", shared_sym()); return 0; }\n");
    let (lo, mo, dl, bin) = (d.path("l.o"), d.path("m.o"), d.path("libwd.dylib"), d.path("app"));
    compile_c(&ls, &lo, &["-fPIC"]);
    compile_c(&ms, &mo, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libwd.dylib", lo.to_str().unwrap()]);
    link_ok(&bin, &[mo.to_str().unwrap(), "-L", d.0.to_str().unwrap(), "-lwd", "-rpath", "@executable_path"]);
    // Local weak def takes precedence over dylib in ld64 two-level namespace!
    run_expect(&bin, &[], "b04=11");
}

#[test]
fn opt_r2_norm_05_circular_archive_resolution() {
    let d = TestDir::new("b05");
    let sa = d.write("a.c", "extern int fn_b(int); int fn_a(int n) { return n <= 0 ? 1 : fn_b(n-1) + 2; }\n");
    let sb = d.write("b.c", "extern int fn_a(int); int fn_b(int n) { return n <= 0 ? 3 : fn_a(n-1) + 4; }\n");
    let sm = d.write("m.c", "#include <stdio.h>\nextern int fn_a(int);\nint main(void){ printf(\"b05=%d\\n\", fn_a(4)); return 0; }\n");
    let (oa, ob, om, ara, arb, bin) = (d.path("a.o"), d.path("b.o"), d.path("m.o"), d.path("liba.a"), d.path("libb.a"), d.path("app"));
    compile_c(&sa, &oa, &[]);
    compile_c(&sb, &ob, &[]);
    compile_c(&sm, &om, &[]);
    make_archive(&ara, &[&oa]);
    make_archive(&arb, &[&ob]);
    link_ok(&bin, &[om.to_str().unwrap(), ara.to_str().unwrap(), arb.to_str().unwrap()]);
    run_expect(&bin, &[], "b05=13");
}

#[test]
fn opt_r2_norm_06_multi_file_tls_and_atomic() {
    let d = TestDir::new("b06");
    let s1 = d.write("t.c", "#include <stdatomic.h>\n_Thread_local int tl_x = 10;\n_Atomic int g_at = 0;\nvoid bump(int k){ tl_x += k; atomic_fetch_add(&g_at, tl_x); }\n");
    let s2 = d.write("m.c", "#include <stdatomic.h>\n#include <stdio.h>\nextern _Atomic int g_at;\nextern void bump(int);\nint main(void){ bump(5); bump(3); printf(\"b06=%d\\n\", atomic_load(&g_at)); return 0; }\n");
    let (o1, o2, bin) = (d.path("t.o"), d.path("m.o"), d.path("app"));
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, &[], "b06=33");
}

#[test]
fn opt_r2_norm_07_builtin_return_and_frame_address() {
    c_single_run(
        "b07",
        "#include <stdio.h>\n__attribute__((noinline)) static int check(void){ return (__builtin_return_address(0) != NULL && __builtin_frame_address(0) != NULL) ? 1 : 0; }\nint main(void){ printf(\"b07=%d\\n\", check()); return 0; }\n",
        &[],
        "b07=1",
    );
}

#[test]
fn opt_r2_norm_08_nested_switches_two_objs() {
    let d = TestDir::new("b08");
    let s1 = d.write("sw1.c", "int sw1(int x){ switch(x){ case 0:return 1; case 1:return 2; case 2:return 3; case 3:return 4; case 4:return 5; default:return 0; } }\n");
    let s2 = d.write("m.c", "#include <stdio.h>\nextern int sw1(int);\nint sw2(int x){ switch(x){ case 0:return sw1(0)*10; case 1:return sw1(1)*10; case 2:return sw1(2)*10; case 3:return sw1(3)*10; case 4:return sw1(4)*10; default:return 0; } }\nint main(void){ int s=0; for(int i=0;i<5;i++) s+=sw2(i); printf(\"b08=%d\\n\", s); return 0; }\n");
    let (o1, o2, bin) = (d.path("sw1.o"), d.path("m.o"), d.path("app"));
    compile_c(&s1, &o1, &["-O2"]);
    compile_c(&s2, &o2, &["-O2"]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, &[], "b08=150");
}

#[test]
fn opt_r2_norm_09_neon_float32x4_intrinsics() {
    c_single_run(
        "b09",
        "#include <arm_neon.h>\n#include <stdio.h>\nint main(void){ float32x4_t a={1,2,3,4}, b={5,6,7,8}; float32x4_t c=vaddq_f32(a,b); float s=vgetq_lane_f32(c,0)+vgetq_lane_f32(c,1)+vgetq_lane_f32(c,2)+vgetq_lane_f32(c,3); printf(\"b09=%.0f\\n\", s); return 0; }\n",
        &["-O2"],
        "b09=36",
    );
}

#[test]
fn opt_r2_norm_10_neon_int16x8_aligned_global() {
    c_single_run(
        "b10",
        "#include <arm_neon.h>\n#include <stdint.h>\n#include <stdio.h>\nint16_t g_vec[8] __attribute__((aligned(16))) = {1,2,3,4,5,6,7,8};\nint main(void){ int16x8_t v=vld1q_s16(g_vec); int16x8_t w=vaddq_s16(v,v); printf(\"b10=%d,%d\\n\", (int)vgetq_lane_s16(w,0), (int)vgetq_lane_s16(w,7)); return 0; }\n",
        &["-O2"],
        "b10=2,16",
    );
}

#[test]
fn opt_r2_norm_11_common_mixed_with_initialized_data() {
    let d = TestDir::new("b11");
    let s1 = d.write("a.c", "int com_a; int init_a = 10;\n");
    let s2 = d.write("m.c", "#include <stdio.h>\nint com_a; extern int init_a;\nint main(void){ com_a = 32; printf(\"b11=%d\\n\", com_a + init_a); return 0; }\n");
    let (o1, o2, bin) = (d.path("a.o"), d.path("m.o"), d.path("app"));
    compile_c(&s1, &o1, &["-fcommon"]);
    compile_c(&s2, &o2, &["-fcommon"]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, &[], "b11=42");
}

#[test]
fn opt_r2_norm_12_wl_dead_strip_with_wl_u() {
    let d = TestDir::new("b12");
    let src = d.write("m.c", "#include <stdio.h>\nint kept_u(void){ return 1; }\nint main(void){ printf(\"b12=ok\\n\"); return 0; }\n");
    let (obj, bin) = (d.path("m.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-Wl,-dead_strip", "-Wl,-u,_kept_u", obj.to_str().unwrap()]);
    let nm = Command::new("nm").arg(&bin).output().unwrap();
    assert!(String::from_utf8_lossy(&nm.stdout).contains("kept_u"));
    run_expect(&bin, &[], "b12=ok");
}

#[test]
fn opt_r2_norm_13_wl_no_dead_strip_inits_and_terms() {
    let d = TestDir::new("b13");
    let src = d.write("m.c", "#include <stdio.h>\nstatic int x=0;\n__attribute__((constructor)) static void c(void){ x=7; }\nint main(void){ printf(\"b13=%d\\n\", x); return 0; }\n");
    let (obj, bin) = (d.path("m.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-Wl,-dead_strip,-no_dead_strip_inits_and_terms", obj.to_str().unwrap()]);
    run_expect(&bin, &[], "b13=7");
}

#[test]
fn opt_r2_norm_14_wl_all_load_vs_force_load() {
    let d = TestDir::new("b14");
    let s1 = d.write("a.c", "extern int g; __attribute__((constructor)) static void ca(void){ g+=3; }\n");
    let sm = d.write("m.c", "#include <stdio.h>\nint g=0;\nint main(void){ printf(\"b14=%d\\n\", g); return 0; }\n");
    let (o1, om, ar, bin) = (d.path("a.o"), d.path("m.o"), d.path("liba.a"), d.path("app"));
    compile_c(&s1, &o1, &[]);
    compile_c(&sm, &om, &[]);
    make_archive(&ar, &[&o1]);
    link_ok(&bin, &["-Wl,-force_load", ar.to_str().unwrap(), om.to_str().unwrap()]);
    run_expect(&bin, &[], "b14=3");
}

#[test]
fn opt_r2_norm_15_install_name_loader_path_subdir() {
    let d = TestDir::new("b15");
    let ls = d.write("l.c", "int lp_val(void){ return 66; }\n");
    let ms = d.write("m.c", "#include <stdio.h>\nextern int lp_val(void);\nint main(void){ printf(\"b15=%d\\n\", lp_val()); return 0; }\n");
    let (lo, mo) = (d.path("l.o"), d.path("m.o"));
    let dl = d.path("liblp.dylib");
    let bin = d.path("app");
    compile_c(&ls, &lo, &["-fPIC"]);
    compile_c(&ms, &mo, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@loader_path/liblp.dylib", lo.to_str().unwrap()]);
    link_ok(&bin, &[mo.to_str().unwrap(), dl.to_str().unwrap()]);
    run_expect(&bin, &[], "b15=66");
}

#[test]
fn opt_r2_norm_16_rpath_executable_path_dotdot_lib() {
    let d = TestDir::new("b16");
    let libdir = d.path("lib");
    let bindir = d.path("bin");
    fs::create_dir_all(&libdir).unwrap();
    fs::create_dir_all(&bindir).unwrap();
    let ls = d.write("l.c", "int sub_fn(void){ return 84; }\n");
    let ms = d.write("m.c", "#include <stdio.h>\nextern int sub_fn(void);\nint main(void){ printf(\"b16=%d\\n\", sub_fn()); return 0; }\n");
    let (lo, mo) = (d.path("l.o"), d.path("m.o"));
    let dl = libdir.join("libsub.dylib");
    let bin = bindir.join("app");
    compile_c(&ls, &lo, &["-fPIC"]);
    compile_c(&ms, &mo, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libsub.dylib", lo.to_str().unwrap()]);
    link_ok(&bin, &[mo.to_str().unwrap(), "-L", libdir.to_str().unwrap(), "-lsub", "-rpath", "@executable_path/../lib"]);
    run_expect(&bin, &[], "b16=84");
}

#[test]
fn opt_r2_norm_17_lc_function_starts_present_and_nonzero() {
    let d = TestDir::new("b17");
    let src = d.write("m.c", "int f1(void){return 1;} int main(void){return f1()-1;}\n");
    let (obj, bin) = (d.path("m.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    let ol = String::from_utf8_lossy(&Command::new("otool").args(["-l"]).arg(&bin).output().unwrap().stdout).to_string();
    assert!(ol.contains("LC_FUNCTION_STARTS"));
}

#[test]
fn opt_r2_norm_18_segment_vmsize_ge_filesize_invariant() {
    let d = TestDir::new("b18");
    let src = d.write("m.c", "int bss[4096]; int main(void){ return bss[0]; }\n");
    let (obj, bin) = (d.path("m.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    let ol = String::from_utf8_lossy(&Command::new("otool").args(["-l"]).arg(&bin).output().unwrap().stdout).to_string();
    let mut cur_vm: Option<u64> = None;
    for line in ol.lines() {
        let t = line.trim();
        if let Some(h) = t.strip_prefix("vmsize 0x") {
            cur_vm = Some(u64::from_str_radix(h, 16).unwrap());
        } else if let Some(fs_s) = t.strip_prefix("filesize ") {
            let fsz: u64 = fs_s.parse().unwrap();
            if let Some(vm) = cur_vm.take() {
                assert!(vm >= fsz, "vmsize {} < filesize {}", vm, fsz);
            }
        }
    }
}

#[test]
fn opt_r2_norm_19_nm_defined_symbols_valid_addrs() {
    let d = TestDir::new("b19");
    let src = d.write("m.c", "int g1=1; int f1(void){return g1;} int main(void){return f1()-1;}\n");
    let (obj, bin) = (d.path("m.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    let nm = String::from_utf8_lossy(&Command::new("nm").arg(&bin).output().unwrap().stdout).to_string();
    assert!(nm.contains(" T _main"));
    assert!(nm.contains(" T _f1"));
    assert!(nm.contains(" D _g1"));
}

#[test]
fn opt_r2_norm_20_large_2000_cstring_pool() {
    let d = TestDir::new("b20");
    let mut code = String::from("#include <stdio.h>\n#include <string.h>\nstatic const char *strs[] = {\n");
    for i in 0..2000 {
        code.push_str(&format!("  \"s_{i:04}\",\n"));
    }
    code.push_str("};\nint main(void){ size_t s=0; for(int i=0;i<2000;i++) s+=strlen(strs[i]); printf(\"b20=%zu\\n\", s); return 0; }\n");
    let src = d.write("m.c", &code);
    let (obj, bin) = (d.path("m.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "b20=12000");
}

#[test]
fn opt_r2_norm_21_float16_fp16_arithmetic() {
    c_single_run(
        "b21",
        "#include <stdio.h>\nint main(void){ _Float16 a=1.5f16, b=2.5f16; printf(\"b21=%.1f\\n\", (double)(a+b)); return 0; }\n",
        &[],
        "b21=4.0",
    );
}

#[test]
fn opt_r2_norm_22_long_double_arithmetic() {
    c_single_run(
        "b22",
        "#include <stdio.h>\nint main(void){ long double a=10.25L, b=2.75L; printf(\"b22=%.1Lf\\n\", a+b); return 0; }\n",
        &[],
        "b22=13.0",
    );
}

#[test]
fn opt_r2_norm_23_struct_flexible_array_member() {
    c_single_run(
        "b23",
        "#include <stdio.h>\n#include <stdlib.h>\nstruct Flex { int n; int data[]; };\nint main(void){ struct Flex *f=malloc(sizeof(*f)+4*sizeof(int)); f->n=4; for(int i=0;i<4;i++) f->data[i]=i+1; int s=0; for(int i=0;i<f->n;i++) s+=f->data[i]; free(f); printf(\"b23=%d\\n\", s); return 0; }\n",
        &[],
        "b23=10",
    );
}

#[test]
fn opt_r2_norm_24_designated_initializers_sparse_array() {
    c_single_run(
        "b24",
        "#include <stdio.h>\nstatic int sp[100] = { [5]=10, [50]=20, [99]=30 };\nint main(void){ printf(\"b24=%d\\n\", sp[5]+sp[50]+sp[99]+sp[0]); return 0; }\n",
        &[],
        "b24=60",
    );
}

#[test]
fn opt_r2_norm_25_compound_literal_in_data() {
    c_single_run(
        "b25",
        "#include <stdio.h>\nstruct Pt { int x, y; };\nstatic struct Pt *gp = &(struct Pt){ 12, 30 };\nint main(void){ printf(\"b25=%d\\n\", gp->x + gp->y); return 0; }\n",
        &[],
        "b25=42",
    );
}

#[test]
fn opt_r2_norm_26_computed_goto_labels_as_values() {
    c_single_run(
        "b26",
        r#"
#include <stdio.h>
static int run_vm(int op) {
    static const void *jt[] = { &&L0, &&L1, &&L2 };
    goto *jt[op];
L0: return 10;
L1: return 20;
L2: return 30;
}
int main(void){ printf("b26=%d\n", run_vm(0)+run_vm(1)+run_vm(2)); return 0; }
"#,
        &[],
        "b26=60",
    );
}

#[test]
fn opt_r2_norm_27_nested_function_pointer_dispatch_3x3() {
    c_single_run(
        "b27",
        r#"
#include <stdio.h>
static int f0(int x){return x+1;} static int f1(int x){return x*2;} static int f2(int x){return x+3;}
typedef int(*fn_t)(int);
static fn_t mat[3][3] = { {f0,f1,f2},{f2,f0,f1},{f1,f2,f0} };
int main(void){ printf("b27=%d\n", mat[0][1](5)+mat[1][0](5)+mat[2][2](5)); return 0; }
"#,
        &[],
        "b27=24",
    );
}

#[test]
fn opt_r2_norm_28_bitops_clz_ctz_popcount_bswap() {
    c_single_run(
        "b28",
        "#include <stdint.h>\n#include <stdio.h>\nint main(void){ uint32_t x=0x00010200u; printf(\"b28=%d,%d,%d,%x\\n\", __builtin_clz(x), __builtin_ctz(x), __builtin_popcount(x), __builtin_bswap32(0x12345678u)); return 0; }\n",
        &[],
        "b28=15,9,2,78563412",
    );
}

#[test]
fn opt_r2_norm_29_errno_tls_via_libsystem() {
    c_single_run(
        "b29",
        "#include <errno.h>\n#include <stdio.h>\nint main(void){ errno = ENOENT; printf(\"b29=%d\\n\", errno == ENOENT ? 1 : 0); return 0; }\n",
        &[],
        "b29=1",
    );
}

#[test]
fn opt_r2_norm_30_getenv_setenv_roundtrip() {
    c_single_run(
        "b30",
        "#include <stdio.h>\n#include <stdlib.h>\nint main(void){ setenv(\"MOLD_B30\", \"yes\", 1); printf(\"b30=%s\\n\", getenv(\"MOLD_B30\")); return 0; }\n",
        &[],
        "b30=yes",
    );
}

#[test]
fn opt_r2_norm_31_fopen_fread_fwrite_fseek() {
    let d = TestDir::new("b31");
    let src = d.write(
        "m.c",
        r#"
#include <stdio.h>
int main(int argc, char **argv){
    FILE *f = fopen(argv[1], "wb+"); if(!f) return 1;
    fwrite("hello", 1, 5, f); fseek(f, 0, SEEK_SET);
    char buf[6]={0}; fread(buf, 1, 5, f); fclose(f);
    printf("b31=%s\n", buf); return 0;
}
"#,
    );
    let (obj, bin, tmp) = (d.path("m.o"), d.path("app"), d.path("data.bin"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[tmp.to_str().unwrap()], "b31=hello");
}

#[test]
fn opt_r2_norm_32_snprintf_and_sscanf_roundtrip() {
    c_single_run(
        "b32",
        "#include <stdio.h>\nint main(void){ char b[32]; snprintf(b, sizeof(b), \"%d:%s\", 77, \"ok\"); int n=0; char s[16]={0}; sscanf(b, \"%d:%15s\", &n, s); printf(\"b32=%d,%s\\n\", n, s); return 0; }\n",
        &[],
        "b32=77,ok",
    );
}

#[test]
fn opt_r2_norm_33_calloc_realloc_free_stress() {
    c_single_run(
        "b33",
        "#include <stdio.h>\n#include <stdlib.h>\nint main(void){ int *p=calloc(10, sizeof(int)); p[9]=5; p=realloc(p, 100*sizeof(int)); p[99]=37; int r=p[0]+p[9]+p[99]; free(p); printf(\"b33=%d\\n\", r); return 0; }\n",
        &[],
        "b33=42",
    );
}

#[test]
fn opt_r2_norm_34_memmove_overlapping_regions() {
    c_single_run(
        "b34",
        "#include <stdio.h>\n#include <string.h>\nint main(void){ char b[16]=\"abcdef\"; memmove(b+2, b, 4); printf(\"b34=%s\\n\", b); return 0; }\n",
        &[],
        "b34=ababcd",
    );
}

#[test]
fn opt_r2_norm_35_strtol_strtod_parsing() {
    c_single_run(
        "b35",
        "#include <stdio.h>\n#include <stdlib.h>\nint main(void){ long a=strtol(\"0x2a\", NULL, 0); double b=strtod(\"3.5\", NULL); printf(\"b35=%ld,%.1f\\n\", a, b); return 0; }\n",
        &[],
        "b35=42,3.5",
    );
}

#[test]
fn opt_r2_norm_36_time_gettimeofday_monotonic() {
    c_single_run(
        "b36",
        "#include <stdio.h>\n#include <sys/time.h>\nint main(void){ struct timeval tv; int ok = gettimeofday(&tv, NULL)==0 && tv.tv_sec > 1000000; printf(\"b36=%d\\n\", ok); return 0; }\n",
        &[],
        "b36=1",
    );
}

#[test]
fn opt_r2_norm_37_dladdr_resolves_function_name() {
    c_single_run(
        "b37",
        "#include <dlfcn.h>\n#include <stdio.h>\n#include <string.h>\nint visible_dladdr_fn(void){ return 1; }\nint main(void){ Dl_info info; int ok = dladdr((void*)visible_dladdr_fn, &info) && info.dli_sname && strcmp(info.dli_sname, \"visible_dladdr_fn\")==0; printf(\"b37=%d\\n\", ok); return 0; }\n",
        &[],
        "b37=1",
    );
}

#[test]
fn opt_r2_norm_38_dyld_image_count_and_name() {
    c_single_run(
        "b38",
        "#include <mach-o/dyld.h>\n#include <stdio.h>\nint main(void){ uint32_t n=_dyld_image_count(); const char *nm=_dyld_get_image_name(0); printf(\"b38=%d\\n\", (n>0 && nm!=NULL) ? 1 : 0); return 0; }\n",
        &[],
        "b38=1",
    );
}

#[test]
fn opt_r2_norm_39_pthread_once_single_init() {
    c_single_run(
        "b39",
        "#include <pthread.h>\n#include <stdio.h>\nstatic pthread_once_t oc=PTHREAD_ONCE_INIT;\nstatic int c=0;\nstatic void init(void){ c++; }\nint main(void){ pthread_once(&oc, init); pthread_once(&oc, init); printf(\"b39=%d\\n\", c); return 0; }\n",
        &[],
        "b39=1",
    );
}

#[test]
fn opt_r2_norm_40_pthread_rwlock_readers_writer() {
    c_single_run(
        "b40",
        "#include <pthread.h>\n#include <stdio.h>\nint main(void){ pthread_rwlock_t rw=PTHREAD_RWLOCK_INITIALIZER; pthread_rwlock_wrlock(&rw); int v=42; pthread_rwlock_unlock(&rw); pthread_rwlock_rdlock(&rw); int r=v; pthread_rwlock_unlock(&rw); printf(\"b40=%d\\n\", r); return 0; }\n",
        &[],
        "b40=42",
    );
}

#[test]
fn opt_r2_norm_41_static_const_table_of_strings_100() {
    let d = TestDir::new("b41");
    let mut code = String::from("#include <stdio.h>\n#include <string.h>\nstatic const char *const tbl[100] = {\n");
    for i in 0..100 {
        code.push_str(&format!("  \"item{i:02}\",\n"));
    }
    code.push_str("};\nint main(void){ printf(\"b41=%s,%s\\n\", tbl[0], tbl[99]); return 0; }\n");
    let src = d.write("m.c", &code);
    let (obj, bin) = (d.path("m.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "b41=item00,item99");
}

#[test]
fn opt_r2_norm_42_weak_extern_function_null_check() {
    let d = TestDir::new("b42");
    let src = d.write("m.c", "#include <stdio.h>\nextern void opt_missing(void) __attribute__((weak_import));\nint main(void){ printf(\"b42=%d\\n\", opt_missing == NULL ? 1 : 0); return 0; }\n");
    let (obj, bin) = (d.path("m.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-U", "_opt_missing"]);
    run_expect(&bin, &[], "b42=1");
}

#[test]
fn opt_r2_norm_43_visibility_default_vs_hidden_mixed() {
    let d = TestDir::new("b43");
    let src = d.write("l.c", "__attribute__((visibility(\"default\"))) int vis_pub(void){return 1;}\n__attribute__((visibility(\"hidden\"))) int vis_hid(void){return 2;}\n");
    let (obj, dl) = (d.path("l.o"), d.path("libvis.dylib"));
    compile_c(&src, &obj, &["-fPIC"]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libvis.dylib", obj.to_str().unwrap()]);
    let exp = String::from_utf8_lossy(&Command::new("dyld_info").args(["-exports"]).arg(&dl).output().unwrap().stdout).to_string();
    assert!(exp.contains("_vis_pub"));
    assert!(!exp.contains("_vis_hid"));
}

#[test]
fn opt_r2_norm_44_dylib_reexport_chain_two_hops() {
    let d = TestDir::new("b44");
    let sb = d.write("bot.c", "int bot_fn(void){ return 55; }\n");
    let st = d.write("top.c", "int top_fn(void){ return 1; }\n");
    let sm = d.write("m.c", "#include <stdio.h>\nextern int bot_fn(void);\nint main(void){ printf(\"b44=%d\\n\", bot_fn()); return 0; }\n");
    let (ob, ot, om) = (d.path("bot.o"), d.path("top.o"), d.path("m.o"));
    let (dlb, dlt, bin) = (d.path("libbot.dylib"), d.path("libtop.dylib"), d.path("app"));
    compile_c(&sb, &ob, &["-fPIC"]);
    compile_c(&st, &ot, &["-fPIC"]);
    compile_c(&sm, &om, &[]);
    link_ok(&dlb, &["-dylib", "-install_name", "@rpath/libbot.dylib", ob.to_str().unwrap()]);
    link_ok(&dlt, &["-dylib", "-install_name", "@rpath/libtop.dylib", "-reexport_library", dlb.to_str().unwrap(), ot.to_str().unwrap()]);
    link_ok(&bin, &[om.to_str().unwrap(), "-L", d.0.to_str().unwrap(), "-ltop", "-rpath", "@executable_path"]);
    run_expect(&bin, &[], "b44=55");
}

#[test]
fn opt_r2_norm_45_dylib_calling_libsystem_qsort() {
    let d = TestDir::new("b45");
    let ls = d.write("l.c", "#include <stdlib.h>\nstatic int c(const void*a,const void*b){return *(const int*)a-*(const int*)b;}\nvoid sort3(int *a){ qsort(a, 3, sizeof(int), c); }\n");
    let ms = d.write("m.c", "#include <stdio.h>\nextern void sort3(int*);\nint main(void){ int a[3]={9,2,5}; sort3(a); printf(\"b45=%d,%d,%d\\n\", a[0],a[1],a[2]); return 0; }\n");
    let (lo, mo, dl, bin) = (d.path("l.o"), d.path("m.o"), d.path("libqs.dylib"), d.path("app"));
    compile_c(&ls, &lo, &["-fPIC"]);
    compile_c(&ms, &mo, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libqs.dylib", lo.to_str().unwrap()]);
    link_ok(&bin, &[mo.to_str().unwrap(), "-L", d.0.to_str().unwrap(), "-lqs", "-rpath", "@executable_path"]);
    run_expect(&bin, &[], "b45=2,5,9");
}

#[test]
fn opt_r2_norm_46_dylib_with_custom_segment() {
    let d = TestDir::new("b46");
    let ls = d.write("l.c", "__attribute__((section(\"__CUSTOM,__dat\"))) int c_var = 71;\nint get_cv(void){ return c_var; }\n");
    let ms = d.write("m.c", "#include <stdio.h>\nextern int get_cv(void);\nint main(void){ printf(\"b46=%d\\n\", get_cv()); return 0; }\n");
    let (lo, mo, dl, bin) = (d.path("l.o"), d.path("m.o"), d.path("libcs.dylib"), d.path("app"));
    compile_c(&ls, &lo, &["-fPIC"]);
    compile_c(&ms, &mo, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libcs.dylib", lo.to_str().unwrap()]);
    link_ok(&bin, &[mo.to_str().unwrap(), "-L", d.0.to_str().unwrap(), "-lcs", "-rpath", "@executable_path"]);
    run_expect(&bin, &[], "b46=71");
}

#[test]
fn opt_r2_norm_47_exe_with_two_custom_segments() {
    c_single_run(
        "b47",
        "#include <stdio.h>\n__attribute__((section(\"__SEG1,__d1\"))) int s1 = 19;\n__attribute__((section(\"__SEG2,__d2\"))) int s2 = 23;\nint main(void){ printf(\"b47=%d\\n\", s1+s2); return 0; }\n",
        &[],
        "b47=42",
    );
}

#[test]
fn opt_r2_norm_48_archive_with_10_members_partial_pull() {
    let d = TestDir::new("b48");
    let mut objs = Vec::new();
    for i in 0..10 {
        let s = d.write(&format!("m{i}.c"), &format!("int ar_m_{i}(void){{ return {}; }}\n", i + 1));
        let o = d.path(&format!("m{i}.o"));
        compile_c(&s, &o, &[]);
        objs.push(o);
    }
    let obj_refs: Vec<&Path> = objs.iter().map(|p| p.as_path()).collect();
    let ar = d.path("libten.a");
    make_archive(&ar, &obj_refs);
    let sm = d.write("main.c", "#include <stdio.h>\nextern int ar_m_2(void); extern int ar_m_7(void);\nint main(void){ printf(\"b48=%d\\n\", ar_m_2()+ar_m_7()); return 0; }\n");
    let om = d.path("main.o");
    compile_c(&sm, &om, &[]);
    let bin = d.path("app");
    link_ok(&bin, &[om.to_str().unwrap(), ar.to_str().unwrap()]);
    run_expect(&bin, &[], "b48=11");
}

#[test]
fn opt_r2_norm_49_opt_o3_autovec_loop() {
    c_single_run(
        "b49",
        "#include <stdio.h>\n__attribute__((noinline)) static int sum_arr(const int *a, int n){ int s=0; for(int i=0;i<n;i++) s+=a[i]; return s; }\nint main(void){ int a[64]; for(int i=0;i<64;i++) a[i]=i+1; printf(\"b49=%d\\n\", sum_arr(a,64)); return 0; }\n",
        &["-O3"],
        "b49=2080",
    );
}

#[test]
fn opt_r2_norm_50_driver_mode_cc_flags_ignored_cleanly() {
    let d = TestDir::new("b50");
    let src = d.write("m.c", "#include <stdio.h>\nint main(void){ printf(\"b50=ok\\n\"); return 0; }\n");
    let (obj, bin) = (d.path("m.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-m64", "-fPIC", "-O2", "-g", "-nodefaultlibs", obj.to_str().unwrap()]);
    run_expect(&bin, &[], "b50=ok");
}

// ============================================================================
// PART 2: 10 Pure Rust Tests (opt_r2_rust_01..10)
// ============================================================================

#[test]
fn opt_r2_rust_01_aarch64_neon_intrinsics() {
    rust_single_run(
        "rb01",
        r#"
use std::arch::aarch64::*;
fn main() {
    let sum = unsafe {
        let a = vdupq_n_s32(10);
        let b = vdupq_n_s32(5);
        let c = vaddq_s32(a, b);
        vgetq_lane_s32(c, 0) + vgetq_lane_s32(c, 3)
    };
    println!("rb01={}", sum);
}
"#,
        &[],
        "rb01=30",
    );
}

#[test]
fn opt_r2_rust_02_pin_and_manual_future_polling() {
    rust_single_run(
        "rb02",
        r#"
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

struct Countdown(u32);
impl Future for Countdown {
    type Output = u32;
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u32> {
        if self.0 == 0 { Poll::Ready(42) } else { self.0 -= 1; Poll::Pending }
    }
}
fn dummy_waker() -> Waker {
    fn noop(_: *const ()) {}
    fn clone(p: *const ()) -> RawWaker { RawWaker::new(p, &VT) }
    static VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VT)) }
}
fn main() {
    let mut fut = Box::pin(Countdown(3));
    let w = dummy_waker();
    let mut cx = Context::from_waker(&w);
    let mut polls = 0;
    let res = loop {
        polls += 1;
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) { break v; }
    };
    println!("rb02={},{}", polls, res);
}
"#,
        &[],
        "rb02=4,42",
    );
}

#[test]
fn opt_r2_rust_03_binary_heap_custom_ord() {
    rust_single_run(
        "rb03",
        r#"
use std::collections::BinaryHeap;
#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct Job(u32, &'static str);
fn main() {
    let mut h = BinaryHeap::new();
    h.push(Job(2, "mid"));
    h.push(Job(9, "top"));
    h.push(Job(1, "low"));
    let top = h.pop().unwrap();
    println!("rb03={}:{}", top.0, top.1);
}
"#,
        &[],
        "rb03=9:top",
    );
}

#[test]
fn opt_r2_rust_04_fmt_display_and_write_stress() {
    rust_single_run(
        "rb04",
        r#"
use std::fmt::{self, Write};
struct Pair(i32, i32);
impl fmt::Display for Pair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "({},{})", self.0, self.1) }
}
fn main() {
    let mut s = String::new();
    for i in 0..3 { write!(&mut s, "{}", Pair(i, i * 2)).unwrap(); }
    println!("rb04={}", s);
}
"#,
        &[],
        "rb04=(0,0)(1,2)(2,4)",
    );
}

#[test]
fn opt_r2_rust_05_sync_channel_bounded_backpressure() {
    rust_single_run(
        "rb05",
        r#"
use std::sync::mpsc::sync_channel;
use std::thread;
fn main() {
    let (tx, rx) = sync_channel(2);
    let t = thread::spawn(move || { for i in 1..=10 { tx.send(i).unwrap(); } });
    let sum: i32 = rx.iter().sum();
    t.join().unwrap();
    println!("rb05={}", sum);
}
"#,
        &[],
        "rb05=55",
    );
}

#[test]
fn opt_r2_rust_06_thread_scope_borrowing_stack_slices() {
    rust_single_run(
        "rb06",
        r#"
use std::thread;
fn main() {
    let data = [1, 2, 3, 4, 5, 6];
    let (a, b) = data.split_at(3);
    let total = thread::scope(|s| {
        let h1 = s.spawn(|| a.iter().sum::<i32>());
        let h2 = s.spawn(|| b.iter().sum::<i32>());
        h1.join().unwrap() + h2.join().unwrap()
    });
    println!("rb06={}", total);
}
"#,
        &[],
        "rb06=21",
    );
}

#[test]
fn opt_r2_rust_07_panic_resume_unwind_rethrow() {
    rust_single_run(
        "rb07",
        r#"
use std::panic;
fn main() {
    let prev = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let outer = panic::catch_unwind(|| {
        let inner = panic::catch_unwind(|| panic!("rethrow-msg"));
        if let Err(payload) = inner { panic::resume_unwind(payload); }
    });
    panic::set_hook(prev);
    let msg = *outer.unwrap_err().downcast_ref::<&str>().unwrap();
    println!("rb07={}", msg);
}
"#,
        &[],
        "rb07=rethrow-msg",
    );
}

#[test]
fn opt_r2_rust_08_repr_align_4096_static() {
    rust_single_run(
        "rb08",
        r#"
#[repr(align(4096))]
struct PageAligned(u64);
static ALIGNED_VAR: PageAligned = PageAligned(99);
fn main() {
    let addr = (&ALIGNED_VAR as *const PageAligned) as usize;
    println!("rb08={},{}", addr % 4096 == 0, ALIGNED_VAR.0);
}
"#,
        &[],
        "rb08=true,99",
    );
}

#[test]
fn opt_r2_rust_09_maybe_uninit_array_init() {
    rust_single_run(
        "rb09",
        r#"
use std::mem::MaybeUninit;
fn main() {
    let mut arr: [MaybeUninit<u32>; 8] = unsafe { MaybeUninit::uninit().assume_init() };
    for (i, slot) in arr.iter_mut().enumerate() { slot.write((i as u32 + 1) * 2); }
    let init: [u32; 8] = unsafe { std::mem::transmute(arr) };
    println!("rb09={}", init.iter().sum::<u32>());
}
"#,
        &[],
        "rb09=72",
    );
}

#[test]
fn opt_r2_rust_10_wrapping_and_bitwise_hash_stress() {
    rust_single_run(
        "rb10",
        r#"
use std::num::Wrapping;
fn main() {
    let mut h = Wrapping(0x9e3779b97f4a7c15u64);
    for i in 0u64..100 {
        h = Wrapping((h.0 ^ i).rotate_left(5)) * Wrapping(0x517cc1b727220a95u64);
    }
    println!("rb10={}", h.0 % 10000);
}
"#,
        &[],
        "rb10=447",
    );
}

// ============================================================================
// PART 3: 5 Rust External Modules / Crates Tests (opt_r2_ext_01..05)
// ============================================================================

#[test]
fn opt_r2_ext_01_multimodule_rlib_into_rust_bin() {
    let d = TestDir::new("eb01");
    d.write("mylib/a.rs", "pub fn fa() -> i32 { 10 }\n");
    d.write("mylib/b.rs", "pub fn fb() -> i32 { 20 }\n");
    d.write("mylib/c.rs", "pub fn fc() -> i32 { 7 }\n");
    d.write("mylib/d.rs", "pub fn fd() -> i32 { 5 }\n");
    let lib_rs = d.write("mylib/lib.rs", "pub mod a; pub mod b; pub mod c; pub mod d;\npub fn total() -> i32 { a::fa()+b::fb()+c::fc()+d::fd() }\n");
    let rlib = d.path("libmylib.rlib");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "rlib", "--crate-name", "mylib"])
        .arg(&lib_rs)
        .arg("-o")
        .arg(&rlib)
        .output()
        .unwrap();
    assert!(out.status.success());

    let main_rs = d.write("main.rs", "extern crate mylib;\nfn main() { println!(\"eb01={}\", mylib::total()); }\n");
    let bin = d.path("app");
    rustc_link_ok(&d, &main_rs, &bin, &["--extern", &format!("mylib={}", rlib.display())]);
    run_expect(&bin, &[], "eb01=42");
}

#[test]
fn opt_r2_ext_02_four_crate_cargo_diamond_workspace() {
    let d = TestDir::new("eb02");
    d.write("ws/Cargo.toml", "[workspace]\nmembers=[\"base\",\"left\",\"right\",\"top_bin\"]\nresolver=\"2\"\n");
    d.write("ws/base/Cargo.toml", "[package]\nname=\"base\"\nversion=\"0.1.0\"\nedition=\"2021\"\n");
    d.write("ws/base/src/lib.rs", "pub fn val() -> i32 { 10 }\n");
    d.write("ws/left/Cargo.toml", "[package]\nname=\"left\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nbase={path=\"../base\"}\n");
    d.write("ws/left/src/lib.rs", "pub fn l() -> i32 { base::val() + 5 }\n");
    d.write("ws/right/Cargo.toml", "[package]\nname=\"right\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nbase={path=\"../base\"}\n");
    d.write("ws/right/src/lib.rs", "pub fn r() -> i32 { base::val() * 2 }\n");
    d.write("ws/top_bin/Cargo.toml", "[package]\nname=\"top_bin\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nleft={path=\"../left\"}\nright={path=\"../right\"}\n");
    d.write("ws/top_bin/src/main.rs", "fn main() { println!(\"eb02={}\", left::l() + right::r()); }\n");

    let linker = d.safe_linker();
    let target = d.path("target");
    let out = Command::new("cargo")
        .env("CARGO_BUILD_JOBS", "2")
        .env("MAC_MOLD_THREADS", "2")
        .env("RUSTFLAGS", format!("-C linker={}", linker.display()))
        .env("CARGO_TARGET_DIR", &target)
        .args(["build", "--manifest-path"])
        .arg(d.path("ws/Cargo.toml"))
        .output()
        .unwrap();
    assert!(out.status.success(), "cargo diamond failed:\n{}", String::from_utf8_lossy(&out.stderr));
    let bin = target.join("debug/top_bin");
    verify_codesign(&bin);
    run_expect(&bin, &[], "eb02=35");
}

#[test]
fn opt_r2_ext_03_cargo_cdylib_plus_dlopen_bin() {
    let d = TestDir::new("eb03");
    d.write("ws/Cargo.toml", "[workspace]\nmembers=[\"plug\",\"host\"]\nresolver=\"2\"\n");
    d.write("ws/plug/Cargo.toml", "[package]\nname=\"plug\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\ncrate-type=[\"cdylib\"]\n");
    d.write("ws/plug/src/lib.rs", "#[no_mangle]\npub extern \"C\" fn plug_calc(x: i32) -> i32 { x * 4 + 2 }\n");
    d.write("ws/host/Cargo.toml", "[package]\nname=\"host\"\nversion=\"0.1.0\"\nedition=\"2021\"\n");
    d.write(
        "ws/host/src/main.rs",
        r#"
use std::ffi::{c_char, c_int, c_void, CString};
extern "C" {
    fn dlopen(path: *const c_char, mode: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, sym: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
}
fn main() {
    let p = CString::new(std::env::args().nth(1).unwrap()).unwrap();
    let sym = CString::new("plug_calc").unwrap();
    unsafe {
        let h = dlopen(p.as_ptr(), 2);
        assert!(!h.is_null());
        let f: extern "C" fn(i32) -> i32 = std::mem::transmute(dlsym(h, sym.as_ptr()));
        println!("eb03={}", f(10));
        dlclose(h);
    }
}
"#,
    );

    let linker = d.safe_linker();
    let target = d.path("target");
    let out = Command::new("cargo")
        .env("CARGO_BUILD_JOBS", "2")
        .env("MAC_MOLD_THREADS", "2")
        .env("RUSTFLAGS", format!("-C linker={}", linker.display()))
        .env("CARGO_TARGET_DIR", &target)
        .args(["build", "--manifest-path"])
        .arg(d.path("ws/Cargo.toml"))
        .output()
        .unwrap();
    assert!(out.status.success(), "cargo cdylib+host failed:\n{}", String::from_utf8_lossy(&out.stderr));
    let dl = target.join("debug/libplug.dylib");
    let bin = target.join("debug/host");
    verify_codesign(&dl);
    verify_codesign(&bin);
    run_expect(&bin, &[dl.to_str().unwrap()], "eb03=42");
}

#[test]
fn opt_r2_ext_04_cargo_build_rs_codegen_plus_cpp_archive() {
    let d = TestDir::new("eb04");
    d.write("pkg/Cargo.toml", "[package]\nname=\"cppgen\"\nversion=\"0.1.0\"\nedition=\"2021\"\n");
    d.write(
        "pkg/helper.cpp",
        r#"
#include <stdexcept>
extern "C" int cpp_safe_div(int a, int b) {
    try {
        if (b == 0) throw std::runtime_error("div0");
        return a / b;
    } catch (...) {
        return -1;
    }
}
"#,
    );
    d.write(
        "pkg/build.rs",
        r#"
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out.join("gen.rs"), "pub const GEN_NUM: i32 = 84;\n").unwrap();
    let obj = out.join("helper.o");
    let lib = out.join("libcpphelper.a");
    assert!(Command::new("clang++").args(["-arch","arm64","-std=c++17","-c","helper.cpp","-o"]).arg(&obj).status().unwrap().success());
    assert!(Command::new("ar").args(["rcs"]).arg(&lib).arg(&obj).status().unwrap().success());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=cpphelper");
    println!("cargo:rustc-link-lib=dylib=c++");
}
"#,
    );
    d.write(
        "pkg/src/main.rs",
        r#"
include!(concat!(env!("OUT_DIR"), "/gen.rs"));
extern "C" { fn cpp_safe_div(a: i32, b: i32) -> i32; }
fn main() {
    let (a, b) = unsafe { (cpp_safe_div(GEN_NUM, 2), cpp_safe_div(GEN_NUM, 0)) };
    println!("eb04={},{}", a, b);
}
"#,
    );

    let linker = d.safe_linker();
    let target = d.path("target");
    let out = Command::new("cargo")
        .env("CARGO_BUILD_JOBS", "2")
        .env("MAC_MOLD_THREADS", "2")
        .env("RUSTFLAGS", format!("-C linker={}", linker.display()))
        .env("CARGO_TARGET_DIR", &target)
        .args(["build", "--manifest-path"])
        .arg(d.path("pkg/Cargo.toml"))
        .output()
        .unwrap();
    assert!(out.status.success(), "cargo build.rs+cpp failed:\n{}", String::from_utf8_lossy(&out.stderr));
    let bin = target.join("debug/cppgen");
    verify_codesign(&bin);
    run_expect(&bin, &[], "eb04=42,-1");
}

#[test]
fn opt_r2_ext_05_cargo_workspace_cargo_test_with_mac_mold() {
    let d = TestDir::new("eb05");
    d.write("ws/Cargo.toml", "[workspace]\nmembers=[\"calc\",\"cli\"]\nresolver=\"2\"\n");
    d.write("ws/calc/Cargo.toml", "[package]\nname=\"calc\"\nversion=\"0.1.0\"\nedition=\"2021\"\n");
    d.write(
        "ws/calc/src/lib.rs",
        r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn t_add() { assert_eq!(add(20, 22), 42); }
}
"#,
    );
    d.write("ws/calc/tests/it.rs", "#[test] fn it_add() { assert_eq!(calc::add(1, 2), 3); }\n");
    d.write("ws/cli/Cargo.toml", "[package]\nname=\"cli\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\ncalc={path=\"../calc\"}\n");
    d.write(
        "ws/cli/src/main.rs",
        "fn main() { println!(\"{}\", calc::add(1, 2)); }\n#[test] fn t_bin() { assert_eq!(calc::add(5, 5), 10); }\n",
    );

    let linker = d.safe_linker();
    let target = d.path("target");
    let out = Command::new("cargo")
        .env("CARGO_BUILD_JOBS", "2")
        .env("MAC_MOLD_THREADS", "2")
        .env("RUSTFLAGS", format!("-C linker={}", linker.display()))
        .env("CARGO_TARGET_DIR", &target)
        .args(["test", "--manifest-path"])
        .arg(d.path("ws/Cargo.toml"))
        .args(["--", "--test-threads=2"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cargo test workspace failed:\nstderr:\n{}\nstdout:\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
}
