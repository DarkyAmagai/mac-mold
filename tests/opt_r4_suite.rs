//! Final Speed Optimization Round Verification Suite (EXACTLY 10 tests):
//! - MSD Radix Sort & `LC_DYLD_EXPORTS_TRIE` lexicographical order (opt_r4_01..03)
//! - Sharded Parallel Symbol Resolution determinism & error parity (opt_r4_04..07)
//! - Prefix-Sum `LC_SYMTAB` integrity (`nm`, `dsymutil`+`atos`, `Backtrace`) (opt_r4_08..10)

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
            "mac_mold_r4_{}_{}_{}",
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

fn exported_symbol_names(bin: &Path) -> Vec<String> {
    let out = Command::new("dyld_info")
        .args(["-exports"])
        .arg(bin)
        .output()
        .expect("dyld_info failed");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let mut syms = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("0x") {
            let parts: Vec<&str> = t.split_whitespace().collect();
            if parts.len() >= 2 {
                syms.push(parts[1].to_string());
            }
        }
    }
    syms
}

// ============================================================================
// 1-3. MSD Radix Sort & Lexicographical Order
// ============================================================================

#[test]
fn opt_r4_01_msd_radix_sort_5000_symbols_lex_order() {
    let d = TestDir::new("radix5k");
    let mut code = String::from("#include <stdio.h>\n");
    for i in (0..5000).rev() {
        code.push_str(&format!("int sym_{i:04}(void) {{ return {i}; }}\n"));
    }
    code.push_str("int main(void) { printf(\"r4_01=%d\\n\", sym_0000() + sym_4999()); return 0; }\n");
    let src = d.write("big5k.c", &code);
    let (obj, bin) = (d.path("big5k.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "r4_01=4999");

    let syms = exported_symbol_names(&bin);
    assert!(syms.len() >= 5000, "expected >=5000 exports, got {}", syms.len());
    for w in syms.windows(2) {
        assert!(
            w[0] <= w[1],
            "exports not sorted: '{}' > '{}'",
            w[0],
            w[1]
        );
    }
}

#[test]
fn opt_r4_02_msd_radix_sort_shared_prefixes_and_mixed_case() {
    let d = TestDir::new("radix_mix");
    let names = ["Z", "b", "ab", "aA", "aa", "a", "Aa", "AB", "AA", "A"];
    let mut lib_code = String::new();
    for (idx, n) in names.iter().enumerate() {
        lib_code.push_str(&format!("int {n}(void) {{ return {}; }}\n", idx + 1));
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
    const char *names[] = { "Z", "b", "ab", "aA", "aa", "a", "Aa", "AB", "AA", "A" };
    int sum = 0;
    for (int i = 0; i < 10; i++) {
        int (*fn)(void) = (int(*)(void))dlsym(h, names[i]);
        if (!fn) return 2;
        sum += fn();
    }
    printf("r4_02=%d\n", sum);
    dlclose(h);
    return 0;
}
"#,
    );
    let (lo, mo, dl, bin) = (d.path("lib.o"), d.path("m.o"), d.path("libmix.dylib"), d.path("app"));
    compile_c(&lib_src, &lo, &["-fPIC"]);
    compile_c(&main_src, &mo, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libmix.dylib", lo.to_str().unwrap()]);
    link_ok(&bin, &[mo.to_str().unwrap()]);
    run_expect(&bin, &[dl.to_str().unwrap()], "r4_02=55");

    let syms = exported_symbol_names(&dl);
    let mut sorted = syms.clone();
    sorted.sort();
    assert_eq!(syms, sorted, "mixed-case exports must be in exact ASCII Ord");
}

#[test]
fn opt_r4_03_msd_radix_sort_long_symbols_over_256b() {
    let d = TestDir::new("radix_long");
    let pfx = "long_shared_prefix_".repeat(16); // 304 bytes
    let s_z = format!("{pfx}zzz");
    let s_a = format!("{pfx}aaa");
    let s_m = format!("{pfx}mmm");
    let code = format!(
        "#include <stdio.h>\nint {s_z}(void){{return 3;}}\nint {s_a}(void){{return 1;}}\nint {s_m}(void){{return 2;}}\nint main(void){{ printf(\"r4_03=%d\\n\", {s_a}()+{s_m}()+{s_z}()); return 0; }}\n"
    );
    let src = d.write("long.c", &code);
    let (obj, bin) = (d.path("long.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "r4_03=6");

    let syms = exported_symbol_names(&bin);
    let mut sorted = syms.clone();
    sorted.sort();
    assert_eq!(syms, sorted);
}

// ============================================================================
// 4-7. Sharded Parallel Symbol Resolution Determinism & Precedence
// ============================================================================

#[test]
fn opt_r4_04_sharded_resolve_determinism_10_objs_threads_1_2_4() {
    let d = TestDir::new("shard_det10");
    let mut objs = Vec::new();
    for i in 0..9 {
        let code = format!(
            "int shared_common;\n__attribute__((weak)) int weak_shared(void) {{ return 10; }}\nint unit_fn_{i}(int x) {{ return x + {i}; }}\n"
        );
        let s = d.write(&format!("u{i}.c"), &code);
        let o = d.path(&format!("u{i}.o"));
        compile_c(&s, &o, &["-fcommon"]);
        objs.push(o);
    }
    let sm = d.write(
        "main.c",
        r#"
#include <stdio.h>
int shared_common;
int weak_shared(void) { return 77; }
extern int unit_fn_0(int); extern int unit_fn_8(int);
int main(void) {
    shared_common = 5;
    printf("r4_04=%d,%d,%d\n", shared_common, weak_shared(), unit_fn_0(1) + unit_fn_8(1));
    return 0;
}
"#,
    );
    let om = d.path("main.o");
    compile_c(&sm, &om, &["-fcommon"]);
    objs.push(om);

    let obj_strs: Vec<&str> = objs.iter().map(|p| p.to_str().unwrap()).collect();
    let mut bufs = Vec::new();
    for t in ["1", "2", "4"] {
        let sub = d.path(&format!("t{t}"));
        fs::create_dir_all(&sub).unwrap();
        let b = sub.join("prog");
        let mut args = vec!["--threads", t];
        args.extend_from_slice(&obj_strs);
        link_ok(&b, &args);
        if t == "1" {
            run_expect(&b, &[], "r4_04=5,77,10");
        }
        bufs.push(fs::read(&b).unwrap());
    }
    assert_eq!(bufs[0], bufs[1], "sharded threads 1 vs 2 differed");
    assert_eq!(bufs[1], bufs[2], "sharded threads 2 vs 4 differed");
}

#[test]
fn opt_r4_05_sharded_resolve_determinism_with_archives() {
    let d = TestDir::new("shard_ar");
    let mut objs = Vec::new();
    for i in 0..6 {
        let s = d.write(&format!("o{i}.c"), &format!("int o_fn_{i}(void){{ return {i}; }}\n"));
        let o = d.path(&format!("o{i}.o"));
        compile_c(&s, &o, &[]);
        objs.push(o);
    }
    let sa1 = d.write("a1.c", "extern int a2_fn(void); int a1_fn(void){ return a2_fn() + 10; }\n");
    let sa2 = d.write("a2.c", "int a2_fn(void){ return 32; }\n");
    let (oa1, oa2) = (d.path("a1.o"), d.path("a2.o"));
    compile_c(&sa1, &oa1, &[]);
    compile_c(&sa2, &oa2, &[]);
    let ar1 = d.path("liba1.a");
    let ar2 = d.path("liba2.a");
    make_archive(&ar1, &[&oa1]);
    make_archive(&ar2, &[&oa2]);

    let sm = d.write(
        "m.c",
        "#include <stdio.h>\nextern int o_fn_5(void); extern int a1_fn(void);\nint main(void){ printf(\"r4_05=%d\\n\", o_fn_5() + a1_fn()); return 0; }\n",
    );
    let om = d.path("m.o");
    compile_c(&sm, &om, &[]);
    objs.push(om);

    let mut base_args: Vec<&str> = objs.iter().map(|p| p.to_str().unwrap()).collect();
    base_args.push(ar1.to_str().unwrap());
    base_args.push(ar2.to_str().unwrap());

    let mut bufs = Vec::new();
    for t in ["1", "2", "4"] {
        let sub = d.path(&format!("t{t}"));
        fs::create_dir_all(&sub).unwrap();
        let b = sub.join("prog");
        let mut args = vec!["--threads", t];
        args.extend_from_slice(&base_args);
        link_ok(&b, &args);
        if t == "2" {
            run_expect(&b, &[], "r4_05=47");
        }
        bufs.push(fs::read(&b).unwrap());
    }
    assert_eq!(bufs[0], bufs[1]);
    assert_eq!(bufs[1], bufs[2]);
}

#[test]
fn opt_r4_06_sharded_resolve_duplicate_strong_error_consistent() {
    let d = TestDir::new("shard_dup");
    let mut objs = Vec::new();
    for i in 0..4 {
        let s = d.write(&format!("u{i}.c"), &format!("int ok_{i}(void){{return {i};}}\n"));
        let o = d.path(&format!("u{i}.o"));
        compile_c(&s, &o, &[]);
        objs.push(o);
    }
    let sd1 = d.write("d1.c", "int dup_sym(void){return 1;}\n");
    let sd2 = d.write("d2.c", "int dup_sym(void){return 2;}\nint main(void){return dup_sym();}\n");
    let (od1, od2) = (d.path("d1.o"), d.path("d2.o"));
    compile_c(&sd1, &od1, &[]);
    compile_c(&sd2, &od2, &[]);
    objs.push(od1);
    objs.push(od2);

    let obj_strs: Vec<&str> = objs.iter().map(|p| p.to_str().unwrap()).collect();
    for t in ["1", "4"] {
        let bin = d.path(&format!("app_{t}"));
        let mut args = vec!["--threads", t];
        args.extend_from_slice(&obj_strs);
        let out = link_raw(&bin, &args);
        assert!(!out.status.success(), "threads={} must fail on duplicate symbol", t);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("duplicate") && err.contains("dup_sym"),
            "threads={} missing duplicate diagnostic:\n{}",
            t,
            err
        );
    }
}

#[test]
fn opt_r4_07_sharded_resolve_weak_and_common_precedence() {
    let d = TestDir::new("shard_prec");
    let s1 = d.write("a.c", "int g_c;\n__attribute__((weak)) int w1(void){return 1;}\n__attribute__((weak)) int w2(void){return 2;}\n");
    let s2 = d.write("b.c", "int g_c = 100;\nint w1(void){return 10;}\n");
    let s3 = d.write("c.c", "__attribute__((weak)) int w2(void){return 2;}\nint extra_c(void){return 3;}\n");
    let s4 = d.write("d.c", "int extra_d(void){return 4;}\n");
    let sm = d.write(
        "m.c",
        "#include <stdio.h>\nextern int g_c; extern int w1(void); extern int w2(void); extern int extra_c(void); extern int extra_d(void);\nint main(void){ printf(\"r4_07=%d\\n\", g_c + w1() + w2() + extra_c() + extra_d()); return 0; }\n",
    );
    let mut objs = Vec::new();
    for (idx, s) in [s1, s2, s3, s4, sm].iter().enumerate() {
        let o = d.path(&format!("o{idx}.o"));
        compile_c(s, &o, &["-fcommon"]);
        objs.push(o);
    }
    let obj_strs: Vec<&str> = objs.iter().map(|p| p.to_str().unwrap()).collect();
    let bin = d.path("app");
    let mut args = vec!["--threads", "2"];
    args.extend_from_slice(&obj_strs);
    link_ok(&bin, &args);
    run_expect(&bin, &[], "r4_07=119");
}

// ============================================================================
// 8-10. Prefix-Sum LC_SYMTAB Integrity (nm, dsymutil+atos, Backtrace)
// ============================================================================

#[test]
fn opt_r4_08_prefix_sum_strtab_nm_and_local_symbols() {
    let d = TestDir::new("strtab_nm");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
__attribute__((noinline)) static int local_alpha(void) { return 11; }
__attribute__((noinline)) static int local_beta(void) { return 31; }
int exported_gamma(void) { return local_alpha() + local_beta(); }
int main(void) { printf("r4_08=%d\n", exported_gamma()); return 0; }
"#,
    );
    let (obj, bin) = (d.path("main.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "r4_08=42");

    let nm = String::from_utf8_lossy(&Command::new("nm").arg(&bin).output().unwrap().stdout)
        .to_string();
    assert!(nm.contains(" _local_alpha"), "missing _local_alpha in nm:\n{}", nm);
    assert!(nm.contains(" _local_beta"), "missing _local_beta in nm:\n{}", nm);
    assert!(nm.contains(" _exported_gamma"), "missing _exported_gamma in nm:\n{}", nm);
    assert!(nm.contains(" _main"), "missing _main in nm:\n{}", nm);
}

#[test]
fn opt_r4_09_prefix_sum_strtab_dsymutil_and_atos() {
    let d = TestDir::new("strtab_dsym");
    let s1 = d.write("helper.c", "int r4_helper(int x) {\n    return x * 4;\n}\n");
    let s2 = d.write(
        "main.c",
        "#include <stdio.h>\nextern int r4_helper(int);\nint main(void) {\n    printf(\"r4_09=%d\\n\", r4_helper(10));\n    return 0;\n}\n",
    );
    let (o1, o2, bin, dsym) = (d.path("helper.o"), d.path("main.o"), d.path("r4app"), d.path("r4app.dSYM"));
    compile_c(&s1, &o1, &["-g", "-O0"]);
    compile_c(&s2, &o2, &["-g", "-O0"]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap()]);
    run_expect(&bin, &[], "r4_09=40");

    let ds = Command::new("dsymutil").arg(&bin).arg("-o").arg(&dsym).output().unwrap();
    assert!(ds.status.success());
    let ds_err = String::from_utf8_lossy(&ds.stderr);
    assert!(!ds_err.contains("warning:") && !ds_err.contains("error:"), "dsymutil warnings:\n{}", ds_err);

    let nm = String::from_utf8_lossy(&Command::new("nm").arg(&bin).output().unwrap().stdout).to_string();
    let addr = nm
        .lines()
        .find_map(|l| {
            let p: Vec<&str> = l.split_whitespace().collect();
            if p.len() >= 3 && p[2] == "_r4_helper" {
                Some(format!("0x{}", p[0]))
            } else {
                None
            }
        })
        .expect("missing _r4_helper");

    let atos = Command::new("atos")
        .arg("-o")
        .arg(dsym.join("Contents/Resources/DWARF/r4app"))
        .args(["-l", "0x100000000", &addr])
        .output()
        .unwrap();
    let atos_out = String::from_utf8_lossy(&atos.stdout);
    assert!(
        atos_out.contains("r4_helper") && atos_out.contains("helper.c:"),
        "unexpected atos output: {}",
        atos_out
    );
}

#[test]
fn opt_r4_10_prefix_sum_strtab_rust_backtrace() {
    let d = TestDir::new("strtab_bt");
    let src = d.write(
        "main.rs",
        r#"
use std::backtrace::Backtrace;
#[inline(never)]
fn r4_bt_marker() -> String {
    format!("{}", Backtrace::force_capture())
}
fn main() {
    let bt = r4_bt_marker();
    assert!(bt.contains("r4_bt_marker"), "missing r4_bt_marker in:\n{}", bt);
    println!("r4_10=ok");
}
"#,
    );
    let bin = d.path("app");
    let linker = d.safe_linker();
    let out = Command::new("rustc")
        .env("MAC_MOLD_THREADS", "2")
        .args(["--edition", "2021"])
        .arg(&src)
        .arg("-C")
        .arg(format!("linker={}", linker.display()))
        .arg("-o")
        .arg(&bin)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rustc failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    verify_codesign(&bin);
    run_expect(&bin, &[], "r4_10=ok");
}
