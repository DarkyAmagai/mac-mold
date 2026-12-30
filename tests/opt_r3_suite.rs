//! Deep Optimization & Edge-Case Verification Suite (Round 3 — 15 tests):
//!  1. `-alias` on tentative/common (`-fcommon`) symbol shares exact runtime address
//!  2. Chained `-alias` (`_orig -> _a1 -> _a2`) on both functions and common globals
//!  3. Multi-dylib unused filtering (1 of 3 dylibs referenced -> unused omitted)
//!  4. `-reexport_library` kept even without direct relocations
//!  5. 250-subsection single `.o` + `-dead_strip` (flat `atom_relocs` + dense `section_atoms`)
//!  6. Lazy archive extraction interacting with dense `section_atoms` and flat `atom_relocs`
//!  7. Exports trie ordering: symbols before & after `__mh_execute_header` (`_0_*`, `_A_*`, `_z_*`)
//!  8. Dylib exports trie + `dlopen`/`dlsym` lookup on uppercase/lowercase/underscore symbols
//!  9. Parallel 2-way global sort (> 4,500 symbols): byte-identical output across threads=1, 2, 4
//! 10. Indirect symbol table (`otool -I`) accuracy for stubs & GOT via binary search
//! 11. Consecutive `ADRP+ADD/LDR` (`PAGE21+PAGEOFF12`) pairs with same/different symbols & addends
//! 12. Consecutive `GOT_LOAD_PAGE21+PAGEOFF12` pairs across external dylib globals & functions
//! 13. Consecutive `TLVP_LOAD_PAGE21+PAGEOFF12` pairs across multiple `_Thread_local` vars & pthreads
//! 14. Multi-segment + `-sectcreate` + zerofill-only `.o` layout ordering & `codesign --verify --strict`
//! 15. Duplicate-object / weak-override symbol resolution without cloning on hot path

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
            .expect("xcrun failed");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    })
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mac_mold_r3_{}_{}_{}",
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
    let out = cmd.output().expect("failed to invoke clang");
    assert!(
        out.status.success(),
        "clang failed on {}:\n{}",
        src.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn link_mold(args: &[&str], threads: Option<usize>) -> Output {
    let mut cmd = Command::new(mac_mold_bin());
    cmd.args([
        "-arch",
        "arm64",
        "-platform_version",
        "macos",
        "14.0",
        "15.0",
        "-syslibroot",
        sdk_path(),
    ]);
    cmd.args(args);
    cmd.env("MAC_MOLD_THREADS", threads.unwrap_or(2).to_string());
    cmd.output().expect("failed to invoke mac-mold")
}

fn run_bin(bin: &Path) -> String {
    let out = Command::new(bin).output().expect("failed to run binary");
    assert!(
        out.status.success(),
        "binary {} exited {:?}\nstdout: {}\nstderr: {}",
        bin.display(),
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn opt_r3_01_alias_on_common_symbol_shares_address() {
    let td = TestDir::new("alias_common");
    let def_c = td.write(
        "def.c",
        r#"
int shared_common_var;
void bump_orig(int delta) { shared_common_var += delta; }
"#,
    );
    let main_c = td.write(
        "main.c",
        r#"
#include <stdint.h>
#include <stdio.h>
extern int shared_common_var;
extern int aliased_common_var;
extern void bump_orig(int delta);
int main(void) {
    shared_common_var = 10;
    aliased_common_var += 32;
    bump_orig(100);
    volatile uintptr_t p1 = (uintptr_t)&shared_common_var;
    volatile uintptr_t p2 = (uintptr_t)&aliased_common_var;
    int same = (p1 == p2);
    printf("same=%d orig=%d alias=%d\n", same, shared_common_var, aliased_common_var);
    return same && shared_common_var == 142 && aliased_common_var == 142 ? 0 : 1;
}
"#,
    );
    let def_o = td.path("def.o");
    let main_o = td.path("main.o");
    compile_c(&def_c, &def_o, &["-fcommon"]);
    compile_c(&main_c, &main_o, &["-fcommon"]);

    let exe = td.path("app");
    let res = link_mold(
        &[
            "-alias",
            "_shared_common_var",
            "_aliased_common_var",
            def_o.to_str().unwrap(),
            main_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(
        res.status.success(),
        "link failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = run_bin(&exe);
    assert_eq!(out.trim(), "same=1 orig=142 alias=142");
}

#[test]
fn opt_r3_02_chained_aliases_defined_and_common() {
    let td = TestDir::new("alias_chain");
    let def_c = td.write(
        "def.c",
        r#"
int comm_x;
int fn_orig(int v) { return v * 3 + comm_x; }
"#,
    );
    let main_c = td.write(
        "main.c",
        r#"
#include <stdint.h>
#include <stdio.h>
extern int comm_x;
extern int comm_alias2;
extern int fn_alias2(int v);
int main(void) {
    comm_x = 7;
    comm_alias2 += 5;
    int r = fn_alias2(10);
    volatile uintptr_t p1 = (uintptr_t)&comm_x;
    volatile uintptr_t p2 = (uintptr_t)&comm_alias2;
    int same = (p1 == p2);
    printf("r=%d same=%d\n", r, same);
    return (r == 42 && same) ? 0 : 1;
}
"#,
    );
    let def_o = td.path("def.o");
    let main_o = td.path("main.o");
    compile_c(&def_c, &def_o, &["-fcommon"]);
    compile_c(&main_c, &main_o, &["-fcommon"]);

    let exe = td.path("app");
    let res = link_mold(
        &[
            "-dead_strip",
            "-alias",
            "_comm_x",
            "_comm_alias1",
            "-alias",
            "_comm_alias1",
            "_comm_alias2",
            "-alias",
            "_fn_orig",
            "_fn_alias1",
            "-alias",
            "_fn_alias1",
            "_fn_alias2",
            def_o.to_str().unwrap(),
            main_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(
        res.status.success(),
        "link failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(run_bin(&exe).trim(), "r=42 same=1");
}

#[test]
fn opt_r3_03_multi_dylib_unused_filtering() {
    let td = TestDir::new("dylib_filter");
    let mut dylibs = Vec::new();
    for i in 0..3 {
        let src = td.write(
            &format!("lib{}.c", i),
            &format!("int lib{}_fn(void) {{ return {}; }}\n", i, (i + 1) * 11),
        );
        let obj = td.path(&format!("lib{}.o", i));
        let dylib = td.path(&format!("libd{}.dylib", i));
        compile_c(&src, &obj, &[]);
        let r = link_mold(
            &[
                "-dylib",
                "-install_name",
                dylib.to_str().unwrap(),
                obj.to_str().unwrap(),
                "-lSystem",
                "-o",
                dylib.to_str().unwrap(),
            ],
            Some(2),
        );
        assert!(r.status.success());
        dylibs.push(dylib);
    }

    let main_c = td.write(
        "main.c",
        r#"
#include <stdio.h>
extern int lib1_fn(void);
int main(void) { printf("%d\n", lib1_fn()); return 0; }
"#,
    );
    let main_o = td.path("main.o");
    compile_c(&main_c, &main_o, &[]);
    let exe = td.path("app");
    let r = link_mold(
        &[
            main_o.to_str().unwrap(),
            dylibs[0].to_str().unwrap(),
            dylibs[1].to_str().unwrap(),
            dylibs[2].to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(r.status.success());
    assert_eq!(run_bin(&exe).trim(), "22");

    let otool = Command::new("otool")
        .args(["-L", exe.to_str().unwrap()])
        .output()
        .unwrap();
    let txt = String::from_utf8_lossy(&otool.stdout);
    assert!(txt.contains("libd1.dylib"), "used dylib must be loaded: {}", txt);
    assert!(!txt.contains("libd0.dylib"), "unused libd0 should not be loaded: {}", txt);
    assert!(!txt.contains("libd2.dylib"), "unused libd2 should not be loaded: {}", txt);
}

#[test]
fn opt_r3_04_reexport_library_kept_without_direct_refs() {
    let td = TestDir::new("reexp_keep");
    let sub_c = td.write("sub.c", "int sub_exported_val(void) { return 77; }\n");
    let sub_o = td.path("sub.o");
    let sub_dylib = td.path("libsub.dylib");
    compile_c(&sub_c, &sub_o, &[]);
    let r1 = link_mold(
        &[
            "-dylib",
            "-install_name",
            sub_dylib.to_str().unwrap(),
            sub_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            sub_dylib.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(r1.status.success());

    let top_c = td.write("top.c", "int top_only(void) { return 1; }\n");
    let top_o = td.path("top.o");
    let top_dylib = td.path("libtop.dylib");
    compile_c(&top_c, &top_o, &[]);
    let r2 = link_mold(
        &[
            "-dylib",
            "-install_name",
            top_dylib.to_str().unwrap(),
            "-reexport_library",
            sub_dylib.to_str().unwrap(),
            top_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            top_dylib.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(
        r2.status.success(),
        "reexport dylib link failed: {}",
        String::from_utf8_lossy(&r2.stderr)
    );

    let otool = Command::new("otool")
        .args(["-l", top_dylib.to_str().unwrap()])
        .output()
        .unwrap();
    let txt = String::from_utf8_lossy(&otool.stdout);
    assert!(
        txt.contains("LC_REEXPORT_DYLIB") && txt.contains("libsub.dylib"),
        "expected LC_REEXPORT_DYLIB for libsub.dylib:\n{}",
        txt
    );
}

#[test]
fn opt_r3_05_250_subsections_dead_strip_flat_relocs() {
    let td = TestDir::new("subsect_250");
    let mut code = String::from("#include <stdio.h>\n");
    for i in 0..250 {
        if i % 2 == 0 {
            code.push_str(&format!(
                "int live_fn_{i}(int x) {{ return x + {i}; }}\n"
            ));
        } else {
            code.push_str(&format!(
                "int dead_fn_{i}(int x) {{ return x * {i} + 999; }}\n"
            ));
        }
    }
    code.push_str("int main(void) {\n  int s = 0;\n");
    for i in (0..250).step_by(2) {
        code.push_str(&format!("  s += live_fn_{i}(1);\n"));
    }
    code.push_str("  printf(\"%d\\n\", s);\n  return 0;\n}\n");

    let src = td.write("big.c", &code);
    let obj = td.path("big.o");
    compile_c(&src, &obj, &["-O0"]);

    let exe = td.path("app");
    let r = link_mold(
        &[
            "-dead_strip",
            obj.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(
        r.status.success(),
        "link failed: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    // sum_{k=0..124} (1 + 2k) = 125 + 2*(124*125/2) = 125 + 15500 = 15625
    assert_eq!(run_bin(&exe).trim(), "15625");

    let nm = Command::new("nm")
        .arg(exe.to_str().unwrap())
        .output()
        .unwrap();
    let nm_txt = String::from_utf8_lossy(&nm.stdout);
    assert!(!nm_txt.contains("_dead_fn_1"), "dead_fn_1 should be stripped");
    assert!(nm_txt.contains("_live_fn_248"), "live_fn_248 must be kept");
}

#[test]
fn opt_r3_06_lazy_archive_with_dense_section_atoms() {
    let td = TestDir::new("lazy_ar");
    let mut objs = Vec::new();
    for i in 0..8 {
        let body = if i < 4 {
            format!(
                "extern int ar_fn_{}(int);\nint ar_fn_{}(int x) {{ return ar_fn_{}(x + 1); }}\n",
                i + 1,
                i,
                i + 1
            )
        } else if i == 4 {
            "int ar_fn_4(int x) { return x * 2; }\n".to_string()
        } else {
            format!("int unused_ar_{}(void) {{ return {}; }}\n", i, i)
        };
        let c = td.write(&format!("m{}.c", i), &body);
        let o = td.path(&format!("m{}.o", i));
        compile_c(&c, &o, &[]);
        objs.push(o);
    }
    let ar_path = td.path("libchain.a");
    let mut ar_cmd = Command::new("ar");
    ar_cmd.arg("rcs").arg(&ar_path);
    for o in &objs {
        ar_cmd.arg(o);
    }
    assert!(ar_cmd.status().unwrap().success());

    let main_c = td.write(
        "main.c",
        r#"
#include <stdio.h>
extern int ar_fn_0(int);
int main(void) { printf("%d\n", ar_fn_0(17)); return 0; }
"#,
    );
    let main_o = td.path("main.o");
    compile_c(&main_c, &main_o, &[]);

    let exe = td.path("app");
    let r = link_mold(
        &[
            main_o.to_str().unwrap(),
            ar_path.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(r.status.success());
    // (17 + 4) * 2 = 42
    assert_eq!(run_bin(&exe).trim(), "42");
}

#[test]
fn opt_r3_07_exports_trie_around_mh_execute_header() {
    let td = TestDir::new("exports_order");
    let src = td.write(
        "main.c",
        r#"
#include <stdio.h>
int A_upper_first(void) { return 1; }
int M_upper_mid(void) { return 2; }
int Z_upper_last(void) { return 3; }
int _double_under_a(void) { return 4; }
int _double_under_z(void) { return 5; }
int a_lower_first(void) { return 6; }
int z_lower_last(void) { return 7; }
int main(void) {
    printf("%d\n", A_upper_first() + M_upper_mid() + Z_upper_last()
        + _double_under_a() + _double_under_z() + a_lower_first() + z_lower_last());
    return 0;
}
"#,
    );
    let obj = td.path("main.o");
    compile_c(&src, &obj, &[]);
    let exe = td.path("app");
    let r = link_mold(
        &[obj.to_str().unwrap(), "-lSystem", "-o", exe.to_str().unwrap()],
        Some(2),
    );
    assert!(r.status.success());
    assert_eq!(run_bin(&exe).trim(), "28");

    let dyld = Command::new("dyld_info")
        .args(["-exports", exe.to_str().unwrap()])
        .output()
        .unwrap();
    let txt = String::from_utf8_lossy(&dyld.stdout);
    for sym in [
        "_A_upper_first",
        "_M_upper_mid",
        "_Z_upper_last",
        "__double_under_a",
        "__mh_execute_header",
        "__double_under_z",
        "_a_lower_first",
        "_z_lower_last",
    ] {
        assert!(
            txt.contains(sym),
            "missing '{}' in dyld_info -exports:\n{}",
            sym,
            txt
        );
    }
}

#[test]
fn opt_r3_08_dylib_exports_trie_dlsym_mixed_case() {
    let td = TestDir::new("dylib_trie");
    let lib_c = td.write(
        "lib.c",
        r#"
int A_sym(void) { return 10; }
int _U_sym(void) { return 20; }
int z_sym(void) { return 30; }
"#,
    );
    let lib_o = td.path("lib.o");
    let dylib = td.path("libmix.dylib");
    compile_c(&lib_c, &lib_o, &[]);
    let r1 = link_mold(
        &[
            "-dylib",
            "-install_name",
            dylib.to_str().unwrap(),
            lib_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            dylib.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(r1.status.success());

    let main_c = td.write(
        "main.c",
        &format!(
            r#"
#include <dlfcn.h>
#include <stdio.h>
int main(void) {{
    void *h = dlopen("{}", RTLD_NOW);
    if (!h) return 1;
    int (*f1)(void) = dlsym(h, "A_sym");
    int (*f2)(void) = dlsym(h, "_U_sym");
    int (*f3)(void) = dlsym(h, "z_sym");
    if (!f1 || !f2 || !f3) return 2;
    printf("%d\n", f1() + f2() + f3());
    return 0;
}}
"#,
            dylib.display()
        ),
    );
    let main_o = td.path("main.o");
    let exe = td.path("loader");
    compile_c(&main_c, &main_o, &[]);
    let r2 = link_mold(
        &[main_o.to_str().unwrap(), "-lSystem", "-o", exe.to_str().unwrap()],
        Some(2),
    );
    assert!(r2.status.success());
    assert_eq!(run_bin(&exe).trim(), "60");
}

#[test]
fn opt_r3_09_parallel_global_sort_over_4500_symbols_deterministic() {
    let td = TestDir::new("par_sort_4500");
    let mut obj_paths = Vec::new();
    // 10 files x 500 globals = 5,000+ symbols (exceeds 4,096 parallel-sort threshold).
    for f in 0..10 {
        let mut src = String::new();
        for i in 0..500 {
            let idx = f * 500 + i;
            let prefix = if idx % 3 == 0 { "A" } else if idx % 3 == 1 { "m" } else { "z" };
            src.push_str(&format!(
                "int {prefix}_g_{idx}(void) {{ return {}; }}\n",
                (idx % 97) + 1
            ));
        }
        let c = td.write(&format!("u{f}.c"), &src);
        let o = td.path(&format!("u{f}.o"));
        compile_c(&c, &o, &["-O0"]);
        obj_paths.push(o);
    }

    let main_c = td.write(
        "main.c",
        r#"
#include <stdio.h>
extern int A_g_0(void);
extern int m_g_2500(void);
extern int z_g_4997(void);
int main(void) {
    printf("%d\n", A_g_0() + m_g_2500() + z_g_4997());
    return 0;
}
"#,
    );
    let main_o = td.path("main.o");
    compile_c(&main_c, &main_o, &[]);
    obj_paths.push(main_o);

    let mut outputs = Vec::new();
    // Use the exact same output filename so LC_CODE_SIGNATURE's CodeDirectory identifier matches.
    let exe = td.path("app");
    for t in [1usize, 2, 4] {
        let mut args: Vec<&str> = obj_paths.iter().map(|p| p.to_str().unwrap()).collect();
        args.extend(["-lSystem", "-o", exe.to_str().unwrap()]);
        let r = link_mold(&args, Some(t));
        assert!(
            r.status.success(),
            "link failed (threads={t}): {}",
            String::from_utf8_lossy(&r.stderr)
        );
        let out = run_bin(&exe);
        assert_eq!(out.trim(), format!("{}", (0 % 97 + 1) + (2500 % 97 + 1) + (4997 % 97 + 1)));
        outputs.push(fs::read(&exe).unwrap());
    }
    assert_eq!(outputs[0], outputs[1], "threads=1 vs threads=2 binary mismatch");
    assert_eq!(outputs[1], outputs[2], "threads=2 vs threads=4 binary mismatch");
}

#[test]
fn opt_r3_10_indirect_symtab_accuracy_otool() {
    let td = TestDir::new("ind_symtab");
    let src = td.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void) {
    char *p = malloc(16);
    strcpy(p, "ok");
    puts(p);
    free(p);
    return 0;
}
"#,
    );
    let obj = td.path("main.o");
    compile_c(&src, &obj, &[]);
    let exe = td.path("app");
    let r = link_mold(
        &[obj.to_str().unwrap(), "-lSystem", "-o", exe.to_str().unwrap()],
        Some(2),
    );
    assert!(r.status.success());
    assert_eq!(run_bin(&exe).trim(), "ok");

    let otool = Command::new("otool")
        .args(["-I", exe.to_str().unwrap()])
        .output()
        .unwrap();
    let txt = String::from_utf8_lossy(&otool.stdout);
    assert!(txt.contains("Indirect symbols for (__TEXT,__stubs)"), "{}", txt);
    assert!(txt.contains("Indirect symbols for (__DATA_CONST,__got)"), "{}", txt);
}

#[test]
fn opt_r3_11_consecutive_page21_pageoff12_reloc_cache() {
    let td = TestDir::new("page_cache");
    let data_c = td.write(
        "data.c",
        r#"
int arr_a[8] = {10, 20, 30, 40, 50, 60, 70, 80};
int arr_b[8] = {1, 2, 3, 4, 5, 6, 7, 8};
const char *msg_1 = "alpha";
const char *msg_2 = "beta";
"#,
    );
    let main_c = td.write(
        "main.c",
        r#"
#include <stdio.h>
extern int arr_a[8];
extern int arr_b[8];
extern const char *msg_1;
extern const char *msg_2;
int main(void) {
    int sum = arr_a[0] + arr_a[3] + arr_a[7] + arr_b[1] + arr_b[6];
    printf("%d %s %s\n", sum, msg_1, msg_2);
    return 0;
}
"#,
    );
    let data_o = td.path("data.o");
    let main_o = td.path("main.o");
    compile_c(&data_c, &data_o, &["-O2"]);
    compile_c(&main_c, &main_o, &["-O2"]);

    let exe = td.path("app");
    let r = link_mold(
        &[
            data_o.to_str().unwrap(),
            main_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(r.status.success());
    // 10 + 40 + 80 + 2 + 7 = 139
    assert_eq!(run_bin(&exe).trim(), "139 alpha beta");
}

#[test]
fn opt_r3_12_consecutive_got_loads_external_dylib() {
    let td = TestDir::new("got_cache");
    let lib_c = td.write(
        "lib.c",
        r#"
int g_one = 100;
int g_two = 200;
int g_three = 300;
int add_all(void) { return g_one + g_two + g_three; }
"#,
    );
    let lib_o = td.path("lib.o");
    let dylib = td.path("libg.dylib");
    compile_c(&lib_c, &lib_o, &["-O2"]);
    let r1 = link_mold(
        &[
            "-dylib",
            "-install_name",
            dylib.to_str().unwrap(),
            lib_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            dylib.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(r1.status.success());

    let main_c = td.write(
        "main.c",
        r#"
#include <stdio.h>
extern int g_one, g_two, g_three;
extern int add_all(void);
int main(void) {
    g_one += 1;
    g_two += 2;
    g_three += 3;
    printf("%d %d\n", g_one + g_two + g_three, add_all());
    return 0;
}
"#,
    );
    let main_o = td.path("main.o");
    let exe = td.path("app");
    compile_c(&main_c, &main_o, &["-O2"]);
    let r2 = link_mold(
        &[
            main_o.to_str().unwrap(),
            dylib.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(r2.status.success());
    assert_eq!(run_bin(&exe).trim(), "606 606");
}

#[test]
fn opt_r3_13_consecutive_tlvp_loads_multi_thread() {
    let td = TestDir::new("tlvp_cache");
    let src = td.write(
        "tls.c",
        r#"
#include <pthread.h>
#include <stdio.h>
_Thread_local int tls_a = 10;
_Thread_local int tls_b = 20;
_Thread_local long tls_c = 30;
static void *worker(void *arg) {
    int id = *(int *)arg;
    tls_a += id;
    tls_b += id * 2;
    tls_c += id * 3;
    return (void *)(long)(tls_a + tls_b + tls_c);
}
int main(void) {
    pthread_t t1, t2;
    int id1 = 1, id2 = 5;
    void *r1 = NULL, *r2 = NULL;
    pthread_create(&t1, NULL, worker, &id1);
    pthread_create(&t2, NULL, worker, &id2);
    pthread_join(t1, &r1);
    pthread_join(t2, &r2);
    printf("%ld %ld %ld\n", (long)r1, (long)r2, (long)(tls_a + tls_b + tls_c));
    return 0;
}
"#,
    );
    let obj = td.path("tls.o");
    compile_c(&src, &obj, &["-O2"]);
    let exe = td.path("app");
    let r = link_mold(
        &[obj.to_str().unwrap(), "-lSystem", "-o", exe.to_str().unwrap()],
        Some(2),
    );
    assert!(r.status.success());
    // t1: 60 + 6 = 66; t2: 60 + 30 = 90; main: 60
    assert_eq!(run_bin(&exe).trim(), "66 90 60");
}

#[test]
fn opt_r3_14_multisegment_zerofill_only_obj_and_codesign() {
    let td = TestDir::new("zerofill_obj");
    let zf_c = td.write(
        "zf.c",
        r#"
char big_bss[65536];
int big_common;
"#,
    );
    let main_c = td.write(
        "main.c",
        r#"
#include <stdio.h>
extern char big_bss[65536];
extern int big_common;
int main(void) {
    big_bss[0] = 7;
    big_bss[65535] = 9;
    big_common = 26;
    printf("%d\n", big_bss[0] + big_bss[65535] + big_common);
    return 0;
}
"#,
    );
    let plist = td.write("info.plist", "<plist><dict><key>K</key><string>V</string></dict></plist>");
    let zf_o = td.path("zf.o");
    let main_o = td.path("main.o");
    compile_c(&zf_c, &zf_o, &["-fcommon"]);
    compile_c(&main_c, &main_o, &["-fcommon"]);

    let exe = td.path("app");
    let r = link_mold(
        &[
            "-sectcreate",
            "__TEXT",
            "__info_plist",
            plist.to_str().unwrap(),
            zf_o.to_str().unwrap(),
            main_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(r.status.success());
    assert_eq!(run_bin(&exe).trim(), "42");

    let cs = Command::new("codesign")
        .args(["--verify", "--strict", exe.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        cs.status.success(),
        "codesign verify failed: {}",
        String::from_utf8_lossy(&cs.stderr)
    );
}

#[test]
fn opt_r3_15_weak_strong_override_zero_clone_path() {
    let td = TestDir::new("weak_override");
    let w1_c = td.write(
        "w1.c",
        "__attribute__((weak)) int pick_me(void) { return 1; }\n",
    );
    let w2_c = td.write(
        "w2.c",
        "__attribute__((weak)) int pick_me(void) { return 2; }\n",
    );
    let s_c = td.write("s.c", "int pick_me(void) { return 99; }\n");
    let main_c = td.write(
        "main.c",
        r#"
#include <stdio.h>
extern int pick_me(void);
int main(void) { printf("%d\n", pick_me()); return 0; }
"#,
    );
    let w1_o = td.path("w1.o");
    let w2_o = td.path("w2.o");
    let s_o = td.path("s.o");
    let main_o = td.path("main.o");
    compile_c(&w1_c, &w1_o, &[]);
    compile_c(&w2_c, &w2_o, &[]);
    compile_c(&s_c, &s_o, &[]);
    compile_c(&main_c, &main_o, &[]);

    let exe = td.path("app");
    let r = link_mold(
        &[
            w1_o.to_str().unwrap(),
            w2_o.to_str().unwrap(),
            s_o.to_str().unwrap(),
            main_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(r.status.success());
    assert_eq!(run_bin(&exe).trim(), "99");
}

#[test]
fn opt_r3_16_reverse_ordered_alias_chain() {
    let td = TestDir::new("rev_alias_chain");
    let def_c = td.write("def.c", "int orig_fn(int x) { return x + 30; }\n");
    let main_c = td.write(
        "main.c",
        r#"
#include <stdio.h>
extern int a2_fn(int x);
int main(void) { printf("%d\n", a2_fn(12)); return 0; }
"#,
    );
    let def_o = td.path("def.o");
    let main_o = td.path("main.o");
    compile_c(&def_c, &def_o, &[]);
    compile_c(&main_c, &main_o, &[]);

    let exe = td.path("app");
    let r = link_mold(
        &[
            "-dead_strip",
            "-alias",
            "_a1_fn",
            "_a2_fn",
            "-alias",
            "_orig_fn",
            "_a1_fn",
            def_o.to_str().unwrap(),
            main_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(
        r.status.success(),
        "reverse alias chain link failed: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert_eq!(run_bin(&exe).trim(), "42");
}

#[test]
fn opt_r3_17_alias_targeting_dylib_symbol_and_chain() {
    let td = TestDir::new("alias_dylib");
    let main_c = td.write(
        "main.c",
        r#"
#include <stddef.h>
extern int my_puts2(const char *);
extern size_t my_strlen(const char *);
int (*global_puts)(const char *) = my_puts2;
int main(void) {
    global_puts("alias_dylib_ok");
    return my_strlen("hello") == 5 ? 0 : 1;
}
"#,
    );
    let main_o = td.path("main.o");
    compile_c(&main_c, &main_o, &[]);

    let exe = td.path("app");
    let r = link_mold(
        &[
            "-alias",
            "_my_puts1",
            "_my_puts2",
            "-alias",
            "_puts",
            "_my_puts1",
            "-alias",
            "_strlen",
            "_my_strlen",
            main_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(
        r.status.success(),
        "alias dylib link failed: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert_eq!(run_bin(&exe).trim(), "alias_dylib_ok");
}

#[test]
fn opt_r3_18_alias_targeting_lazy_archive_member() {
    let td = TestDir::new("alias_archive");
    let dep_c = td.write("dep.c", "int ar_dep(void) { return 70; }\n");
    let ar1_c = td.write(
        "ar1.c",
        "extern int ar_dep(void);\nint ar_orig(void) { return ar_dep() + 7; }\n",
    );
    let main_c = td.write(
        "main.c",
        r#"
#include <stdio.h>
extern int ar_alias(void);
int main(void) { printf("%d\n", ar_alias()); return 0; }
"#,
    );
    let dep_o = td.path("dep.o");
    let ar1_o = td.path("ar1.o");
    let main_o = td.path("main.o");
    compile_c(&dep_c, &dep_o, &[]);
    compile_c(&ar1_c, &ar1_o, &[]);
    compile_c(&main_c, &main_o, &[]);

    let ar_path = td.path("libar.a");
    let ar_status = Command::new("ar")
        .args(["rcs"])
        .arg(&ar_path)
        .arg(&ar1_o)
        .arg(&dep_o)
        .status()
        .unwrap();
    assert!(ar_status.success());

    let exe = td.path("app");
    let r = link_mold(
        &[
            "-alias",
            "_ar_orig",
            "_ar_alias",
            main_o.to_str().unwrap(),
            ar_path.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(
        r.status.success(),
        "alias archive link failed: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert_eq!(run_bin(&exe).trim(), "77");
}

#[test]
fn opt_r3_19_cyclic_aliases_terminate_cleanly() {
    let td = TestDir::new("alias_cycle");
    let main_c = td.write(
        "main.c",
        "extern int cyc_a(void);\nint main(void) { return cyc_a(); }\n",
    );
    let main_o = td.path("main.o");
    compile_c(&main_c, &main_o, &[]);

    let exe = td.path("app");
    let r = link_mold(
        &[
            "-alias",
            "_cyc_a",
            "_cyc_b",
            "-alias",
            "_cyc_b",
            "_cyc_a",
            main_o.to_str().unwrap(),
            "-lSystem",
            "-o",
            exe.to_str().unwrap(),
        ],
        Some(2),
    );
    assert!(!r.status.success(), "cyclic undefined aliases should error cleanly");
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(
        err.contains("_cyc_a"),
        "expected undefined symbol diagnostic for _cyc_a, got:\n{}",
        err
    );
}
