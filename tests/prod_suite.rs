//! Production Readiness Verification Suite (`mac-mold v1.0.0`, 14 tests):
//!  1. dsymutil + atos on C (`clang -g`)
//!  2. dsymutil + atos on C with static `.a` archive (`clang -g` + `ar rcs`)
//!  3. dsymutil + atos on Rust (`rustc -g`)
//!  4. ARM64 Branch Islands / Range Extension Thunks (`MAC_MOLD_THUNK_THRESHOLD=4096`)
//!  5. `-sectcreate __TEXT __info_plist <plist>`
//!  6. `-bundle` (`MH_BUNDLE`) loaded via `dlopen`/`dlsym`
//!  7. `-alias` & `-alias_list`
//!  8. `-order_file` verified via `nm -n`
//!  9. `-map <path>` link map output
//! 10. `-headerpad_max_install_names` + `install_name_tool -add_rpath` / `-change` + re-sign
//! 11. `codesign --force --sign - --entitlements <plist>` + `--verify --strict --deep`
//! 12. `strip -S` & `strip -x` + re-sign + execute
//! 13. Fuzz / malformed input + LLVM bitcode safety (0 panics)
//! 14. CLI `--help` & `--version` (`1.0.0`)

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
            "mac_mold_prod_{}_{}_{}",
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

    fn write_bytes(&self, name: &str, content: &[u8]) -> PathBuf {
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

fn symbol_addr_hex(bin: &Path, sym_substr: &str) -> String {
    let nm = Command::new("nm").arg(bin).output().expect("nm failed");
    assert!(nm.status.success());
    let stdout = String::from_utf8_lossy(&nm.stdout);
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[1] == "T" && parts[2].contains(sym_substr) {
            return format!("0x{}", parts[0]);
        }
    }
    panic!("symbol '{}' not found in nm output:\n{}", sym_substr, stdout);
}

fn run_dsymutil_and_atos(bin: &Path, dsym_dir: &Path, addr_hex: &str) -> String {
    let ds = Command::new("dsymutil")
        .arg(bin)
        .arg("-o")
        .arg(dsym_dir)
        .output()
        .expect("dsymutil failed");
    assert!(
        ds.status.success(),
        "dsymutil failed:\nstderr:\n{}\nstdout:\n{}",
        String::from_utf8_lossy(&ds.stderr),
        String::from_utf8_lossy(&ds.stdout)
    );
    let ds_err = String::from_utf8_lossy(&ds.stderr);
    assert!(
        !ds_err.contains("warning:") && !ds_err.contains("error:"),
        "dsymutil emitted warnings/errors:\n{}",
        ds_err
    );

    let bin_name = bin.file_name().unwrap().to_str().unwrap();
    let dwarf_file = dsym_dir
        .join("Contents/Resources/DWARF")
        .join(bin_name);
    assert!(
        dwarf_file.is_file(),
        "missing DWARF file at {}",
        dwarf_file.display()
    );

    let atos = Command::new("atos")
        .arg("-o")
        .arg(&dwarf_file)
        .args(["-l", "0x100000000", addr_hex])
        .output()
        .expect("atos failed");
    assert!(
        atos.status.success(),
        "atos failed:\n{}",
        String::from_utf8_lossy(&atos.stderr)
    );
    String::from_utf8_lossy(&atos.stdout).trim().to_string()
}

// ============================================================================
// 1-3. dsymutil + atos (C, C archive, Rust)
// ============================================================================

#[test]
fn prod_01_dsymutil_atos_c() {
    let d = TestDir::new("dsym_c");
    let src = d.write(
        "probe_c.c",
        "#include <stdio.h>\n\n__attribute__((noinline))\nint compute_val(int x) {\n    return x * 3 + 1;\n}\n\nint main(void) {\n    printf(\"dsym_c=%d\\n\", compute_val(10));\n    return 0;\n}\n",
    );
    let obj = d.path("probe_c.o");
    let bin = d.path("probe_c");
    let dsym = d.path("probe_c.dSYM");
    compile_c(&src, &obj, &["-g", "-O0"]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "dsym_c=31");

    let main_addr = symbol_addr_hex(&bin, "_main");
    let helper_addr = symbol_addr_hex(&bin, "_compute_val");

    let main_atos = run_dsymutil_and_atos(&bin, &dsym, &main_addr);
    assert!(
        main_atos.contains("probe_c.c:"),
        "expected probe_c.c:<line> for _main, got: {}",
        main_atos
    );

    let atos2 = Command::new("atos")
        .arg("-o")
        .arg(dsym.join("Contents/Resources/DWARF/probe_c"))
        .args(["-l", "0x100000000", &helper_addr])
        .output()
        .unwrap();
    let helper_atos = String::from_utf8_lossy(&atos2.stdout);
    assert!(
        helper_atos.contains("compute_val") && helper_atos.contains("probe_c.c:"),
        "expected compute_val + probe_c.c:<line>, got: {}",
        helper_atos
    );
}

#[test]
fn prod_02_dsymutil_atos_c_archive() {
    let d = TestDir::new("dsym_ar");
    let h_src = d.write(
        "ar_helper.c",
        "int ar_helper_add(int a, int b) {\n    return a + b;\n}\n",
    );
    let m_src = d.write(
        "main.c",
        "#include <stdio.h>\nextern int ar_helper_add(int, int);\nint main(void) {\n    printf(\"dsym_ar=%d\\n\", ar_helper_add(20, 22));\n    return 0;\n}\n",
    );
    let ho = d.path("ar_helper.o");
    let mo = d.path("main.o");
    let ar = d.path("libarhelper.a");
    let bin = d.path("probe_ar");
    let dsym = d.path("probe_ar.dSYM");
    compile_c(&h_src, &ho, &["-g", "-O0"]);
    compile_c(&m_src, &mo, &["-g", "-O0"]);
    make_archive(&ar, &[&ho]);
    link_ok(&bin, &[mo.to_str().unwrap(), ar.to_str().unwrap()]);
    run_expect(&bin, &[], "dsym_ar=42");

    let helper_addr = symbol_addr_hex(&bin, "_ar_helper_add");
    let atos_out = run_dsymutil_and_atos(&bin, &dsym, &helper_addr);
    assert!(
        atos_out.contains("ar_helper_add") && atos_out.contains("ar_helper.c:"),
        "expected ar_helper_add in ar_helper.c:<line>, got: {}",
        atos_out
    );
}

#[test]
fn prod_03_dsymutil_atos_rust() {
    let d = TestDir::new("dsym_rs");
    let src = d.write(
        "probe_rs.rs",
        "#[inline(never)]\n#[no_mangle]\npub extern \"C\" fn rust_debug_fn(x: i32) -> i32 {\n    x * 2 + 2\n}\n\nfn main() {\n    println!(\"dsym_rs={}\", rust_debug_fn(20));\n}\n",
    );
    let bin = d.path("probe_rs");
    let dsym = d.path("probe_rs.dSYM");
    let linker = d.safe_linker();
    let out = Command::new("rustc")
        .env("MAC_MOLD_THREADS", "2")
        .args(["--edition", "2021", "-g", "-C", "save-temps"])
        .arg(&src)
        .arg("-C")
        .arg(format!("linker={}", linker.display()))
        .arg("-o")
        .arg(&bin)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rustc -g failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    verify_codesign(&bin);
    run_expect(&bin, &[], "dsym_rs=42");

    let fn_addr = symbol_addr_hex(&bin, "_rust_debug_fn");
    let atos_out = run_dsymutil_and_atos(&bin, &dsym, &fn_addr);
    assert!(
        atos_out.contains("probe_rs.rs:"),
        "expected probe_rs.rs:<line>, got: {}",
        atos_out
    );
}

// ============================================================================
// 4. ARM64 Branch Islands / Range Extension Thunks
// ============================================================================

#[test]
fn prod_04_arm64_branch_islands_thunks() {
    let d = TestDir::new("thunks");
    // Generate >8KB of code between caller and callee so MAC_MOLD_THUNK_THRESHOLD=4096 triggers thunks!
    let mut pad_code = String::from("int callee_target(int x) { return x * 3 + 7; }\n");
    for i in 0..200 {
        pad_code.push_str(&format!(
            "__attribute__((noinline, used)) int pad_fn_{i}(int x) {{ return x + {i} + (x ^ {i}) + ((x * 3) >> 1); }}\n"
        ));
    }
    pad_code.push_str(
        "#include <stdio.h>\nint main(void) { printf(\"thunk=%d\\n\", callee_target(11)); return 0; }\n",
    );
    let src = d.write("thunks.c", &pad_code);
    let obj = d.path("thunks.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &["-O0"]);
    link_ok_env(
        &bin,
        &[obj.to_str().unwrap()],
        &[("MAC_MOLD_THUNK_THRESHOLD", "4096")],
    );
    run_expect(&bin, &[], "thunk=40");
}

// ============================================================================
// 5. -sectcreate __TEXT __info_plist
// ============================================================================

#[test]
fn prod_05_sectcreate_info_plist() {
    let d = TestDir::new("sectcreate");
    let plist = d.write(
        "Info.plist",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.macmold.prodtest</string>
</dict>
</plist>
"#,
    );
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void){ printf(\"plist=ok\\n\"); return 0; }\n",
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(
        &bin,
        &[
            obj.to_str().unwrap(),
            "-sectcreate",
            "__TEXT",
            "__info_plist",
            plist.to_str().unwrap(),
        ],
    );
    let ot = Command::new("otool")
        .args(["-P"])
        .arg(&bin)
        .output()
        .unwrap();
    let ot_str = String::from_utf8_lossy(&ot.stdout);
    assert!(
        ot.status.success() && ot_str.contains("com.macmold.prodtest"),
        "otool -P did not show embedded Info.plist:\n{}",
        ot_str
    );
    run_expect(&bin, &[], "plist=ok");
}

// ============================================================================
// 6. -bundle (MH_BUNDLE) loaded via dlopen/dlsym
// ============================================================================

#[test]
fn prod_06_mh_bundle_dlopen() {
    let d = TestDir::new("bundle");
    let b_src = d.write("plug.c", "int bundle_entry(int x) { return x * 5 + 2; }\n");
    let h_src = d.write(
        "host.c",
        r#"
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
    int (*fn)(int) = (int (*)(int))dlsym(h, "bundle_entry");
    if (!fn) { fprintf(stderr, "dlsym: %s\n", dlerror()); return 1; }
    printf("bundle=%d\n", fn(8));
    dlclose(h);
    return 0;
}
"#,
    );
    let bo = d.path("plug.o");
    let ho = d.path("host.o");
    let bundle = d.path("plug.bundle");
    let host = d.path("host");
    compile_c(&b_src, &bo, &["-fPIC"]);
    compile_c(&h_src, &ho, &[]);
    link_ok(&bundle, &["-bundle", bo.to_str().unwrap()]);
    let hv = String::from_utf8_lossy(
        &Command::new("otool")
            .args(["-hv"])
            .arg(&bundle)
            .output()
            .unwrap()
            .stdout,
    )
    .to_string();
    assert!(hv.contains("BUNDLE"), "expected MH_BUNDLE in otool -hv:\n{}", hv);
    link_ok(&host, &[ho.to_str().unwrap()]);
    run_expect(&host, &[bundle.to_str().unwrap()], "bundle=42");
}

// ============================================================================
// 7. -alias & -alias_list
// ============================================================================

#[test]
fn prod_07_alias_and_alias_list() {
    let d = TestDir::new("alias");
    let lib_src = d.write(
        "lib.c",
        "int real_fn(int x) { return x + 10; }\nint other_fn(int x) { return x * 2; }\n",
    );
    let main_src = d.write(
        "main.c",
        "#include <stdio.h>\nextern int aliased_fn(int);\nextern int list_aliased_fn(int);\nint main(void){ printf(\"alias=%d,%d\\n\", aliased_fn(5), list_aliased_fn(6)); return 0; }\n",
    );
    let alias_list = d.write("aliases.txt", "# comment\n_other_fn _list_aliased_fn\n");
    let lo = d.path("lib.o");
    let mo = d.path("main.o");
    let bin = d.path("app");
    compile_c(&lib_src, &lo, &[]);
    compile_c(&main_src, &mo, &[]);
    link_ok(
        &bin,
        &[
            lo.to_str().unwrap(),
            mo.to_str().unwrap(),
            "-alias",
            "_real_fn",
            "_aliased_fn",
            "-alias_list",
            alias_list.to_str().unwrap(),
        ],
    );
    let nm = String::from_utf8_lossy(&Command::new("nm").arg(&bin).output().unwrap().stdout)
        .to_string();
    assert!(nm.contains("_aliased_fn"), "missing _aliased_fn in nm:\n{}", nm);
    assert!(
        nm.contains("_list_aliased_fn"),
        "missing _list_aliased_fn in nm:\n{}",
        nm
    );
    run_expect(&bin, &[], "alias=15,12");
}

// ============================================================================
// 8. -order_file
// ============================================================================

#[test]
fn prod_08_order_file_layout() {
    let d = TestDir::new("order");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
__attribute__((noinline)) int fn_c(void) { return 3; }
__attribute__((noinline)) int fn_a(void) { return 1; }
__attribute__((noinline)) int fn_b(void) { return 2; }
int main(void) { printf("ord=%d\n", fn_a() + fn_b() + fn_c()); return 0; }
"#,
    );
    let order = d.write("order.txt", "# custom order\n_fn_b\n_fn_c\n_fn_a\n");
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(
        &bin,
        &[
            obj.to_str().unwrap(),
            "-order_file",
            order.to_str().unwrap(),
        ],
    );
    run_expect(&bin, &[], "ord=6");

    let nm = String::from_utf8_lossy(
        &Command::new("nm")
            .args(["-n"])
            .arg(&bin)
            .output()
            .unwrap()
            .stdout,
    )
    .to_string();
    let pos_b = nm.find(" _fn_b").expect("missing _fn_b");
    let pos_c = nm.find(" _fn_c").expect("missing _fn_c");
    let pos_a = nm.find(" _fn_a").expect("missing _fn_a");
    assert!(
        pos_b < pos_c && pos_c < pos_a,
        "expected _fn_b < _fn_c < _fn_a in nm -n:\n{}",
        nm
    );
}

// ============================================================================
// 9. -map <path>
// ============================================================================

#[test]
fn prod_09_link_map_file() {
    let d = TestDir::new("map");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void){ printf(\"map=ok\\n\"); return 0; }\n",
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    let map = d.path("app.map");
    compile_c(&src, &obj, &[]);
    link_ok(
        &bin,
        &[obj.to_str().unwrap(), "-map", map.to_str().unwrap()],
    );
    let content = fs::read_to_string(&map).expect("map file missing");
    assert!(content.contains("# Sections:"), "missing # Sections:");
    assert!(content.contains("# Symbols:"), "missing # Symbols:");
    assert!(content.contains("__text"), "missing __text");
    assert!(content.contains("_main"), "missing _main");
    run_expect(&bin, &[], "map=ok");
}

// ============================================================================
// 10. -headerpad_max_install_names + install_name_tool
// ============================================================================

#[test]
fn prod_10_headerpad_and_install_name_tool() {
    let d = TestDir::new("intool");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void){ printf(\"intool=ok\\n\"); return 0; }\n",
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(
        &bin,
        &["-headerpad_max_install_names", obj.to_str().unwrap()],
    );

    let int1 = Command::new("install_name_tool")
        .args(["-add_rpath", "/tmp/prod_rpath_test"])
        .arg(&bin)
        .output()
        .expect("install_name_tool failed");
    assert!(
        int1.status.success(),
        "install_name_tool -add_rpath failed:\n{}",
        String::from_utf8_lossy(&int1.stderr)
    );

    let resign = Command::new("codesign")
        .args(["--force", "--sign", "-"])
        .arg(&bin)
        .output()
        .unwrap();
    assert!(
        resign.status.success(),
        "codesign re-sign failed:\n{}",
        String::from_utf8_lossy(&resign.stderr)
    );
    verify_codesign(&bin);

    let ol = String::from_utf8_lossy(
        &Command::new("otool")
            .args(["-l"])
            .arg(&bin)
            .output()
            .unwrap()
            .stdout,
    )
    .to_string();
    assert!(
        ol.contains("/tmp/prod_rpath_test"),
        "added rpath missing from otool -l"
    );
    run_expect(&bin, &[], "intool=ok");
}

// ============================================================================
// 11. codesign --force --sign - --entitlements
// ============================================================================

#[test]
fn prod_11_codesign_resign_with_entitlements() {
    let d = TestDir::new("entitle");
    let ent = d.write(
        "ent.plist",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
"#,
    );
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void){ printf(\"ent=ok\\n\"); return 0; }\n",
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);

    let sign = Command::new("codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(&ent)
        .arg(&bin)
        .output()
        .unwrap();
    assert!(
        sign.status.success(),
        "codesign --entitlements failed:\n{}",
        String::from_utf8_lossy(&sign.stderr)
    );

    let ver = Command::new("codesign")
        .args(["--verify", "--strict", "--deep"])
        .arg(&bin)
        .output()
        .unwrap();
    assert!(
        ver.status.success(),
        "codesign --verify --deep failed:\n{}",
        String::from_utf8_lossy(&ver.stderr)
    );
    run_expect(&bin, &[], "ent=ok");
}

// ============================================================================
// 12. strip -S & strip -x + re-sign + execute
// ============================================================================

#[test]
fn prod_12_apple_strip_s_and_x_resign() {
    let d = TestDir::new("strip_tool");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\n__attribute__((noinline)) static int loc_fn(void){ return 42; }\nint main(void){ printf(\"strip=%d\\n\", loc_fn()); return 0; }\n",
    );
    let obj = d.path("main.o");
    let bin_s = d.path("app_s");
    let bin_x = d.path("app_x");
    compile_c(&src, &obj, &["-g"]);
    link_ok(&bin_s, &[obj.to_str().unwrap()]);
    link_ok(&bin_x, &[obj.to_str().unwrap()]);

    for (flag, bin) in [("-S", &bin_s), ("-x", &bin_x)] {
        let st = Command::new("strip")
            .arg(flag)
            .arg(bin)
            .output()
            .unwrap();
        assert!(
            st.status.success(),
            "strip {} failed:\n{}",
            flag,
            String::from_utf8_lossy(&st.stderr)
        );
        let rs = Command::new("codesign")
            .args(["--force", "--sign", "-"])
            .arg(bin)
            .output()
            .unwrap();
        assert!(rs.status.success());
        verify_codesign(bin);
        run_expect(bin, &[], "strip=42");
    }
}

// ============================================================================
// 13. Fuzz / malformed input + LLVM bitcode safety (0 panics)
// ============================================================================

#[test]
fn prod_13_malformed_and_bitcode_inputs_never_panic() {
    let d = TestDir::new("fuzz");
    let out_bin = d.path("never_created");

    // 1. Raw LLVM bitcode magic
    let bc = d.write_bytes("lto.o", b"BC\xc0\xde\x00\x00\x00\x00\x00\x00\x00\x00");
    let r_bc = link_raw_env(&out_bin, &[bc.to_str().unwrap()], &[]);
    assert!(!r_bc.status.success());
    let err_bc = String::from_utf8_lossy(&r_bc.stderr);
    assert!(
        !err_bc.contains("panicked at"),
        "mac-mold panicked on bitcode:\n{}",
        err_bc
    );
    assert!(
        err_bc.to_lowercase().contains("bitcode") || err_bc.to_lowercase().contains("lto"),
        "expected clear bitcode message, got:\n{}",
        err_bc
    );

    // 2. Truncated Mach-O, corrupt archive, corrupt fat, corrupt tbd
    let cases: &[(&str, &[u8])] = &[
        ("trunc_macho.o", &[0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01]),
        ("bad_ar.a", b"!<arch>\nBROKEN_MEMBER_HEADER"),
        ("bad_fat.dylib", &[0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x99]),
        ("bad.tbd", b"--- !tapi-tbd\n[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["),
    ];
    for &(name, data) in cases {
        let p = d.write_bytes(name, data);
        let res = link_raw_env(&out_bin, &[p.to_str().unwrap()], &[]);
        assert!(!res.status.success(), "{} must fail cleanly", name);
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            !stderr.contains("panicked at") && !stderr.contains("SIGSEGV"),
            "mac-mold panicked/crashed on {}:\n{}",
            name,
            stderr
        );
    }
}

// ============================================================================
// 14. CLI --help & --version (1.0.0)
// ============================================================================

#[test]
fn prod_14_cli_help_and_version_1_0_0() {
    let ver = Command::new(mac_mold_bin())
        .arg("--version")
        .output()
        .unwrap();
    assert!(ver.status.success());
    let ver_str = format!(
        "{}{}",
        String::from_utf8_lossy(&ver.stdout),
        String::from_utf8_lossy(&ver.stderr)
    );
    assert!(
        ver_str.contains("1.0.0"),
        "expected version 1.0.0, got: {}",
        ver_str
    );

    let help = Command::new(mac_mold_bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_str = format!(
        "{}{}",
        String::from_utf8_lossy(&help.stdout),
        String::from_utf8_lossy(&help.stderr)
    );
    assert!(
        help_str.contains("mac-mold") && help_str.contains("-o"),
        "unexpected --help output:\n{}",
        help_str
    );
}
