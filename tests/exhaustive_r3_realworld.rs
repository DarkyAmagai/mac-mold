//! Exhaustive Round 3 — Real-World Rust, C++, ObjC & Structural Invariant Tests (50 tests):
//!  1. Rust real-world edge cases (16 tests: r3_01..r3_16)
//!  2. C++ real-world edge cases (12 tests: r3_17..r3_28)
//!  3. Objective-C real-world edge cases (8 tests: r3_29..r3_36)
//!  4. Linker robustness, filesystem, CLI & structural invariants (14 tests: r3_37..r3_50)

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
            .expect("xcrun --show-sdk-path failed");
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

    /// Create a space-free symlink to mac-mold inside temp dir for `rustc -C linker=...`.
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

fn compile_objc(src: &Path, obj: &Path, extra: &[&str]) {
    let mut cmd = Command::new("clang");
    cmd.args(["-arch", "arm64", "-fobjc-arc", "-c"]);
    cmd.args(extra);
    cmd.arg(src).arg("-o").arg(obj);
    let out = cmd.output().expect("clang objc failed");
    assert!(
        out.status.success(),
        "clang objc failed on {}:\n{}",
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

fn rustc_link_ok(d: &TestDir, src: &Path, out_bin: &Path, extra: &[&str]) {
    let linker = d.safe_linker();
    let mut cmd = Command::new("rustc");
    cmd.env("MAC_MOLD_THREADS", "2");
    cmd.args(["--edition", "2021"]);
    cmd.arg(src);
    cmd.arg("-C").arg(format!("linker={}", linker.display()));
    cmd.args(extra);
    cmd.arg("-o").arg(out_bin);
    let out = cmd.output().expect("rustc spawn failed");
    assert!(
        out.status.success(),
        "rustc failed on {}:\nstderr:\n{}\nstdout:\n{}",
        src.display(),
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
        .expect("codesign spawn failed");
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

fn tool_stdout(tool: &str, args: &[&str], bin: &Path) -> String {
    let out = Command::new(tool)
        .args(args)
        .arg(bin)
        .output()
        .expect("tool failed");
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
// 1. Rust real-world edge cases (16 tests)
// ============================================================================

#[test]
fn r3_01_rust_no_mangle_and_export_name() {
    let d = TestDir::new("rs_exp");
    let src = d.write(
        "lib.rs",
        r#"
#[no_mangle]
pub extern "C" fn rust_plain_fn(x: i32) -> i32 { x + 1 }

#[export_name = "custom_rust_sym"]
pub extern "C" fn internal_name(x: i32) -> i32 { x * 10 }
"#,
    );
    let dylib = d.path("librsexp.dylib");
    rustc_link_ok(
        &d,
        &src,
        &dylib,
        &[
            "--crate-type",
            "cdylib",
            "-C",
            "link-arg=-Wl,-install_name,@rpath/librsexp.dylib",
        ],
    );
    let exp = tool_stdout("dyld_info", &["-exports"], &dylib);
    assert!(exp.contains("_rust_plain_fn"), "missing _rust_plain_fn");
    assert!(exp.contains("_custom_rust_sym"), "missing _custom_rust_sym");
}

#[test]
fn r3_02_rust_link_section_start_end() {
    let d = TestDir::new("rs_lsec");
    let src = d.write(
        "main.rs",
        r#"
#[used]
#[link_section = "__DATA,__rustsec"]
static ITEM_A: u64 = 111;

#[used]
#[link_section = "__DATA,__rustsec"]
static ITEM_B: u64 = 222;

extern "C" {
    #[link_name = "\x01section$start$__DATA$__rustsec"]
    static SEC_START: u64;
    #[link_name = "\x01section$end$__DATA$__rustsec"]
    static SEC_END: u64;
}

fn main() {
    let mut sum = 0u64;
    let mut p = unsafe { &SEC_START as *const u64 };
    let end = unsafe { &SEC_END as *const u64 };
    while p < end {
        sum += unsafe { *p };
        p = unsafe { p.add(1) };
    }
    println!("rustsec={}", sum);
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &[]);
    run_expect(&bin, &[], "rustsec=333");
}

#[test]
fn r3_03_rust_thread_local_drop() {
    let d = TestDir::new("rs_tldrop");
    let src = d.write(
        "main.rs",
        r#"
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

static DROPS: AtomicUsize = AtomicUsize::new(0);

struct Guard(u32);
impl Drop for Guard {
    fn drop(&mut self) {
        DROPS.fetch_add(self.0 as usize, Ordering::SeqCst);
    }
}

thread_local! {
    static TL_GUARD: Guard = Guard(10);
}

fn main() {
    let t1 = thread::spawn(|| TL_GUARD.with(|g| g.0));
    let t2 = thread::spawn(|| TL_GUARD.with(|g| g.0));
    let s = t1.join().unwrap() + t2.join().unwrap();
    println!("tldrop={},{}", s, DROPS.load(Ordering::SeqCst));
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &[]);
    run_expect(&bin, &[], "tldrop=20,20");
}

#[test]
fn r3_04_rust_nested_3deep_catch_unwind() {
    let d = TestDir::new("rs_unwind3");
    let src = d.write(
        "main.rs",
        r#"
use std::panic;

fn main() {
    let prev = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let r1 = panic::catch_unwind(|| {
        let r2 = panic::catch_unwind(|| {
            let r3 = panic::catch_unwind(|| {
                panic!("lvl3");
            });
            let m3 = *r3.unwrap_err().downcast_ref::<&str>().unwrap();
            panic!("{}", format!("{}>lvl2", m3));
        });
        let m2 = r2.unwrap_err().downcast_ref::<String>().unwrap().clone();
        panic!("{}", format!("{}>lvl1", m2));
    });
    panic::set_hook(prev);
    let m1 = r1.unwrap_err().downcast_ref::<String>().unwrap().clone();
    println!("nested={}", m1);
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &[]);
    run_expect(&bin, &[], "nested=lvl3>lvl2>lvl1");
}

#[test]
fn r3_05_rust_sync_primitives() {
    let d = TestDir::new("rs_sync");
    let src = d.write(
        "main.rs",
        r#"
use std::sync::{mpsc, Arc, Barrier, OnceLock, RwLock};
use std::thread;

static ONCE: OnceLock<u32> = OnceLock::new();

fn main() {
    let bar = Arc::new(Barrier::new(2));
    let rw = Arc::new(RwLock::new(10u32));
    let (tx, rx) = mpsc::channel();

    let bar2 = Arc::clone(&bar);
    let rw2 = Arc::clone(&rw);
    let t = thread::spawn(move || {
        ONCE.get_or_init(|| 7);
        *rw2.write().unwrap() += 5;
        bar2.wait();
        tx.send(*rw2.read().unwrap()).unwrap();
    });
    bar.wait();
    let v = rx.recv().unwrap();
    t.join().unwrap();
    println!("sync={},{}", ONCE.get().unwrap(), v);
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &[]);
    run_expect(&bin, &[], "sync=7,15");
}

#[test]
fn r3_06_rust_collections_btreemap_vecdeque() {
    let d = TestDir::new("rs_coll");
    let src = d.write(
        "main.rs",
        r#"
use std::collections::{BTreeMap, VecDeque};

fn main() {
    let mut m = BTreeMap::new();
    m.insert("b", 2);
    m.insert("a", 1);
    m.insert("c", 3);
    let mut q = VecDeque::new();
    for (&k, &v) in &m {
        q.push_back(format!("{}={}", k, v));
    }
    let first = q.pop_front().unwrap();
    let last = q.pop_back().unwrap();
    println!("coll:{},{}", first, last);
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &[]);
    run_expect(&bin, &[], "coll:a=1,c=3");
}

#[test]
fn r3_07_rust_large_match_jump_table() {
    let d = TestDir::new("rs_match");
    let src = d.write(
        "main.rs",
        r#"
#[inline(never)]
fn table_eval(x: u32) -> u32 {
    match x {
        0 => 11, 1 => 22, 2 => 33, 3 => 44, 4 => 55, 5 => 66,
        6 => 77, 7 => 88, 8 => 99, 9 => 110, 10 => 121, 11 => 132,
        12 => 143, 13 => 154, 14 => 165, 15 => 176, 16 => 187, 17 => 198,
        18 => 209, 19 => 220, 20 => 231, 21 => 242, 22 => 253, 23 => 264,
        _ => 0,
    }
}
fn main() {
    let sum: u32 = (0..24).map(table_eval).sum();
    println!("match={}", sum);
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &["-C", "opt-level=2"]);
    run_expect(&bin, &[], "match=3300");
}

#[test]
fn r3_08_rust_static_sync_trait_obj_vtables() {
    let d = TestDir::new("rs_vtable");
    let src = d.write(
        "main.rs",
        r#"
trait Op: Sync {
    fn apply(&self, x: i32) -> i32;
}
struct Add(i32);
struct Mul(i32);
impl Op for Add { fn apply(&self, x: i32) -> i32 { x + self.0 } }
impl Op for Mul { fn apply(&self, x: i32) -> i32 { x * self.0 } }

static A: Add = Add(3);
static M: Mul = Mul(4);
static B: Add = Add(5);
static PIPELINE: [&(dyn Op + Sync); 3] = [&A, &M, &B];

fn main() {
    let mut v = 2;
    for op in PIPELINE {
        v = op.apply(v);
    }
    println!("vtable={}", v);
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &[]);
    run_expect(&bin, &[], "vtable=25");
}

#[test]
fn r3_09_rust_cstring_env_fs_command() {
    let d = TestDir::new("rs_sys");
    let src = d.write(
        "main.rs",
        r#"
use std::ffi::CString;
use std::fs;
use std::process::Command;

fn main() {
    let dir = std::env::args().nth(1).unwrap();
    let cs = CString::new("cstr-ok").unwrap();
    let fpath = format!("{}/r3_09.txt", dir);
    fs::write(&fpath, cs.to_str().unwrap()).unwrap();
    let got = fs::read_to_string(&fpath).unwrap();
    fs::remove_file(&fpath).unwrap();
    let cmd = Command::new("/bin/echo").arg("echo-ok").output().unwrap();
    let echo = String::from_utf8_lossy(&cmd.stdout).trim().to_string();
    println!("sys={},{}", got, echo);
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &[]);
    run_expect(&bin, &[d.0.to_str().unwrap()], "sys=cstr-ok,echo-ok");
}

#[test]
fn r3_10_rust_recursion_and_backtrace() {
    let d = TestDir::new("rs_bt");
    let src = d.write(
        "main.rs",
        r#"
use std::backtrace::Backtrace;

#[inline(never)]
fn deep_marker_fn(n: u32) -> String {
    if n == 0 {
        format!("{}", Backtrace::force_capture())
    } else {
        deep_marker_fn(n - 1)
    }
}

fn main() {
    let bt = deep_marker_fn(3);
    assert!(bt.contains("deep_marker_fn"), "missing symbol in:\n{}", bt);
    println!("bt_rec=ok");
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &[]);
    run_expect(&bin, &[], "bt_rec=ok");
}

#[test]
fn r3_11_rust_staticlib_into_c_main() {
    let d = TestDir::new("rs_staticlib");
    let rs_src = d.write(
        "mylib.rs",
        r#"
#[no_mangle]
pub extern "C" fn rust_sum_vec(n: u32) -> u32 {
    let v: Vec<u32> = (1..=n).collect();
    v.into_iter().sum()
}
"#,
    );
    let c_src = d.write(
        "main.c",
        r#"
#include <stdio.h>
#include <stdint.h>
extern uint32_t rust_sum_vec(uint32_t n);
int main(void) {
    printf("staticlib=%u\n", rust_sum_vec(10));
    return 0;
}
"#,
    );
    let lib_a = d.path("libmylib.a");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "staticlib"])
        .arg(&rs_src)
        .arg("-o")
        .arg(&lib_a)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rustc staticlib failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let co = d.path("main.o");
    let bin = d.path("app");
    compile_c(&c_src, &co, &[]);
    link_ok(&bin, &[co.to_str().unwrap(), lib_a.to_str().unwrap()]);
    run_expect(&bin, &[], "staticlib=55");
}

#[test]
fn r3_12_rust_cdylib_c_callback() {
    let d = TestDir::new("rs_cb");
    let rs_src = d.write(
        "cb.rs",
        r#"
#[no_mangle]
pub extern "C" fn apply_twice(x: i32, cb: extern "C" fn(i32) -> i32) -> i32 {
    cb(cb(x))
}
"#,
    );
    let c_src = d.write(
        "main.c",
        r#"
#include <stdio.h>
extern int apply_twice(int x, int (*cb)(int));
static int triple(int v) { return v * 3; }
int main(void) {
    printf("cb=%d\n", apply_twice(5, triple));
    return 0;
}
"#,
    );
    let dylib = d.path("libcb.dylib");
    rustc_link_ok(
        &d,
        &rs_src,
        &dylib,
        &[
            "--crate-type",
            "cdylib",
            "-C",
            "link-arg=-Wl,-install_name,@rpath/libcb.dylib",
        ],
    );
    let co = d.path("main.o");
    let bin = d.path("app");
    compile_c(&c_src, &co, &[]);
    link_ok(
        &bin,
        &[
            co.to_str().unwrap(),
            "-L",
            d.0.to_str().unwrap(),
            "-lcb",
            "-rpath",
            "@executable_path",
        ],
    );
    run_expect(&bin, &[], "cb=45");
}

#[test]
fn r3_13_rust_extern_c_struct_abi() {
    let d = TestDir::new("rs_abi");
    let c_src = d.write(
        "abi.c",
        r#"
#include <stdint.h>
struct Vec2 { int64_t x; int64_t y; };
struct Vec2 vec2_add(struct Vec2 a, struct Vec2 b) {
    struct Vec2 r = { a.x + b.x, a.y + b.y };
    return r;
}
"#,
    );
    let rs_src = d.write(
        "main.rs",
        r#"
#[repr(C)]
struct Vec2 { x: i64, y: i64 }

#[link(name = "abi", kind = "static")]
extern "C" {
    fn vec2_add(a: Vec2, b: Vec2) -> Vec2;
}

fn main() {
    let r = unsafe { vec2_add(Vec2 { x: 10, y: 20 }, Vec2 { x: 3, y: 4 }) };
    println!("abi={},{}", r.x, r.y);
}
"#,
    );
    let co = d.path("abi.o");
    let ar = d.path("libabi.a");
    compile_c(&c_src, &co, &[]);
    make_archive(&ar, &[&co]);
    let bin = d.path("app");
    rustc_link_ok(&d, &rs_src, &bin, &["-L", &format!("native={}", d.0.display())]);
    run_expect(&bin, &[], "abi=13,24");
}

#[test]
fn r3_14_rust_panic_hook_set_and_restore() {
    let d = TestDir::new("rs_hook");
    let src = d.write(
        "main.rs",
        r#"
use std::panic;
use std::sync::atomic::{AtomicBool, Ordering};

static HOOK_CALLED: AtomicBool = AtomicBool::new(false);

fn main() {
    let prev = panic::take_hook();
    panic::set_hook(Box::new(|_| {
        HOOK_CALLED.store(true, Ordering::SeqCst);
    }));
    let res = panic::catch_unwind(|| panic!("hook-test"));
    panic::set_hook(prev);
    println!("hook={},{}", res.is_err(), HOOK_CALLED.load(Ordering::SeqCst));
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &[]);
    run_expect(&bin, &[], "hook=true,true");
}

#[test]
fn r3_15_rust_repr_c_ffi_globals() {
    let d = TestDir::new("rs_ffiglob");
    let c_src = d.write(
        "glob.c",
        r#"
#include <stdint.h>
struct Config { int32_t a; int32_t b; };
struct Config C_CFG = { 12, 30 };
"#,
    );
    let rs_src = d.write(
        "main.rs",
        r#"
#[repr(C)]
struct Config { a: i32, b: i32 }

#[link(name = "glob", kind = "static")]
extern "C" {
    static C_CFG: Config;
}

fn main() {
    let (a, b) = unsafe { (C_CFG.a, C_CFG.b) };
    println!("ffiglob={}", a + b);
}
"#,
    );
    let co = d.path("glob.o");
    let ar = d.path("libglob.a");
    compile_c(&c_src, &co, &[]);
    make_archive(&ar, &[&co]);
    let bin = d.path("app");
    rustc_link_ok(&d, &rs_src, &bin, &["-L", &format!("native={}", d.0.display())]);
    run_expect(&bin, &[], "ffiglob=42");
}

#[test]
fn r3_16_rust_opt_size_z() {
    let d = TestDir::new("rs_optz");
    let src = d.write(
        "main.rs",
        r#"
fn main() {
    let s: String = (1..=5).map(|i| i.to_string()).collect::<Vec<_>>().join("-");
    println!("optz={}", s);
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &["-C", "opt-level=z"]);
    run_expect(&bin, &[], "optz=1-2-3-4-5");
}

// ============================================================================
// 2. C++ real-world edge cases (12 tests)
// ============================================================================

#[test]
fn r3_17_cpp_virtual_inheritance_diamond() {
    let d = TestDir::new("cpp_diamond");
    let src = d.write(
        "main.cpp",
        r#"
#include <iostream>
struct Base {
    int v = 10;
    virtual ~Base() = default;
    virtual int val() const { return v; }
};
struct Left : virtual Base { int l = 2; };
struct Right : virtual Base { int r = 3; };
struct Diamond : Left, Right {
    int val() const override { return v + l + r; }
};
int main() {
    Diamond dm;
    Base *b = &dm;
    std::cout << "diamond=" << b->val() << "\n";
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_cpp(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "diamond=15");
}

#[test]
fn r3_18_cpp_rtti_dynamic_cast() {
    let d = TestDir::new("cpp_dcast");
    let s1 = d.write(
        "types.cpp",
        r#"
struct Base { virtual ~Base() = default; };
struct DerivedA : Base { int a = 7; };
struct DerivedB : Base { int b = 9; };
Base *make_a() { return new DerivedA(); }
"#,
    );
    let s2 = d.write(
        "main.cpp",
        r#"
#include <iostream>
struct Base { virtual ~Base() = default; };
struct DerivedA : Base { int a = 7; };
struct DerivedB : Base { int b = 9; };
Base *make_a();
int main() {
    Base *p = make_a();
    DerivedA *da = dynamic_cast<DerivedA *>(p);
    DerivedB *db = dynamic_cast<DerivedB *>(p);
    std::cout << "dcast=" << (da ? da->a : -1) << "," << (db == nullptr ? "null" : "bad") << "\n";
    delete p;
    return 0;
}
"#,
    );
    let o1 = d.path("types.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_cpp(&s1, &o1, &[]);
    compile_cpp(&s2, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "dcast=7,null");
}

#[test]
fn r3_19_cpp_typeid_across_objs() {
    let d = TestDir::new("cpp_typeid");
    let s1 = d.write(
        "t1.cpp",
        r#"
struct Poly { virtual ~Poly() = default; };
struct Sub : Poly {};
Poly *get_sub() { return new Sub(); }
"#,
    );
    let s2 = d.write(
        "main.cpp",
        r#"
#include <iostream>
#include <typeinfo>
struct Poly { virtual ~Poly() = default; };
struct Sub : Poly {};
Poly *get_sub();
int main() {
    Poly *p = get_sub();
    std::cout << "typeid=" << (typeid(*p) == typeid(Sub) ? "eq" : "neq") << "\n";
    delete p;
    return 0;
}
"#,
    );
    let o1 = d.path("t1.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_cpp(&s1, &o1, &[]);
    compile_cpp(&s2, &o2, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "typeid=eq");
}

#[test]
fn r3_20_cpp_nested_try_catch() {
    let d = TestDir::new("cpp_nest");
    let src = d.write(
        "main.cpp",
        r#"
#include <iostream>
#include <stdexcept>
int main() {
    std::string out;
    try {
        try {
            throw std::runtime_error("in");
        } catch (const std::runtime_error &e) {
            out += e.what();
            throw std::logic_error("out");
        }
    } catch (const std::logic_error &e) {
        out += "+";
        out += e.what();
    }
    std::cout << "nest=" << out << "\n";
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_cpp(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "nest=in+out");
}

#[test]
fn r3_21_cpp_rethrow() {
    let d = TestDir::new("cpp_rethrow");
    let src = d.write(
        "main.cpp",
        r#"
#include <iostream>
#include <stdexcept>
int main() {
    int saw_mid = 0;
    std::string msg;
    try {
        try {
            throw std::runtime_error("rethrown");
        } catch (...) {
            saw_mid = 1;
            throw;
        }
    } catch (const std::exception &e) {
        msg = e.what();
    }
    std::cout << "rethrow=" << saw_mid << "," << msg << "\n";
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_cpp(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "rethrow=1,rethrown");
}

#[test]
fn r3_22_cpp_custom_exception_hierarchy() {
    let d = TestDir::new("cpp_exchier");
    let src = d.write(
        "main.cpp",
        r#"
#include <iostream>
#include <stdexcept>
struct AppError : std::runtime_error { using std::runtime_error::runtime_error; };
struct IoError : AppError {
    int code;
    IoError(const char *m, int c) : AppError(m), code(c) {}
};
int main() {
    try {
        throw IoError("disk", 5);
    } catch (const AppError &e) {
        const auto *io = dynamic_cast<const IoError *>(&e);
        std::cout << "hier=" << e.what() << ":" << (io ? io->code : -1) << "\n";
    }
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_cpp(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "hier=disk:5");
}

#[test]
fn r3_23_cpp_exception_across_archive() {
    let d = TestDir::new("cpp_arexc");
    let lib = d.write(
        "thrower.cpp",
        r#"
#include <stdexcept>
void throw_from_archive() { throw std::runtime_error("from-archive"); }
"#,
    );
    let main = d.write(
        "main.cpp",
        r#"
#include <iostream>
#include <stdexcept>
void throw_from_archive();
int main() {
    try {
        throw_from_archive();
    } catch (const std::exception &e) {
        std::cout << "arexc=" << e.what() << "\n";
    }
    return 0;
}
"#,
    );
    let lo = d.path("thrower.o");
    let mo = d.path("main.o");
    let ar = d.path("libthrower.a");
    let bin = d.path("app");
    compile_cpp(&lib, &lo, &[]);
    compile_cpp(&main, &mo, &[]);
    make_archive(&ar, &[&lo]);
    link_ok(&bin, &[mo.to_str().unwrap(), ar.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "arexc=from-archive");
}

#[test]
fn r3_24_cpp_thread_local_ctor_dtor() {
    let d = TestDir::new("cpp_tl");
    let src = d.write(
        "main.cpp",
        r#"
#include <atomic>
#include <iostream>
#include <thread>
static std::atomic<int> g_ctors{0};
static std::atomic<int> g_dtors{0};
struct TlsObj {
    int v;
    TlsObj() : v(10) { g_ctors.fetch_add(1); }
    ~TlsObj() { g_dtors.fetch_add(1); }
};
thread_local TlsObj tl;
int main() {
    std::thread t1([] { tl.v += 1; });
    std::thread t2([] { tl.v += 2; });
    t1.join();
    t2.join();
    std::cout << "cpptl=" << g_ctors.load() << "," << g_dtors.load() << "\n";
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_cpp(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "cpptl=2,2");
}

#[test]
fn r3_25_cpp_function_local_static_guard() {
    let d = TestDir::new("cpp_guard");
    let src = d.write(
        "main.cpp",
        r#"
#include <atomic>
#include <iostream>
#include <thread>
static std::atomic<int> init_count{0};
struct Singleton {
    int x;
    Singleton() : x(99) { init_count.fetch_add(1); }
};
const Singleton &get_s() {
    static Singleton s;
    return s;
}
int main() {
    int a = 0, b = 0;
    std::thread t1([&] { a = get_s().x; });
    std::thread t2([&] { b = get_s().x; });
    t1.join();
    t2.join();
    std::cout << "guard=" << init_count.load() << "," << a << "," << b << "\n";
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_cpp(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "guard=1,99,99");
}

#[test]
fn r3_26_cpp_std_function_lambda_unordered_map() {
    let d = TestDir::new("cpp_stl");
    let src = d.write(
        "main.cpp",
        r#"
#include <functional>
#include <iostream>
#include <string>
#include <unordered_map>
int main() {
    std::unordered_map<std::string, std::function<int(int)>> ops;
    int offset = 3;
    ops["add"] = [offset](int x) { return x + offset; };
    ops["mul"] = [](int x) { return x * 4; };
    std::cout << "stl=" << ops["add"](ops["mul"](5)) << "\n";
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_cpp(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "stl=23");
}

#[test]
fn r3_27_cpp_unique_ptr_polymorphic_delete() {
    let d = TestDir::new("cpp_uptr");
    let src = d.write(
        "main.cpp",
        r#"
#include <iostream>
#include <memory>
static int dtor_log = 0;
struct Base { virtual ~Base() { dtor_log += 1; } };
struct Child : Base { ~Child() override { dtor_log += 10; } };
int main() {
    { std::unique_ptr<Base> p = std::make_unique<Child>(); }
    std::cout << "uptr=" << dtor_log << "\n";
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_cpp(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "uptr=11");
}

#[test]
fn r3_28_cpp_atexit_and_global_dtor() {
    let d = TestDir::new("cpp_atexit");
    let src = d.write(
        "main.cpp",
        r#"
#include <cstdlib>
#include <iostream>
struct Glob {
    ~Glob() { std::cout << "glob_dtor\n"; }
};
static Glob g;
static void on_atexit() { std::cout << "atexit_cb\n"; }
int main() {
    std::atexit(on_atexit);
    std::cout << "main_ok\n";
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_cpp(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-lc++"]);
    run_expect(&bin, &[], "main_ok\natexit_cb\nglob_dtor");
}

// ============================================================================
// 3. Objective-C real-world edge cases (8 tests)
// ============================================================================

#[test]
fn r3_29_objc_inheritance_and_super() {
    let d = TestDir::new("objc_inh");
    let src = d.write(
        "main.m",
        r#"
#import <Foundation/Foundation.h>
#include <stdio.h>
@interface Animal : NSObject
- (NSString *)speak;
@end
@implementation Animal
- (NSString *)speak { return @"base"; }
@end
@interface Dog : Animal
@end
@implementation Dog
- (NSString *)speak { return [NSString stringWithFormat:@"%@:woof", [super speak]]; }
@end
int main(void) {
    @autoreleasepool {
        Dog *dog = [[Dog alloc] init];
        printf("inh=%s\n", [[dog speak] UTF8String]);
    }
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_objc(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-framework", "Foundation", "-lobjc"]);
    run_expect(&bin, &[], "inh=base:woof");
}

#[test]
fn r3_30_objc_protocol_conforms_and_responds() {
    let d = TestDir::new("objc_proto");
    let src = d.write(
        "main.m",
        r#"
#import <Foundation/Foundation.h>
#include <stdio.h>
@protocol Greetable <NSObject>
- (int)greetCode;
@end
@interface Worker : NSObject <Greetable>
@end
@implementation Worker
- (int)greetCode { return 77; }
@end
int main(void) {
    @autoreleasepool {
        Worker *w = [[Worker alloc] init];
        BOOL conf = [w conformsToProtocol:@protocol(Greetable)];
        BOOL resp = [w respondsToSelector:@selector(greetCode)];
        printf("proto=%d,%d,%d\n", (int)conf, (int)resp, [w greetCode]);
    }
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_objc(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-framework", "Foundation", "-lobjc"]);
    run_expect(&bin, &[], "proto=1,1,77");
}

#[test]
fn r3_31_objc_blocks_stack_and_heap_copy() {
    let d = TestDir::new("objc_blk");
    let src = d.write(
        "main.m",
        r#"
#import <Foundation/Foundation.h>
#include <stdio.h>
typedef int (^IntOp)(int);
int main(void) {
    @autoreleasepool {
        int bias = 10;
        IntOp stack_blk = ^int(int x) { return x + bias; };
        NSArray<IntOp> *arr = @[ [stack_blk copy] ];
        printf("blk=%d\n", arr[0](32));
    }
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_objc(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-framework", "Foundation", "-lobjc"]);
    run_expect(&bin, &[], "blk=42");
}

#[test]
fn r3_32_objc_autoreleasepool_literals() {
    let d = TestDir::new("objc_lit");
    let src = d.write(
        "main.m",
        r#"
#import <Foundation/Foundation.h>
#include <stdio.h>
int main(void) {
    @autoreleasepool {
        NSDictionary<NSString *, NSNumber *> *dict = @{ @"a": @10, @"b": @32 };
        NSArray<NSNumber *> *nums = @[ dict[@"a"], dict[@"b"] ];
        int sum = [nums[0] intValue] + [nums[1] intValue];
        printf("lit=%d\n", sum);
    }
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_objc(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-framework", "Foundation", "-lobjc"]);
    run_expect(&bin, &[], "lit=42");
}

#[test]
fn r3_33_objc_try_catch_finally() {
    let d = TestDir::new("objc_tcf");
    let src = d.write(
        "main.m",
        r#"
#import <Foundation/Foundation.h>
#include <stdio.h>
int main(void) {
    @autoreleasepool {
        int fin = 0;
        NSString *why = @"none";
        @try {
            @throw [NSException exceptionWithName:@"R3Exc" reason:@"boom" userInfo:nil];
        } @catch (NSException *e) {
            why = [e reason];
        } @finally {
            fin = 1;
        }
        printf("tcf=%s,%d\n", [why UTF8String], fin);
    }
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_objc(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-framework", "Foundation", "-lobjc"]);
    run_expect(&bin, &[], "tcf=boom,1");
}

#[test]
fn r3_34_objc_property_copy_synthesis() {
    let d = TestDir::new("objc_prop");
    let src = d.write(
        "main.m",
        r#"
#import <Foundation/Foundation.h>
#include <stdio.h>
@interface Box : NSObject
@property (nonatomic, copy) NSString *label;
@end
@implementation Box
@end
int main(void) {
    @autoreleasepool {
        NSMutableString *ms = [NSMutableString stringWithString:@"orig"];
        Box *b = [[Box alloc] init];
        b.label = ms;
        [ms appendString:@"-mutated"];
        printf("prop=%s\n", [b.label UTF8String]);
    }
    return 0;
}
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_objc(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap(), "-framework", "Foundation", "-lobjc"]);
    run_expect(&bin, &[], "prop=orig");
}

#[test]
fn r3_35_objc_multi_obj_single_8byte_imageinfo() {
    let d = TestDir::new("objc_imginfo");
    let s1 = d.write(
        "helper.m",
        r#"
#import <Foundation/Foundation.h>
@interface Helper : NSObject
+ (int)val;
@end
@implementation Helper
+ (int)val { return 88; }
@end
"#,
    );
    let s2 = d.write(
        "main.m",
        r#"
#import <Foundation/Foundation.h>
#include <stdio.h>
@interface Helper : NSObject
+ (int)val;
@end
int main(void) {
    @autoreleasepool {
        printf("imginfo=%d\n", [Helper val]);
    }
    return 0;
}
"#,
    );
    let o1 = d.path("helper.o");
    let o2 = d.path("main.o");
    let bin = d.path("app");
    compile_objc(&s1, &o1, &[]);
    compile_objc(&s2, &o2, &[]);
    link_ok(
        &bin,
        &[
            o1.to_str().unwrap(),
            o2.to_str().unwrap(),
            "-framework",
            "Foundation",
            "-lobjc",
        ],
    );
    let ol = tool_stdout("otool", &["-l"], &bin);
    // Find __objc_imageinfo section and verify size == 0x0000000000000008
    let mut found = false;
    let lines: Vec<&str> = ol.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if line.contains("sectname __objc_imageinfo") {
            let window = lines[idx..(idx + 5).min(lines.len())].join("\n");
            assert!(
                window.contains("size 0x0000000000000008"),
                "__objc_imageinfo must be merged to 8 bytes:\n{}",
                window
            );
            found = true;
            break;
        }
    }
    assert!(found, "missing __objc_imageinfo section");
    run_expect(&bin, &[], "imginfo=88");
}

#[test]
fn r3_36_objc_calling_c_ffi_archive() {
    let d = TestDir::new("objc_cffi");
    let c_src = d.write("c_helper.c", "int c_double(int x) { return x * 2; }\n");
    let m_src = d.write(
        "main.m",
        r#"
#import <Foundation/Foundation.h>
#include <stdio.h>
extern int c_double(int x);
int main(void) {
    @autoreleasepool {
        NSNumber *n = @(c_double(21));
        printf("objcc=%d\n", [n intValue]);
    }
    return 0;
}
"#,
    );
    let co = d.path("c_helper.o");
    let ar = d.path("libchelper.a");
    let mo = d.path("main.o");
    let bin = d.path("app");
    compile_c(&c_src, &co, &[]);
    make_archive(&ar, &[&co]);
    compile_objc(&m_src, &mo, &[]);
    link_ok(
        &bin,
        &[
            mo.to_str().unwrap(),
            ar.to_str().unwrap(),
            "-framework",
            "Foundation",
            "-lobjc",
        ],
    );
    run_expect(&bin, &[], "objcc=42");
}

// ============================================================================
// 4. Linker robustness, filesystem, CLI & structural invariants (14 tests)
// ============================================================================

#[test]
fn r3_37_strip_debug_s_flag() {
    let d = TestDir::new("strip_S");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint main(void) { printf(\"stripS=ok\\n\"); return 0; }\n",
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &["-g"]);
    link_ok(&bin, &["-S", obj.to_str().unwrap()]);
    run_expect(&bin, &[], "stripS=ok");
}

#[test]
fn r3_38_strip_local_x_flag() {
    let d = TestDir::new("strip_x");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
__attribute__((noinline)) static int my_secret_local_fn(void) { return 7; }
int main(void) { printf("stripx=%d\n", my_secret_local_fn()); return 0; }
"#,
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-x", obj.to_str().unwrap()]);
    let syms = tool_stdout("nm", &[], &bin);
    assert!(
        !syms.contains("my_secret_local_fn"),
        "-x must strip local symbol my_secret_local_fn:\n{}",
        syms
    );
    assert!(syms.contains("_main"), "_main must remain");
    run_expect(&bin, &[], "stripx=7");
}

#[test]
fn r3_39_dead_strip_shrinks_output() {
    let d = TestDir::new("ds_shrink");
    let src = d.write(
        "main.c",
        r#"
#include <stdio.h>
const unsigned char unused_blob[65536] = { 1, 2, 3 };
int main(void) { printf("ok\n"); return 0; }
"#,
    );
    let obj = d.path("main.o");
    let bin_full = d.path("full");
    let bin_ds = d.path("ds");
    compile_c(&src, &obj, &[]);
    link_ok(&bin_full, &[obj.to_str().unwrap()]);
    link_ok(&bin_ds, &["-dead_strip", obj.to_str().unwrap()]);
    let sz_full = fs::metadata(&bin_full).unwrap().len();
    let sz_ds = fs::metadata(&bin_ds).unwrap().len();
    assert!(
        sz_ds < sz_full,
        "-dead_strip should shrink output (full={} vs ds={})",
        sz_full,
        sz_ds
    );
}

#[test]
fn r3_40_threads_1_vs_2_byte_identical() {
    let d = TestDir::new("t1_vs_t2");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint helper(int x) { return x + 1; }\nint main(void) { printf(\"%d\\n\", helper(41)); return 0; }\n",
    );
    let obj = d.path("main.o");
    compile_c(&src, &obj, &[]);
    let d1 = d.path("t1");
    let d2 = d.path("t2");
    fs::create_dir_all(&d1).unwrap();
    fs::create_dir_all(&d2).unwrap();
    let b1 = d1.join("prog");
    let b2 = d2.join("prog");
    link_ok(&b1, &["--threads", "1", obj.to_str().unwrap()]);
    link_ok(&b2, &["--threads", "2", obj.to_str().unwrap()]);
    assert_eq!(
        fs::read(&b1).unwrap(),
        fs::read(&b2).unwrap(),
        "--threads 1 and --threads 2 must produce byte-for-byte identical binaries"
    );
}

#[test]
fn r3_41_perf_flag_outputs_phase_breakdown() {
    let d = TestDir::new("perf_out");
    let src = d.write("main.c", "int main(void) { return 0; }\n");
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    let out = link_raw(&bin, &["--perf", obj.to_str().unwrap()]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("resolve") && stderr.contains("layout"),
        "expected --perf phase breakdown on stderr, got:\n{}",
        stderr
    );
}

#[test]
fn r3_42_symlinked_obj_and_archive_inputs() {
    let d = TestDir::new("symlinks");
    let s1 = d.write("lib.c", "int sym_fn(void) { return 55; }\n");
    let s2 = d.write(
        "main.c",
        "#include <stdio.h>\nextern int sym_fn(void);\nint main(void) { printf(\"sym=%d\\n\", sym_fn()); return 0; }\n",
    );
    let o1 = d.path("lib.o");
    let o2 = d.path("main.o");
    let ar = d.path("libreal.a");
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    make_archive(&ar, &[&o1]);
    let o2_link = d.path("main_link.o");
    let ar_link = d.path("liblink.a");
    symlink(&o2, &o2_link).unwrap();
    symlink(&ar, &ar_link).unwrap();
    let bin = d.path("app");
    link_ok(&bin, &[o2_link.to_str().unwrap(), ar_link.to_str().unwrap()]);
    run_expect(&bin, &[], "sym=55");
}

#[test]
fn r3_43_spaces_in_input_and_output_paths() {
    let d = TestDir::new("spaces");
    let sub = d.path("dir with spaces");
    fs::create_dir_all(&sub).unwrap();
    let src = d.write(
        "dir with spaces/my main.c",
        "#include <stdio.h>\nint main(void) { printf(\"spaces=ok\\n\"); return 0; }\n",
    );
    let obj = sub.join("my main.o");
    let bin = sub.join("my app bin");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "spaces=ok");
}

#[test]
fn r3_44_1000_symbol_single_link() {
    let d = TestDir::new("sym1000");
    let mut code = String::from("#include <stdio.h>\n");
    for i in 0..1000 {
        code.push_str(&format!("int f_{i}(void) {{ return {i}; }}\n"));
    }
    code.push_str("int main(void) {\n  long s = 0;\n");
    for i in 0..1000 {
        code.push_str(&format!("  s += f_{i}();\n"));
    }
    code.push_str("  printf(\"sum1000=%ld\\n\", s);\n  return 0;\n}\n");
    let src = d.write("big.c", &code);
    let obj = d.path("big.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    run_expect(&bin, &[], "sum1000=499500");
}

#[test]
fn r3_45_search_paths_first_order() {
    let d = TestDir::new("search_order");
    let s1 = d.write("d1/pick.c", "int pick_val(void) { return 111; }\n");
    let s2 = d.write("d2/pick.c", "int pick_val(void) { return 222; }\n");
    let sm = d.write(
        "main.c",
        "#include <stdio.h>\nextern int pick_val(void);\nint main(void) { printf(\"pick=%d\\n\", pick_val()); return 0; }\n",
    );
    let o1 = d.path("d1/pick.o");
    let o2 = d.path("d2/pick.o");
    let om = d.path("main.o");
    let ar1 = d.path("d1/libpick.a");
    let ar2 = d.path("d2/libpick.a");
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    compile_c(&sm, &om, &[]);
    make_archive(&ar1, &[&o1]);
    make_archive(&ar2, &[&o2]);
    let bin = d.path("app");
    link_ok(
        &bin,
        &[
            "-search_paths_first",
            "-L",
            d.path("d1").to_str().unwrap(),
            "-L",
            d.path("d2").to_str().unwrap(),
            om.to_str().unwrap(),
            "-lpick",
        ],
    );
    run_expect(&bin, &[], "pick=111");
}

#[test]
fn r3_46_loader_path_relative_dylib() {
    let d = TestDir::new("loader_path");
    let libs = d.path("libs");
    fs::create_dir_all(&libs).unwrap();
    let sb = d.write("b.c", "int leaf_b(void) { return 19; }\n");
    let sa = d.write("a.c", "extern int leaf_b(void); int mid_a(void) { return leaf_b() + 1; }\n");
    let sm = d.write(
        "main.c",
        "#include <stdio.h>\nextern int mid_a(void);\nint main(void) { printf(\"lp=%d\\n\", mid_a()); return 0; }\n",
    );
    let ob = d.path("b.o");
    let oa = d.path("a.o");
    let om = d.path("main.o");
    let dlb = libs.join("libb.dylib");
    let dla = libs.join("liba.dylib");
    let bin = d.path("app");
    compile_c(&sb, &ob, &["-fPIC"]);
    compile_c(&sa, &oa, &["-fPIC"]);
    compile_c(&sm, &om, &[]);
    link_ok(&dlb, &["-dylib", "-install_name", "@rpath/libb.dylib", ob.to_str().unwrap()]);
    link_ok(
        &dla,
        &[
            "-dylib",
            "-install_name",
            "@rpath/liba.dylib",
            oa.to_str().unwrap(),
            "-L",
            libs.to_str().unwrap(),
            "-lb",
            "-rpath",
            "@loader_path",
        ],
    );
    link_ok(
        &bin,
        &[
            om.to_str().unwrap(),
            "-L",
            libs.to_str().unwrap(),
            "-la",
            "-rpath",
            "@executable_path/libs",
        ],
    );
    run_expect(&bin, &[], "lp=20");
}

#[test]
fn r3_47_macho_invariant_16kb_segment_alignment() {
    let d = TestDir::new("inv_align");
    let src = d.write(
        "main.c",
        "#include <stdio.h>\nint g = 1;\nint main(void) { printf(\"%d\\n\", g); return 0; }\n",
    );
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    let ol = tool_stdout("otool", &["-l"], &bin);
    for line in ol.lines() {
        let t = line.trim();
        if let Some(hex) = t.strip_prefix("vmaddr 0x") {
            let v = u64::from_str_radix(hex, 16).unwrap();
            assert_eq!(v % 0x4000, 0, "vmaddr 0x{:x} not 16KB aligned", v);
        }
        if let Some(dec) = t.strip_prefix("fileoff ") {
            let v: u64 = dec.parse().unwrap();
            assert_eq!(v % 0x4000, 0, "fileoff {} not 16KB aligned", v);
        }
    }
}

#[test]
fn r3_48_macho_invariant_lc_main_inside_text() {
    let d = TestDir::new("inv_main");
    let src = d.write("main.c", "int main(void) { return 0; }\n");
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    let ol = tool_stdout("otool", &["-l"], &bin);
    let mut text_off = None;
    let mut text_size = None;
    let mut entryoff = None;
    let lines: Vec<&str> = ol.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if line.contains("sectname __text") {
            for w in &lines[i..(i + 6).min(lines.len())] {
                let wt = w.trim();
                if let Some(s) = wt.strip_prefix("size 0x") {
                    text_size = Some(u64::from_str_radix(s, 16).unwrap());
                }
                if let Some(o) = wt.strip_prefix("offset ") {
                    text_off = Some(o.parse::<u64>().unwrap());
                }
            }
        }
        if let Some(e) = line.trim().strip_prefix("entryoff ") {
            entryoff = Some(e.parse::<u64>().unwrap());
        }
    }
    let to = text_off.expect("missing __text offset");
    let ts = text_size.expect("missing __text size");
    let eo = entryoff.expect("missing LC_MAIN entryoff");
    assert!(
        eo >= to && eo < to + ts,
        "entryoff {} not inside __text [{}..{})",
        eo,
        to,
        to + ts
    );
}

#[test]
fn r3_49_macho_invariant_codesig_last_and_16b_aligned() {
    let d = TestDir::new("inv_cs");
    let src = d.write("main.c", "int main(void) { return 0; }\n");
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    let file_len = fs::metadata(&bin).unwrap().len();
    let ol = tool_stdout("otool", &["-l"], &bin);
    let cmds: Vec<&str> = ol
        .lines()
        .filter_map(|l| l.trim().strip_prefix("cmd "))
        .collect();
    assert_eq!(
        cmds.last().copied(),
        Some("LC_CODE_SIGNATURE"),
        "LC_CODE_SIGNATURE must be the last load command"
    );
    let lines: Vec<&str> = ol.lines().collect();
    let cs_idx = lines
        .iter()
        .position(|l| l.trim() == "cmd LC_CODE_SIGNATURE")
        .unwrap();
    let mut dataoff = 0u64;
    let mut datasize = 0u64;
    for w in &lines[cs_idx..(cs_idx + 5).min(lines.len())] {
        if let Some(v) = w.trim().strip_prefix("dataoff ") {
            dataoff = v.parse().unwrap();
        }
        if let Some(v) = w.trim().strip_prefix("datasize ") {
            datasize = v.parse().unwrap();
        }
    }
    assert_eq!(dataoff % 16, 0, "codesig dataoff {} not 16-byte aligned", dataoff);
    assert_eq!(
        dataoff + datasize,
        file_len,
        "codesig end ({} + {}) != file_len ({})",
        dataoff,
        datasize,
        file_len
    );
}

#[test]
fn r3_50_macho_invariant_lc_build_version_macos() {
    let d = TestDir::new("inv_bv");
    let src = d.write("main.c", "int main(void) { return 0; }\n");
    let obj = d.path("main.o");
    let bin = d.path("app");
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &[obj.to_str().unwrap()]);
    let ol = tool_stdout("otool", &["-l"], &bin);
    assert!(ol.contains("cmd LC_BUILD_VERSION"), "missing LC_BUILD_VERSION");
    assert!(ol.contains("platform 1"), "expected platform 1 (MACOS)");
    assert!(ol.contains("minos 14.0"), "expected minos 14.0");
    assert!(ol.contains("sdk 15.0"), "expected sdk 15.0");
}
