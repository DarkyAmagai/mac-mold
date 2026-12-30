//! Deep Optimization Round A Test Suite (EXACTLY 65 tests):
//! - 50 normal C/Mach-O/ABI/linker tests (`opt_r1_norm_01`..`opt_r1_norm_50`)
//! - 10 pure Rust tests (`opt_r1_rust_01`..`opt_r1_rust_10`)
//! -  5 Rust external modules / multi-crate workspace tests (`opt_r1_ext_01`..`opt_r1_ext_05`)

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
            "mac_mold_opt_r1_{}_{}_{}",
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
// PART 1: 50 Normal C/Mach-O/ABI/Linker Tests (opt_r1_norm_01..50)
// ============================================================================

#[test]
fn opt_r1_norm_01_switch_dense_jump_table() {
    c_single_run(
        "n01",
        r#"
#include <stdio.h>
__attribute__((noinline)) int sw(int x) {
    switch (x) {
        case 0: return 3; case 1: return 7; case 2: return 11; case 3: return 13;
        case 4: return 17; case 5: return 19; case 6: return 23; case 7: return 29;
        default: return 0;
    }
}
int main(void) {
    int s = 0; for (int i = 0; i < 8; i++) s += sw(i);
    printf("n01=%d\n", s); return 0;
}
"#,
        &["-O2"],
        "n01=122",
    );
}

#[test]
fn opt_r1_norm_02_switch_sparse_binary_search() {
    c_single_run(
        "n02",
        r#"
#include <stdio.h>
__attribute__((noinline)) int sp(int x) {
    switch (x) {
        case 1: return 10; case 100: return 20; case 1000: return 30;
        case 50000: return 40; case -999: return 50; default: return 0;
    }
}
int main(void) {
    printf("n02=%d\n", sp(1)+sp(100)+sp(1000)+sp(50000)+sp(-999)); return 0;
}
"#,
        &["-O2"],
        "n02=150",
    );
}

#[test]
fn opt_r1_norm_03_bitfields_signed_unsigned() {
    c_single_run(
        "n03",
        r#"
#include <stdio.h>
struct Bits { unsigned a : 5; int b : 6; unsigned c : 21; };
int main(void) {
    struct Bits x = { 29, -17, 12345 };
    printf("n03=%u,%d,%u\n", x.a, x.b, x.c); return 0;
}
"#,
        &[],
        "n03=29,-17,12345",
    );
}

#[test]
fn opt_r1_norm_04_variadic_va_list_ints_doubles() {
    c_single_run(
        "n04",
        r#"
#include <stdarg.h>
#include <stdio.h>
static double mix_sum(int n, ...) {
    va_list ap; va_start(ap, n);
    double s = 0.0;
    for (int i = 0; i < n; i++) {
        if (i % 2 == 0) s += (double)va_arg(ap, int);
        else s += va_arg(ap, double);
    }
    va_end(ap); return s;
}
int main(void) {
    printf("n04=%.1f\n", mix_sum(4, 10, 2.5, 20, 3.5)); return 0;
}
"#,
        &[],
        "n04=36.0",
    );
}

#[test]
fn opt_r1_norm_05_setjmp_longjmp() {
    c_single_run(
        "n05",
        r#"
#include <setjmp.h>
#include <stdio.h>
static jmp_buf env;
static void jump_back(int v) { longjmp(env, v); }
int main(void) {
    volatile int r = setjmp(env);
    if (r == 0) jump_back(42);
    printf("n05=%d\n", r); return 0;
}
"#,
        &[],
        "n05=42",
    );
}

#[test]
fn opt_r1_norm_06_signal_and_raise_sigusr1() {
    c_single_run(
        "n06",
        r#"
#include <signal.h>
#include <stdio.h>
static volatile sig_atomic_t got = 0;
static void handler(int s) { got = s; }
int main(void) {
    signal(SIGUSR1, handler);
    raise(SIGUSR1);
    printf("n06=%d\n", got == SIGUSR1 ? 1 : 0); return 0;
}
"#,
        &[],
        "n06=1",
    );
}

#[test]
fn opt_r1_norm_07_qsort_fnptr_callback() {
    c_single_run(
        "n07",
        r#"
#include <stdio.h>
#include <stdlib.h>
static int cmp_int(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
int main(void) {
    int arr[5] = { 50, 10, 40, 20, 30 };
    qsort(arr, 5, sizeof(int), cmp_int);
    printf("n07=%d,%d,%d\n", arr[0], arr[2], arr[4]); return 0;
}
"#,
        &[],
        "n07=10,30,50",
    );
}

#[test]
fn opt_r1_norm_08_packed_struct_unaligned_access() {
    c_single_run(
        "n08",
        r#"
#include <stdint.h>
#include <stdio.h>
struct __attribute__((packed)) P { uint8_t tag; uint64_t val; uint16_t tail; };
int main(void) {
    struct P p = { 7, 0x0102030405060708ULL, 99 };
    printf("n08=%zu,%u,%llx,%u\n", sizeof(p), p.tag, (unsigned long long)p.val, p.tail);
    return 0;
}
"#,
        &[],
        "n08=11,7,102030405060708,99",
    );
}

#[test]
fn opt_r1_norm_09_inline_arm64_asm_nop_and_add() {
    c_single_run(
        "n09",
        r#"
#include <stdint.h>
#include <stdio.h>
int main(void) {
    uint64_t a = 17, b = 25, out = 0;
    __asm__ volatile("nop\n add %0, %1, %2\n" : "=r"(out) : "r"(a), "r"(b));
    printf("n09=%llu\n", (unsigned long long)out); return 0;
}
"#,
        &[],
        "n09=42",
    );
}

#[test]
fn opt_r1_norm_10_multi_file_weak_aliases() {
    let d = TestDir::new("n10");
    let s1 = d.write("a.c", "__attribute__((weak)) int wa(void) { return 1; }\n__attribute__((weak)) int wb(void) { return 2; }\n");
    let s2 = d.write("b.c", "int wb(void) { return 20; }\n");
    let s3 = d.write("m.c", "#include <stdio.h>\nextern int wa(void); extern int wb(void);\nint main(void){ printf(\"n10=%d,%d\\n\", wa(), wb()); return 0; }\n");
    let (o1, o2, o3, bin) = (d.path("a.o"), d.path("b.o"), d.path("m.o"), d.path("app"));
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    compile_c(&s3, &o3, &[]);
    link_ok(&bin, &[o1.to_str().unwrap(), o2.to_str().unwrap(), o3.to_str().unwrap()]);
    run_expect(&bin, &[], "n10=1,20");
}

#[test]
fn opt_r1_norm_11_archive_duplicate_member_basenames() {
    let d = TestDir::new("n11");
    let s1 = d.write("d1/util.c", "int util_one(void) { return 11; }\n");
    let s2 = d.write("d2/util.c", "int util_two(void) { return 22; }\n");
    let sm = d.write("m.c", "#include <stdio.h>\nextern int util_one(void); extern int util_two(void);\nint main(void){ printf(\"n11=%d\\n\", util_one()+util_two()); return 0; }\n");
    let (o1, o2, om) = (d.path("d1/util.o"), d.path("d2/util.o"), d.path("m.o"));
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    compile_c(&sm, &om, &[]);
    let ar = d.path("libdupname.a");
    make_archive(&ar, &[&o1, &o2]);
    let bin = d.path("app");
    link_ok(&bin, &[om.to_str().unwrap(), ar.to_str().unwrap()]);
    run_expect(&bin, &[], "n11=33");
}

#[test]
fn opt_r1_norm_12_tbd_cache_vs_no_cache_identical() {
    let d = TestDir::new("n12");
    let src = d.write("m.c", "#include <stdio.h>\nint main(void){ printf(\"n12=ok\\n\"); return 0; }\n");
    let obj = d.path("m.o");
    compile_c(&src, &obj, &[]);
    let d1 = d.path("c1");
    let d2 = d.path("c2");
    fs::create_dir_all(&d1).unwrap();
    fs::create_dir_all(&d2).unwrap();
    let b1 = d1.join("prog");
    let b2 = d2.join("prog");
    link_ok_env(&b1, &[obj.to_str().unwrap()], &[]);
    link_ok_env(&b2, &[obj.to_str().unwrap()], &[("MAC_MOLD_NO_TBD_CACHE", "1")]);
    assert_eq!(
        fs::read(&b1).unwrap(),
        fs::read(&b2).unwrap(),
        "cached vs uncached TBD link must produce byte-for-byte identical output"
    );
    run_expect(&b1, &[], "n12=ok");
}

#[test]
fn opt_r1_norm_13_tbd_cache_corrupt_file_fallback() {
    let cache_dir = PathBuf::from("/tmp/mac-mold-tbd-cache");
    let _ = fs::create_dir_all(&cache_dir);
    let bogus = cache_dir.join(format!("corrupt_test_{}.bin", std::process::id()));
    let _ = fs::write(&bogus, b"CORRUPT_GARBAGE_BYTES_0123456789");
    c_single_run(
        "n13",
        "#include <stdio.h>\nint main(void){ printf(\"n13=ok\\n\"); return 0; }\n",
        &[],
        "n13=ok",
    );
    let _ = fs::remove_file(&bogus);
}

#[test]
fn opt_r1_norm_14_output_size_4kb_codesign() {
    c_single_run(
        "n14",
        "#include <stdio.h>\nconst unsigned char pad[4096] = { [0]=1, [4095]=2 };\nint main(void){ printf(\"n14=%u,%u\\n\", pad[0], pad[4095]); return 0; }\n",
        &[],
        "n14=1,2",
    );
}

#[test]
fn opt_r1_norm_15_output_size_16kb_codesign() {
    c_single_run(
        "n15",
        "#include <stdio.h>\nconst unsigned char pad[16384] = { [0]=3, [16383]=4 };\nint main(void){ printf(\"n15=%u,%u\\n\", pad[0], pad[16383]); return 0; }\n",
        &[],
        "n15=3,4",
    );
}

#[test]
fn opt_r1_norm_16_output_size_64kb_codesign() {
    c_single_run(
        "n16",
        "#include <stdio.h>\nconst unsigned char pad[65536] = { [0]=5, [65535]=6 };\nint main(void){ printf(\"n16=%u,%u\\n\", pad[0], pad[65535]); return 0; }\n",
        &[],
        "n16=5,6",
    );
}

#[test]
fn opt_r1_norm_17_output_size_256kb_codesign() {
    c_single_run(
        "n17",
        "#include <stdio.h>\nconst unsigned char pad[262144] = { [0]=7, [262143]=8 };\nint main(void){ printf(\"n17=%u,%u\\n\", pad[0], pad[262143]); return 0; }\n",
        &[],
        "n17=7,8",
    );
}

#[test]
fn opt_r1_norm_18_deterministic_lc_uuid_across_runs() {
    let d = TestDir::new("n18");
    let src = d.write("m.c", "int main(void){ return 0; }\n");
    let obj = d.path("m.o");
    compile_c(&src, &obj, &[]);
    let (d1, d2) = (d.path("u1"), d.path("u2"));
    fs::create_dir_all(&d1).unwrap();
    fs::create_dir_all(&d2).unwrap();
    let (b1, b2) = (d1.join("a"), d2.join("a"));
    link_ok(&b1, &[obj.to_str().unwrap()]);
    link_ok(&b2, &[obj.to_str().unwrap()]);
    let get_uuid = |p: &Path| -> String {
        let out = Command::new("otool").args(["-l"]).arg(p).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find(|l| l.trim().starts_with("uuid "))
            .unwrap()
            .trim()
            .to_string()
    };
    assert_eq!(get_uuid(&b1), get_uuid(&b2));
}

#[test]
fn opt_r1_norm_19_positive_addend_struct_field_ptr() {
    c_single_run(
        "n19",
        "#include <stdio.h>\nstruct S { int a[10]; int target; };\nstruct S gs = { .target = 888 };\nint *gp = &gs.target;\nint main(void){ printf(\"n19=%d\\n\", *gp); return 0; }\n",
        &[],
        "n19=888",
    );
}

#[test]
fn opt_r1_norm_20_negative_addend_array_base_ptr() {
    c_single_run(
        "n20",
        "#include <stdio.h>\nint arr[8] = { 10,20,30,40,50,60,70,80 };\nint *endp = &arr[7];\nint main(void){ printf(\"n20=%d\\n\", endp[-5]); return 0; }\n",
        &[],
        "n20=30",
    );
}

#[test]
fn opt_r1_norm_21_large_rodata_128kb() {
    c_single_run(
        "n21",
        "#include <stdio.h>\nconst int ro[32768] = { [0]=11, [16384]=22, [32767]=33 };\nint main(void){ printf(\"n21=%d\\n\", ro[0]+ro[16384]+ro[32767]); return 0; }\n",
        &[],
        "n21=66",
    );
}

#[test]
fn opt_r1_norm_22_large_bss_256kb() {
    c_single_run(
        "n22",
        "#include <stdio.h>\nstatic unsigned char z[262144];\nint main(void){ int s=0; for(int i=0;i<262144;i++) s+=z[i]; z[262143]=9; printf(\"n22=%d,%u\\n\", s, z[262143]); return 0; }\n",
        &[],
        "n22=0,9",
    );
}

#[test]
fn opt_r1_norm_23_recursive_mutual_tail_call() {
    c_single_run(
        "n23",
        "#include <stdio.h>\nstatic int is_odd(int n);\nstatic int is_even(int n){ return n==0 ? 1 : is_odd(n-1); }\nstatic int is_odd(int n){ return n==0 ? 0 : is_even(n-1); }\nint main(void){ printf(\"n23=%d,%d\\n\", is_even(100), is_odd(101)); return 0; }\n",
        &["-O2"],
        "n23=1,1",
    );
}

#[test]
fn opt_r1_norm_24_bsearch_stdlib_callback() {
    c_single_run(
        "n24",
        r#"
#include <stdio.h>
#include <stdlib.h>
static int cmp(const void *a, const void *b){ return *(const int*)a - *(const int*)b; }
int main(void){
    int arr[6] = { 2, 4, 6, 8, 10, 12 };
    int key = 8;
    int *f = (int*)bsearch(&key, arr, 6, sizeof(int), cmp);
    printf("n24=%d\n", f ? *f : -1); return 0;
}
"#,
        &[],
        "n24=8",
    );
}

#[test]
fn opt_r1_norm_25_atexit_lifo_order_three_handlers() {
    c_single_run(
        "n25",
        r#"
#include <stdio.h>
#include <stdlib.h>
static void h1(void){ printf("1\n"); }
static void h2(void){ printf("2"); }
static void h3(void){ printf("3"); }
int main(void){ atexit(h1); atexit(h2); atexit(h3); return 0; }
"#,
        &[],
        "321",
    );
}

#[test]
fn opt_r1_norm_26_mmap_anonymous_rw_at_runtime() {
    c_single_run(
        "n26",
        r#"
#include <stdio.h>
#include <sys/mman.h>
int main(void){
    int *p = mmap(NULL, 16384, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
    if (p == MAP_FAILED) return 1;
    p[0] = 123; p[4095] = 456;
    printf("n26=%d\n", p[0]+p[4095]);
    munmap(p, 16384); return 0;
}
"#,
        &[],
        "n26=579",
    );
}

#[test]
fn opt_r1_norm_27_pipe_read_write_roundtrip() {
    c_single_run(
        "n27",
        r#"
#include <stdio.h>
#include <unistd.h>
int main(void){
    int fds[2]; if (pipe(fds) != 0) return 1;
    write(fds[1], "pipe-ok", 7);
    char buf[8] = {0}; read(fds[0], buf, 7);
    close(fds[0]); close(fds[1]);
    printf("n27=%s\n", buf); return 0;
}
"#,
        &[],
        "n27=pipe-ok",
    );
}

#[test]
fn opt_r1_norm_28_pthread_mutex_and_condvar() {
    c_single_run(
        "n28",
        r#"
#include <pthread.h>
#include <stdio.h>
static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int ready = 0;
static void *w(void *a){ (void)a; pthread_mutex_lock(&m); ready=77; pthread_cond_signal(&cv); pthread_mutex_unlock(&m); return NULL; }
int main(void){
    pthread_t th; pthread_create(&th, NULL, w, NULL);
    pthread_mutex_lock(&m); while(!ready) pthread_cond_wait(&cv, &m);
    int v = ready; pthread_mutex_unlock(&m); pthread_join(th, NULL);
    printf("n28=%d\n", v); return 0;
}
"#,
        &[],
        "n28=77",
    );
}

#[test]
fn opt_r1_norm_29_pthread_key_tsd_destructor() {
    c_single_run(
        "n29",
        r#"
#include <pthread.h>
#include <stdio.h>
static pthread_key_t key;
static int dtor_sum = 0;
static void dtor(void *p){ dtor_sum += (int)(long)p; }
static void *w(void *a){ pthread_setspecific(key, a); return NULL; }
int main(void){
    pthread_key_create(&key, dtor);
    pthread_t t1, t2;
    pthread_create(&t1, NULL, w, (void*)15);
    pthread_create(&t2, NULL, w, (void*)27);
    pthread_join(t1, NULL); pthread_join(t2, NULL);
    printf("n29=%d\n", dtor_sum); return 0;
}
"#,
        &[],
        "n29=42",
    );
}

#[test]
fn opt_r1_norm_30_c11_stdatomic_fetch_add() {
    c_single_run(
        "n30",
        r#"
#include <stdatomic.h>
#include <stdio.h>
static _Atomic int cnt = 0;
int main(void){
    atomic_fetch_add(&cnt, 20); atomic_fetch_add(&cnt, 22);
    printf("n30=%d\n", atomic_load(&cnt)); return 0;
}
"#,
        &[],
        "n30=42",
    );
}

#[test]
fn opt_r1_norm_31_vla_and_alloca_stack_probe() {
    c_single_run(
        "n31",
        r#"
#include <alloca.h>
#include <stdio.h>
__attribute__((noinline)) static int f(int n){
    int vla[n]; for(int i=0;i<n;i++) vla[i]=i+1;
    int *al = (int*)alloca((size_t)n * sizeof(int));
    for(int i=0;i<n;i++) al[i]=vla[i]*2;
    return al[n-1];
}
int main(void){ printf("n31=%d\n", f(10)); return 0; }
"#,
        &[],
        "n31=20",
    );
}

#[test]
fn opt_r1_norm_32_float_double_math() {
    c_single_run(
        "n32",
        r#"
#include <math.h>
#include <stdio.h>
int main(void){
    double r = sqrt(144.0) + floor(3.9);
    printf("n32=%.1f\n", r); return 0;
}
"#,
        &[],
        "n32=15.0",
    );
}

#[test]
fn opt_r1_norm_33_int128_arithmetic_and_div() {
    c_single_run(
        "n33",
        r#"
#include <stdint.h>
#include <stdio.h>
int main(void){
    unsigned __int128 a = ((unsigned __int128)1 << 70) + 100;
    unsigned __int128 b = a / 10;
    printf("n33=%llu\n", (unsigned long long)(b % 1000000ULL)); return 0;
}
"#,
        &[],
        "n33=130352",
    );
}

#[test]
fn opt_r1_norm_34_string_literal_utf8_and_escapes() {
    c_single_run(
        "n34",
        "#include <stdio.h>\n#include <string.h>\nint main(void){ const char *s = \"a\\tb\\x21\"; printf(\"n34=%zu\\n\", strlen(s)); return 0; }\n",
        &[],
        "n34=4",
    );
}

#[test]
fn opt_r1_norm_35_static_const_pointer_chain() {
    c_single_run(
        "n35",
        "#include <stdio.h>\nstatic int val = 91;\nstatic int *p1 = &val;\nstatic int **p2 = &p1;\nstatic int ***p3 = &p2;\nint main(void){ printf(\"n35=%d\\n\", ***p3); return 0; }\n",
        &[],
        "n35=91",
    );
}

#[test]
fn opt_r1_norm_36_function_pointer_returning_fnptr() {
    c_single_run(
        "n36",
        "#include <stdio.h>\ntypedef int (*fn_t)(int);\nstatic int inc(int x){ return x+1; }\nstatic fn_t pick(void){ return inc; }\nint main(void){ printf(\"n36=%d\\n\", pick()(41)); return 0; }\n",
        &[],
        "n36=42",
    );
}

#[test]
fn opt_r1_norm_37_struct_return_by_value_large_64b() {
    c_single_run(
        "n37",
        "#include <stdint.h>\n#include <stdio.h>\nstruct Big { int64_t a[8]; };\n__attribute__((noinline)) static struct Big mk(int64_t k){ struct Big b={{k,k+1,k+2,k+3,k+4,k+5,k+6,k+7}}; return b; }\nint main(void){ struct Big b=mk(10); printf(\"n37=%lld\\n\", (long long)(b.a[0]+b.a[7])); return 0; }\n",
        &[],
        "n37=27",
    );
}

#[test]
fn opt_r1_norm_38_struct_pass_by_value_large_64b() {
    c_single_run(
        "n38",
        "#include <stdint.h>\n#include <stdio.h>\nstruct Big { int64_t a[8]; };\n__attribute__((noinline)) static int64_t sum(struct Big b){ int64_t s=0; for(int i=0;i<8;i++) s+=b.a[i]; return s; }\nint main(void){ struct Big b={{1,2,3,4,5,6,7,8}}; printf(\"n38=%lld\\n\", (long long)sum(b)); return 0; }\n",
        &[],
        "n38=36",
    );
}

#[test]
fn opt_r1_norm_39_union_type_punning_endian() {
    c_single_run(
        "n39",
        "#include <stdint.h>\n#include <stdio.h>\nunion U { uint32_t u; uint8_t b[4]; };\nint main(void){ union U x; x.u=0x04030201u; printf(\"n39=%u,%u\\n\", x.b[0], x.b[3]); return 0; }\n",
        &[],
        "n39=1,4",
    );
}

#[test]
fn opt_r1_norm_40_zero_initialized_global_vs_data() {
    c_single_run(
        "n40",
        "#include <stdio.h>\nint z_glob = 0;\nint nz_glob = 5;\nint main(void){ printf(\"n40=%d,%d\\n\", z_glob, nz_glob); return 0; }\n",
        &[],
        "n40=0,5",
    );
}

#[test]
fn opt_r1_norm_41_multi_obj_five_file_chain() {
    let d = TestDir::new("n41");
    let mut objs = Vec::new();
    for i in 0..5 {
        let code = if i == 4 {
            format!("int step_{i}(int x) {{ return x + {i}; }}\n")
        } else {
            format!("extern int step_{}(int); int step_{i}(int x) {{ return step_{}(x + {i}); }}\n", i+1, i+1)
        };
        let s = d.write(&format!("s{i}.c"), &code);
        let o = d.path(&format!("s{i}.o"));
        compile_c(&s, &o, &[]);
        objs.push(o);
    }
    let sm = d.write("m.c", "#include <stdio.h>\nextern int step_0(int);\nint main(void){ printf(\"n41=%d\\n\", step_0(10)); return 0; }\n");
    let om = d.path("m.o");
    compile_c(&sm, &om, &[]);
    objs.push(om);
    let args: Vec<&str> = objs.iter().map(|p| p.to_str().unwrap()).collect();
    let bin = d.path("app");
    link_ok(&bin, &args);
    run_expect(&bin, &[], "n41=20");
}

#[test]
fn opt_r1_norm_42_dylib_global_variable_read_write() {
    let d = TestDir::new("n42");
    let ls = d.write("lib.c", "int dl_counter = 10;\nvoid dl_inc(void){ dl_counter += 5; }\n");
    let ms = d.write("m.c", "#include <stdio.h>\nextern int dl_counter; extern void dl_inc(void);\nint main(void){ dl_counter += 1; dl_inc(); printf(\"n42=%d\\n\", dl_counter); return 0; }\n");
    let (lo, mo, dl, bin) = (d.path("lib.o"), d.path("m.o"), d.path("libg.dylib"), d.path("app"));
    compile_c(&ls, &lo, &["-fPIC"]);
    compile_c(&ms, &mo, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libg.dylib", lo.to_str().unwrap()]);
    link_ok(&bin, &[mo.to_str().unwrap(), "-L", d.0.to_str().unwrap(), "-lg", "-rpath", "@executable_path"]);
    run_expect(&bin, &[], "n42=16");
}

#[test]
fn opt_r1_norm_43_dylib_calling_callback_in_exe() {
    let d = TestDir::new("n43");
    let ls = d.write("lib.c", "int run_cb(int (*cb)(int), int v){ return cb(v) + 1; }\n");
    let ms = d.write("m.c", "#include <stdio.h>\nextern int run_cb(int (*)(int), int);\nstatic int sq(int x){ return x*x; }\nint main(void){ printf(\"n43=%d\\n\", run_cb(sq, 6)); return 0; }\n");
    let (lo, mo, dl, bin) = (d.path("lib.o"), d.path("m.o"), d.path("libcb.dylib"), d.path("app"));
    compile_c(&ls, &lo, &["-fPIC"]);
    compile_c(&ms, &mo, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libcb.dylib", lo.to_str().unwrap()]);
    link_ok(&bin, &[mo.to_str().unwrap(), "-L", d.0.to_str().unwrap(), "-lcb", "-rpath", "@executable_path"]);
    run_expect(&bin, &[], "n43=37");
}

#[test]
fn opt_r1_norm_44_dylib_with_constructor_and_destructor() {
    let d = TestDir::new("n44");
    let ls = d.write("lib.c", "#include <stdio.h>\nstatic int v=0;\n__attribute__((constructor)) static void c(void){ v=99; }\nint get_v(void){ return v; }\n");
    let ms = d.write("m.c", "#include <stdio.h>\nextern int get_v(void);\nint main(void){ printf(\"n44=%d\\n\", get_v()); return 0; }\n");
    let (lo, mo, dl, bin) = (d.path("lib.o"), d.path("m.o"), d.path("libcd.dylib"), d.path("app"));
    compile_c(&ls, &lo, &["-fPIC"]);
    compile_c(&ms, &mo, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libcd.dylib", lo.to_str().unwrap()]);
    link_ok(&bin, &[mo.to_str().unwrap(), "-L", d.0.to_str().unwrap(), "-lcd", "-rpath", "@executable_path"]);
    run_expect(&bin, &[], "n44=99");
}

#[test]
fn opt_r1_norm_45_dylib_with_thread_local_var() {
    let d = TestDir::new("n45");
    let ls = d.write("lib.c", "_Thread_local int d_tls = 50;\nint bump_dtls(int n){ d_tls += n; return d_tls; }\n");
    let ms = d.write("m.c", "#include <stdio.h>\nextern int bump_dtls(int);\nint main(void){ printf(\"n45=%d,%d\\n\", bump_dtls(5), bump_dtls(7)); return 0; }\n");
    let (lo, mo, dl, bin) = (d.path("lib.o"), d.path("m.o"), d.path("libtls.dylib"), d.path("app"));
    compile_c(&ls, &lo, &["-fPIC"]);
    compile_c(&ms, &mo, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libtls.dylib", lo.to_str().unwrap()]);
    link_ok(&bin, &[mo.to_str().unwrap(), "-L", d.0.to_str().unwrap(), "-ltls", "-rpath", "@executable_path"]);
    run_expect(&bin, &[], "n45=55,62");
}

#[test]
fn opt_r1_norm_46_archive_reverse_order() {
    let d = TestDir::new("n46");
    let s1 = d.write("a.c", "extern int leaf_fn(void); int top_fn(void){ return leaf_fn()+1; }\n");
    let s2 = d.write("b.c", "int leaf_fn(void){ return 41; }\n");
    let sm = d.write("m.c", "#include <stdio.h>\nextern int top_fn(void);\nint main(void){ printf(\"n46=%d\\n\", top_fn()); return 0; }\n");
    let (o1, o2, om) = (d.path("a.o"), d.path("b.o"), d.path("m.o"));
    compile_c(&s1, &o1, &[]);
    compile_c(&s2, &o2, &[]);
    compile_c(&sm, &om, &[]);
    let ar = d.path("librev.a");
    make_archive(&ar, &[&o2, &o1]);
    let bin = d.path("app");
    link_ok(&bin, &[ar.to_str().unwrap(), om.to_str().unwrap()]);
    run_expect(&bin, &[], "n46=42");
}

#[test]
fn opt_r1_norm_47_dead_strip_keeps_used_global_data() {
    let d = TestDir::new("n47");
    let src = d.write("m.c", "#include <stdio.h>\n__attribute__((used)) int kept_data = 777;\nint main(void){ printf(\"n47=ok\\n\"); return 0; }\n");
    let (obj, bin) = (d.path("m.o"), d.path("app"));
    compile_c(&src, &obj, &[]);
    link_ok(&bin, &["-dead_strip", obj.to_str().unwrap()]);
    let nm = Command::new("nm").arg(&bin).output().unwrap();
    assert!(String::from_utf8_lossy(&nm.stdout).contains("kept_data"));
    run_expect(&bin, &[], "n47=ok");
}

#[test]
fn opt_r1_norm_48_pie_aslr_address_sanity() {
    c_single_run(
        "n48",
        "#include <stdint.h>\n#include <stdio.h>\nint main(void){ uintptr_t a = (uintptr_t)&main; printf(\"n48=%d\\n\", (a >= 0x100000000ULL && (a % 4) == 0) ? 1 : 0); return 0; }\n",
        &[],
        "n48=1",
    );
}

#[test]
fn opt_r1_norm_49_threads_1_2_4_identical_output() {
    let d = TestDir::new("n49");
    let src = d.write("m.c", "#include <stdio.h>\nint main(void){ printf(\"n49=ok\\n\"); return 0; }\n");
    let obj = d.path("m.o");
    compile_c(&src, &obj, &[]);
    let mut bytes = Vec::new();
    for t in ["1", "2", "4"] {
        let sub = d.path(&format!("t{t}"));
        fs::create_dir_all(&sub).unwrap();
        let b = sub.join("prog");
        link_ok(&b, &["--threads", t, obj.to_str().unwrap()]);
        bytes.push(fs::read(&b).unwrap());
    }
    assert_eq!(bytes[0], bytes[1]);
    assert_eq!(bytes[1], bytes[2]);
}

#[test]
fn opt_r1_norm_50_overwrite_dylib_and_reload() {
    let d = TestDir::new("n50");
    let l1 = d.write("l1.c", "int ver(void){ return 1; }\n");
    let l2 = d.write("l2.c", "int ver(void){ return 2; }\n");
    let ms = d.write("m.c", "#include <stdio.h>\nextern int ver(void);\nint main(void){ printf(\"v=%d\\n\", ver()); return 0; }\n");
    let (o1, o2, om, dl, bin) = (d.path("l1.o"), d.path("l2.o"), d.path("m.o"), d.path("libov.dylib"), d.path("app"));
    compile_c(&l1, &o1, &["-fPIC"]);
    compile_c(&l2, &o2, &["-fPIC"]);
    compile_c(&ms, &om, &[]);
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libov.dylib", o1.to_str().unwrap()]);
    link_ok(&bin, &[om.to_str().unwrap(), "-L", d.0.to_str().unwrap(), "-lov", "-rpath", "@executable_path"]);
    run_expect(&bin, &[], "v=1");
    // Overwrite dylib in-place and re-run without relinking exe!
    link_ok(&dl, &["-dylib", "-install_name", "@rpath/libov.dylib", o2.to_str().unwrap()]);
    run_expect(&bin, &[], "v=2");
}

// ============================================================================
// PART 2: 10 Pure Rust Tests (opt_r1_rust_01..10)
// ============================================================================

#[test]
fn opt_r1_rust_01_generics_monomorphization() {
    rust_single_run(
        "r01",
        r#"
fn fold_add<T: Copy + std::ops::Add<Output = T>>(xs: &[T], init: T) -> T {
    xs.iter().copied().fold(init, |a, b| a + b)
}
fn main() {
    let a = fold_add(&[1i32, 2, 3, 4], 0);
    let b = fold_add(&[1.5f64, 2.5], 0.0);
    println!("r01={},{:.1}", a, b);
}
"#,
        &[],
        "r01=10,4.0",
    );
}

#[test]
fn opt_r1_rust_02_dyn_any_downcast() {
    rust_single_run(
        "r02",
        r#"
use std::any::Any;
fn main() {
    let items: Vec<Box<dyn Any>> = vec![Box::new(42i32), Box::new(String::from("hi"))];
    let n = items[0].downcast_ref::<i32>().unwrap();
    let s = items[1].downcast_ref::<String>().unwrap();
    println!("r02={},{}", n, s);
}
"#,
        &[],
        "r02=42,hi",
    );
}

#[test]
fn opt_r1_rust_03_custom_drop_and_unwind_order() {
    rust_single_run(
        "r03",
        r#"
use std::panic;
use std::sync::Mutex;
static LOG: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
struct D(&'static str);
impl Drop for D { fn drop(&mut self) { LOG.lock().unwrap().push(self.0); } }
fn main() {
    let prev = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let _ = panic::catch_unwind(|| {
        let _a = D("first");
        let _b = D("second");
        panic!("boom");
    });
    panic::set_hook(prev);
    println!("r03={}", LOG.lock().unwrap().join(">"));
}
"#,
        &[],
        "r03=second>first",
    );
}

#[test]
fn opt_r1_rust_04_std_sync_atomic_orderings() {
    rust_single_run(
        "r04",
        r#"
use std::sync::atomic::{AtomicU64, Ordering};
fn main() {
    let a = AtomicU64::new(10);
    a.fetch_add(5, Ordering::Relaxed);
    a.fetch_add(7, Ordering::AcqRel);
    let _ = a.compare_exchange(22, 42, Ordering::SeqCst, Ordering::Acquire);
    println!("r04={}", a.load(Ordering::SeqCst));
}
"#,
        &[],
        "r04=42",
    );
}

#[test]
fn opt_r1_rust_05_refcell_rc_arc_and_weak() {
    rust_single_run(
        "r05",
        r#"
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
fn main() {
    let r = Rc::new(RefCell::new(10));
    let w = Rc::downgrade(&r);
    *w.upgrade().unwrap().borrow_mut() += 5;
    let a = Arc::new(27);
    let aw = Arc::downgrade(&a);
    let sum = *r.borrow() + *aw.upgrade().unwrap();
    drop(a);
    println!("r05={},{}", sum, aw.upgrade().is_none());
}
"#,
        &[],
        "r05=42,true",
    );
}

#[test]
fn opt_r1_rust_06_macro_rules_50_fns() {
    rust_single_run(
        "r06",
        r#"
macro_rules! gen_fns {
    ($($n:ident => $v:expr),*) => {
        $( #[inline(never)] fn $n() -> u32 { $v } )*
        fn sum_all() -> u32 { 0 $( + $n() )* }
    };
}
gen_fns!(
    f01=>1,f02=>1,f03=>1,f04=>1,f05=>1,f06=>1,f07=>1,f08=>1,f09=>1,f10=>1,
    f11=>1,f12=>1,f13=>1,f14=>1,f15=>1,f16=>1,f17=>1,f18=>1,f19=>1,f20=>1,
    f21=>1,f22=>1,f23=>1,f24=>1,f25=>1,f26=>1,f27=>1,f28=>1,f29=>1,f30=>1,
    f31=>1,f32=>1,f33=>1,f34=>1,f35=>1,f36=>1,f37=>1,f38=>1,f39=>1,f40=>1,
    f41=>1,f42=>1,f43=>1,f44=>1,f45=>1,f46=>1,f47=>1,f48=>1,f49=>1,f50=>1
);
fn main() { println!("r06={}", sum_all()); }
"#,
        &[],
        "r06=50",
    );
}

#[test]
fn opt_r1_rust_07_const_fn_and_static_tables() {
    rust_single_run(
        "r07",
        r#"
const fn make_squares<const N: usize>() -> [u32; N] {
    let mut arr = [0u32; N];
    let mut i = 0;
    while i < N { arr[i] = (i * i) as u32; i += 1; }
    arr
}
static SQUARES: [u32; 10] = make_squares();
fn main() { println!("r07={}", SQUARES.iter().sum::<u32>()); }
"#,
        &[],
        "r07=285",
    );
}

#[test]
fn opt_r1_rust_08_bufreader_bufwriter_roundtrip() {
    let d = TestDir::new("r08");
    let src = d.write(
        "main.rs",
        r#"
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
fn main() {
    let p = format!("{}/buf.txt", std::env::args().nth(1).unwrap());
    {
        let mut w = BufWriter::new(File::create(&p).unwrap());
        writeln!(w, "line1").unwrap();
        writeln!(w, "line2").unwrap();
    }
    let lines: Vec<String> = BufReader::new(File::open(&p).unwrap())
        .lines().map(|l| l.unwrap()).collect();
    println!("r08={}", lines.join("+"));
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &src, &bin, &[]);
    run_expect(&bin, &[d.0.to_str().unwrap()], "r08=line1+line2");
}

#[test]
fn opt_r1_rust_09_instant_and_duration() {
    rust_single_run(
        "r09",
        r#"
use std::time::{Duration, Instant};
fn main() {
    let t0 = Instant::now();
    let d = Duration::from_millis(5) + Duration::from_micros(500);
    let elapsed = t0.elapsed();
    println!("r09={},{}", d.as_micros(), elapsed.as_secs() < 60);
}
"#,
        &[],
        "r09=5500,true",
    );
}

#[test]
fn opt_r1_rust_10_deep_result_question_mark_chain() {
    rust_single_run(
        "r10",
        r#"
fn parse_and_double(s: &str) -> Result<i32, String> {
    let n: i32 = s.parse().map_err(|e| format!("parse:{e}"))?;
    if n < 0 { return Err("neg".into()); }
    Ok(n * 2)
}
fn main() {
    let a = parse_and_double("21").unwrap();
    let b = parse_and_double("-3").unwrap_err();
    println!("r10={},{}", a, b);
}
"#,
        &[],
        "r10=42,neg",
    );
}

// ============================================================================
// PART 3: 5 Rust External Modules / Crates Tests (opt_r1_ext_01..05)
// ============================================================================

#[test]
fn opt_r1_ext_01_multifile_mod_tree() {
    let d = TestDir::new("ext01");
    d.write("src/math/vec.rs", "pub fn dot(a: (i32, i32), b: (i32, i32)) -> i32 { a.0*b.0 + a.1*b.1 }\n");
    d.write("src/math/mod.rs", "pub mod vec;\npub fn scale(x: i32) -> i32 { x * 2 }\n");
    d.write("src/fmt_mod.rs", "pub fn tag(v: i32) -> String { format!(\"ext01={v}\") }\n");
    let main = d.write(
        "src/main.rs",
        "mod math;\nmod fmt_mod;\nfn main() { let v = math::scale(math::vec::dot((3,4),(2,5))); println!(\"{}\", fmt_mod::tag(v)); }\n",
    );
    let bin = d.path("app");
    rustc_link_ok(&d, &main, &bin, &[]);
    run_expect(&bin, &[], "ext01=52");
}

#[test]
fn opt_r1_ext_02_three_crate_cargo_workspace() {
    let d = TestDir::new("ext02");
    d.write("ws/Cargo.toml", "[workspace]\nmembers=[\"core_lib\",\"mid_lib\",\"app_bin\"]\nresolver=\"2\"\n");
    d.write("ws/core_lib/Cargo.toml", "[package]\nname=\"core_lib\"\nversion=\"0.1.0\"\nedition=\"2021\"\n");
    d.write("ws/core_lib/src/lib.rs", "pub fn base(x: i32) -> i32 { x + 10 }\n");
    d.write("ws/mid_lib/Cargo.toml", "[package]\nname=\"mid_lib\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\ncore_lib={path=\"../core_lib\"}\n");
    d.write("ws/mid_lib/src/lib.rs", "pub fn mid(x: i32) -> i32 { core_lib::base(x) * 3 }\n");
    d.write("ws/app_bin/Cargo.toml", "[package]\nname=\"app_bin\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nmid_lib={path=\"../mid_lib\"}\n");
    d.write("ws/app_bin/src/main.rs", "fn main() { println!(\"ext02={}\", mid_lib::mid(4)); }\n");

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
        .expect("cargo failed");
    assert!(
        out.status.success(),
        "cargo build failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bin = target.join("debug/app_bin");
    verify_codesign(&bin);
    run_expect(&bin, &[], "ext02=42");
}

#[test]
fn opt_r1_ext_03_cargo_build_rs_c_static_lib() {
    let d = TestDir::new("ext03");
    d.write("pkg/Cargo.toml", "[package]\nname=\"cbuild\"\nversion=\"0.1.0\"\nedition=\"2021\"\n");
    d.write("pkg/native.c", "int c_magic(int x) { return x * 7 + 1; }\n");
    d.write(
        "pkg/build.rs",
        r#"
use std::env;
use std::path::PathBuf;
use std::process::Command;
fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let obj = out.join("native.o");
    let lib = out.join("libnative.a");
    assert!(Command::new("clang").args(["-arch","arm64","-c","native.c","-o"]).arg(&obj).status().unwrap().success());
    assert!(Command::new("ar").args(["rcs"]).arg(&lib).arg(&obj).status().unwrap().success());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=native");
}
"#,
    );
    d.write(
        "pkg/src/main.rs",
        "extern \"C\" { fn c_magic(x: i32) -> i32; }\nfn main() { println!(\"ext03={}\", unsafe { c_magic(6) }); }\n",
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
        .expect("cargo failed");
    assert!(
        out.status.success(),
        "cargo build.rs failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bin = target.join("debug/cbuild");
    verify_codesign(&bin);
    run_expect(&bin, &[], "ext03=43");
}

#[test]
fn opt_r1_ext_04_cargo_workspace_proc_macro_lib_bin() {
    let d = TestDir::new("ext04");
    d.write("ws/Cargo.toml", "[workspace]\nmembers=[\"pm_crate\",\"mid_lib\",\"app_bin\"]\nresolver=\"2\"\n");
    d.write("ws/pm_crate/Cargo.toml", "[package]\nname=\"pm_crate\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\nproc-macro=true\n");
    d.write(
        "ws/pm_crate/src/lib.rs",
        "extern crate proc_macro;\nuse proc_macro::TokenStream;\n#[proc_macro]\npub fn gen_const(_: TokenStream) -> TokenStream { \"pub const PM_VAL: i32 = 100;\".parse().unwrap() }\n",
    );
    d.write("ws/mid_lib/Cargo.toml", "[package]\nname=\"mid_lib\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\npm_crate={path=\"../pm_crate\"}\n");
    d.write("ws/mid_lib/src/lib.rs", "pm_crate::gen_const!();\npub fn combined() -> i32 { PM_VAL + 23 }\n");
    d.write("ws/app_bin/Cargo.toml", "[package]\nname=\"app_bin\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nmid_lib={path=\"../mid_lib\"}\n");
    d.write("ws/app_bin/src/main.rs", "fn main() { println!(\"ext04={}\", mid_lib::combined()); }\n");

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
        .expect("cargo failed");
    assert!(
        out.status.success(),
        "cargo proc-macro ws failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bin = target.join("debug/app_bin");
    verify_codesign(&bin);
    run_expect(&bin, &[], "ext04=123");
}

#[test]
fn opt_r1_ext_05_rust_bin_with_external_rlib_and_c_dylib() {
    let d = TestDir::new("ext05");
    // 1. Build external Rust rlib
    let rlib_src = d.write("ext_rs.rs", "pub fn rs_triple(x: i32) -> i32 { x * 3 }\n");
    let rlib_path = d.path("libext_rs.rlib");
    let r_out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "rlib", "--crate-name", "ext_rs"])
        .arg(&rlib_src)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .unwrap();
    assert!(r_out.status.success(), "rlib build failed");

    // 2. Build external C dylib with mac-mold
    let c_src = d.write("ext_c.c", "int c_plus_ten(int x) { return x + 10; }\n");
    let c_obj = d.path("ext_c.o");
    let c_dylib = d.path("libext_c.dylib");
    compile_c(&c_src, &c_obj, &["-fPIC"]);
    link_ok(&c_dylib, &["-dylib", "-install_name", "@rpath/libext_c.dylib", c_obj.to_str().unwrap()]);

    // 3. Build Rust binary linking BOTH external rlib and external C dylib via mac-mold!
    let main_src = d.write(
        "main.rs",
        r#"
extern crate ext_rs;
#[link(name = "ext_c", kind = "dylib")]
extern "C" { fn c_plus_ten(x: i32) -> i32; }
fn main() {
    let v = unsafe { c_plus_ten(ext_rs::rs_triple(11)) };
    println!("ext05={}", v);
}
"#,
    );
    let bin = d.path("app");
    rustc_link_ok(
        &d,
        &main_src,
        &bin,
        &[
            "--extern",
            &format!("ext_rs={}", rlib_path.display()),
            "-L",
            &format!("native={}", d.0.display()),
            "-C",
            "link-arg=-Wl,-rpath,@executable_path",
        ],
    );
    run_expect(&bin, &[], "ext05=43");
}
