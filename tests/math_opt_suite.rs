//! Mathematical Optimization Models Test Suite (14 tests):
//!
//! 1. LPT Scheduling (Graham's theorem): skewed input sizes & archive members, 1 vs 2 threads
//! 2. LPT + Weighted Relocation Partitioning: deterministic output across thread counts
//! 3. CHD Minimal Perfect Hashing (MPH) in `TbdCacheIndex`: 2,500+ symbols O(1) positive & negative queries
//! 4. CHD MPH edge cases: empty weak/tlv tables & singleton bucket direct displacement
//! 5. CHD MPH cache migration: legacy/corrupt `MMTBDC02` cache cleanly rejected & rebuilt as `MMTBDC03`
//! 6. Safe ICF (`--icf=safe` / `-deduplicate`): folds identical non-address-taken functions & shrinks `__text`
//! 7. Safe ICF vs All ICF (`--icf=safe` vs `--icf=all`): preserves `&f != &g` in Safe, folds in All
//! 8. Hopcroft-style Partition Refinement: 2-level call chains (identical chains fold, differing targets split)
//! 9. CLI validation: invalid `--icf=bogus` errors cleanly
//! 10. Call-Graph Clustering (C3 / HFSort): packs `_main` and hot call chain into a single 16 KiB page
//! 11. Call-Graph Clustering respects `-order_file` override
//! 12. Reverse-lexicographic Suffix Merging (`__cstring`): deduplicates & tail-merges `"world"` into `"hello world"`
//! 13. Alignment-based Bin Packing: eliminates alternating 1B/64B padding waste in `__DATA,__data`
//! 14. Alignment-based Bin Packing respects `-order_file` override

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use mac_mold::input::tbd::{tbd_cache_key_for_path, TbdLibrary};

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
            "mac_mold_math_{}_{}_{}",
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
    let out = Command::new("clang")
        .args(["-arch", "arm64", "-O2", "-c"])
        .args(extra)
        .arg(src)
        .arg("-o")
        .arg(obj)
        .output()
        .expect("clang failed");
    assert!(
        out.status.success(),
        "clang failed for {}:\n{}",
        src.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn link_mold(args: &[&str]) -> Output {
    Command::new(mac_mold_bin())
        .env("MAC_MOLD_THREADS", "2")
        .args([
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "14.0",
            "15.0",
            "-syslibroot",
            sdk_path(),
        ])
        .args(args)
        .output()
        .expect("mac-mold invocation failed")
}

fn run_bin(bin: &Path) -> String {
    let out = Command::new(bin).output().expect("running binary failed");
    assert!(
        out.status.success(),
        "binary {} exited {:?}\nstdout: {}\nstderr: {}",
        bin.display(),
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn nm_symbol_addrs(bin: &Path) -> HashMap<String, u64> {
    let out = Command::new("nm")
        .args(["-n", bin.to_str().unwrap()])
        .output()
        .expect("nm failed");
    assert!(out.status.success(), "nm failed");
    let text = String::from_utf8_lossy(&out.stdout);
    let mut map = HashMap::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 {
            if let Ok(addr) = u64::from_str_radix(parts[0], 16) {
                map.insert(parts[2].to_string(), addr);
            }
        }
    }
    map
}

fn otool_section_size(bin: &Path, seg: &str, sect: &str) -> u64 {
    let out = Command::new("otool")
        .args(["-l", bin.to_str().unwrap()])
        .output()
        .expect("otool failed");
    assert!(out.status.success(), "otool -l failed");
    let text = String::from_utf8_lossy(&out.stdout);
    let mut cur_sect = String::new();
    let mut cur_seg = String::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("sectname ") {
            cur_sect = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("segname ") {
            cur_seg = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("size ") {
            if cur_seg == seg && cur_sect == sect {
                let hex = rest.trim().trim_start_matches("0x");
                return u64::from_str_radix(hex, 16).unwrap();
            }
        }
    }
    panic!("section {},{} not found in {}", seg, sect, bin.display());
}

// ============================================================================
// Model 1: LPT Scheduling (Graham's theorem)
// ============================================================================

#[test]
fn math_01_lpt_skewed_inputs_deterministic_across_threads() {
    let td = TestDir::new("lpt_skew");
    let mut objs = Vec::new();

    // Create 8 tiny objects followed by 1 huge object at the end (worst case for naive FIFO).
    for i in 0..8 {
        let src = td.write(
            &format!("tiny_{}.c", i),
            &format!("int tiny_{}(int x) {{ return x + {}; }}\n", i, i + 1),
        );
        let obj = td.path(&format!("tiny_{}.o", i));
        compile_c(&src, &obj, &[]);
        objs.push(obj);
    }

    let mut huge_code = String::new();
    for j in 0..120 {
        huge_code.push_str(&format!(
            "__attribute__((noinline)) int huge_fn_{}(int x) {{ return (x * {}) ^ {}; }}\n",
            j,
            j + 3,
            j * 7
        ));
    }
    huge_code.push_str("int huge_sum(int x) { int s = 0;\n");
    for j in 0..120 {
        huge_code.push_str(&format!("  s += huge_fn_{}(x);\n", j));
    }
    huge_code.push_str("  return s; }\n");
    let huge_src = td.write("huge.c", &huge_code);
    let huge_obj = td.path("huge.o");
    compile_c(&huge_src, &huge_obj, &[]);
    objs.push(huge_obj);

    let main_src = td.write(
        "main.c",
        r#"
        #include <stdio.h>
        int tiny_0(int); int tiny_1(int); int tiny_2(int); int tiny_3(int);
        int tiny_4(int); int tiny_5(int); int tiny_6(int); int tiny_7(int);
        int huge_sum(int);
        int main(void) {
            int r = tiny_0(1)+tiny_1(2)+tiny_2(3)+tiny_3(4)+tiny_4(5)+tiny_5(6)+tiny_6(7)+tiny_7(8)+huge_sum(11);
            printf("lpt=%d\n", r);
            return 0;
        }
        "#,
    );
    let main_obj = td.path("main.o");
    compile_c(&main_src, &main_obj, &[]);
    objs.push(main_obj);

    let bin1 = td.path("t1/out");
    let bin2 = td.path("t2/out");
    fs::create_dir_all(bin1.parent().unwrap()).unwrap();
    fs::create_dir_all(bin2.parent().unwrap()).unwrap();
    let obj_strs: Vec<&str> = objs.iter().map(|p| p.to_str().unwrap()).collect();

    let mut args1 = vec!["-o", bin1.to_str().unwrap(), "--threads", "1", "-no_uuid"];
    args1.extend_from_slice(&obj_strs);
    args1.push("-lSystem");
    assert!(link_mold(&args1).status.success());

    let mut args2 = vec!["-o", bin2.to_str().unwrap(), "--threads", "2", "-no_uuid"];
    args2.extend_from_slice(&obj_strs);
    args2.push("-lSystem");
    assert!(link_mold(&args2).status.success());

    assert_eq!(run_bin(&bin1), run_bin(&bin2));
    assert_eq!(
        fs::read(&bin1).unwrap(),
        fs::read(&bin2).unwrap(),
        "LPT parallel scheduling must produce byte-for-byte identical output for 1 vs 2 threads"
    );
}

#[test]
fn math_02_lpt_archive_and_weighted_reloc_partitioning_deterministic() {
    let td = TestDir::new("lpt_ar");
    let mut ar_objs = Vec::new();
    for i in 0..10 {
        // Alternate tiny and larger archive members.
        let mut body = String::new();
        let reps = if i % 3 == 2 { 40 } else { 2 };
        for j in 0..reps {
            body.push_str(&format!(
                "static int helper_{}_{}(int v) {{ return v + {}; }}\n",
                i,
                j,
                i * 100 + j
            ));
        }
        body.push_str(&format!("int ar_entry_{}(int v) {{ int s = 0;", i));
        for j in 0..reps {
            body.push_str(&format!(" s += helper_{}_{}(v);", i, j));
        }
        body.push_str(" return s; }\n");
        let src = td.write(&format!("m_{}.c", i), &body);
        let obj = td.path(&format!("m_{}.o", i));
        compile_c(&src, &obj, &[]);
        ar_objs.push(obj);
    }

    let ar_path = td.path("libskew.a");
    let ar_status = Command::new("ar")
        .arg("rcs")
        .arg(&ar_path)
        .args(&ar_objs)
        .status()
        .expect("ar failed");
    assert!(ar_status.success());

    let main_src = td.write(
        "main.c",
        r#"
        #include <stdio.h>
        int ar_entry_0(int); int ar_entry_2(int); int ar_entry_5(int); int ar_entry_8(int);
        int main(void) {
            printf("ar=%d\n", ar_entry_0(3)+ar_entry_2(4)+ar_entry_5(5)+ar_entry_8(6));
            return 0;
        }
        "#,
    );
    let main_obj = td.path("main.o");
    compile_c(&main_src, &main_obj, &[]);

    let bin1 = td.path("ar1/out");
    let bin2 = td.path("ar2/out");
    fs::create_dir_all(bin1.parent().unwrap()).unwrap();
    fs::create_dir_all(bin2.parent().unwrap()).unwrap();
    let res1 = link_mold(&[
        "-o",
        bin1.to_str().unwrap(),
        "--threads",
        "1",
        "-no_uuid",
        main_obj.to_str().unwrap(),
        "-force_load",
        ar_path.to_str().unwrap(),
        "-lSystem",
    ]);
    assert!(res1.status.success());

    let res2 = link_mold(&[
        "-o",
        bin2.to_str().unwrap(),
        "--threads",
        "2",
        "-no_uuid",
        main_obj.to_str().unwrap(),
        "-force_load",
        ar_path.to_str().unwrap(),
        "-lSystem",
    ]);
    assert!(res2.status.success());

    assert_eq!(run_bin(&bin1), run_bin(&bin2));
    assert_eq!(fs::read(&bin1).unwrap(), fs::read(&bin2).unwrap());
}

// ============================================================================
// Model 2: CHD Minimal Perfect Hashing (MPH) in `TbdCacheIndex`
// ============================================================================

#[test]
fn math_03_tbd_mph_cache_o1_lookup_and_negative_queries() {
    let td = TestDir::new("tbd_mph_large");
    let mut syms = Vec::with_capacity(2500);
    let mut weak = Vec::with_capacity(100);
    let mut tlvs = Vec::with_capacity(50);

    for i in 0..2500 {
        syms.push(format!("_mph_sym_{:05}", i));
    }
    for i in 0..100 {
        weak.push(format!("_mph_weak_{:04}", i));
    }
    for i in 0..50 {
        tlvs.push(format!("_mph_tlv_{:04}", i));
    }

    let tbd_content = format!(
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libmph_test.dylib'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ {} ]\n    weak-symbols: [ {} ]\n    thread-local-symbols: [ {} ]\n...\n",
        syms.join(", "),
        weak.join(", "),
        tlvs.join(", "),
    );
    let tbd_path = td.write("libmph_test.tbd", &tbd_content);

    // First parse populates the MMTBDC03 CHD MPH disk cache.
    let lib1 = TbdLibrary::parse_file(&tbd_path).expect("initial tbd parse failed");
    assert_eq!(lib1.symbol_count(), 2500 + 100 + 50);

    // Second parse hits the zero-copy mmap CHD MPH disk cache.
    let lib2 = TbdLibrary::parse_file(&tbd_path).expect("cached tbd parse failed");
    assert!(
        lib2.cache_index.is_some(),
        "second parse must hit MMTBDC03 CHD MPH cache"
    );
    assert!(
        lib2.symbols.is_empty(),
        "zero-copy MPH cache hit must not allocate HashSet"
    );

    // Verify 100% of positive queries.
    for s in &syms {
        assert!(lib2.has_symbol(s), "missing regular symbol {}", s);
        assert!(!lib2.is_weak_symbol(s));
        assert!(!lib2.is_tlv_symbol(s));
    }
    for s in &weak {
        assert!(lib2.has_symbol(s), "missing weak symbol {}", s);
        assert!(lib2.is_weak_symbol(s), "weak flag missing for {}", s);
    }
    for s in &tlvs {
        assert!(lib2.has_symbol(s), "missing tlv symbol {}", s);
        assert!(lib2.is_tlv_symbol(s), "tlv flag missing for {}", s);
    }

    // Verify 1,000 negative queries including empty string and near-miss prefixes/suffixes.
    assert!(!lib2.has_symbol(""));
    assert!(!lib2.has_symbol("_mph_sym_"));
    assert!(!lib2.has_symbol("_mph_sym_00000_extra"));
    for i in 2500..3500 {
        let missing = format!("_mph_sym_{:05}", i);
        assert!(!lib2.has_symbol(&missing), "false positive for {}", missing);
    }
}

#[test]
fn math_04_tbd_mph_empty_and_singleton_edge_cases() {
    let td = TestDir::new("tbd_mph_edge");
    let tbd_content = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libmph_single.dylib'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _only_one_symbol ]\n...\n";
    let tbd_path = td.write("libmph_single.tbd", tbd_content);

    let _ = TbdLibrary::parse_file(&tbd_path).expect("parse 1 failed");
    let lib = TbdLibrary::parse_file(&tbd_path).expect("parse 2 failed");
    assert!(lib.cache_index.is_some());
    assert_eq!(lib.symbol_count(), 1);
    assert!(lib.has_symbol("_only_one_symbol"));
    assert!(!lib.has_symbol("_other_symbol"));
    assert!(!lib.is_weak_symbol("_only_one_symbol"));
    assert!(!lib.is_tlv_symbol("_only_one_symbol"));
}

#[test]
fn math_05_tbd_mph_legacy_v2_cache_rejected_and_rebuilt() {
    let td = TestDir::new("tbd_mph_v2");
    let tbd_content = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libmph_v2.dylib'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _alpha, _beta, _gamma ]\n...\n";
    let tbd_path = td.write("libmph_v2.tbd", tbd_content);

    let (cache_path, _, _, _) = tbd_cache_key_for_path(&tbd_path).expect("cache key");
    if let Some(parent) = cache_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    // Write a legacy v2 header (`MMTBDC02`) that must be rejected cleanly.
    let mut legacy = vec![0u8; 128];
    legacy[0..8].copy_from_slice(b"MMTBDC02");
    fs::write(&cache_path, &legacy).unwrap();

    let lib = TbdLibrary::parse_file(&tbd_path).expect("reparse after legacy v2 must succeed");
    assert!(lib.has_symbol("_alpha"));
    assert!(lib.has_symbol("_beta"));
    assert!(lib.has_symbol("_gamma"));

    // Cache file on disk must now have the new MMTBDC04 magic.
    let rebuilt = fs::read(&cache_path).unwrap();
    assert_eq!(&rebuilt[0..8], b"MMTBDC04");
}

// ============================================================================
// Model 3: Identical Code Folding (ICF) via Partition Refinement
// ============================================================================

#[test]
fn math_06_icf_safe_folds_identical_non_address_taken_functions() {
    let td = TestDir::new("icf_safe");
    let src = td.write(
        "icf.c",
        r#"
        #include <stdio.h>
        __attribute__((noinline)) int dup_1(int x) { return (x * 13 + 7) ^ 0x55; }
        __attribute__((noinline)) int dup_2(int x) { return (x * 13 + 7) ^ 0x55; }
        __attribute__((noinline)) int dup_3(int x) { return (x * 13 + 7) ^ 0x55; }
        __attribute__((noinline)) int dup_4(int x) { return (x * 13 + 7) ^ 0x55; }
        __attribute__((noinline)) int dup_5(int x) { return (x * 13 + 7) ^ 0x55; }
        int main(void) {
            int s = dup_1(1) + dup_2(2) + dup_3(3) + dup_4(4) + dup_5(5);
            printf("icf=%d\n", s);
            return 0;
        }
        "#,
    );
    let obj = td.path("icf.o");
    compile_c(&src, &obj, &[]);

    let bin_none = td.path("bin_none");
    let bin_safe = td.path("bin_safe");

    assert!(link_mold(&[
        "-o",
        bin_none.to_str().unwrap(),
        "--icf=none",
        obj.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());
    assert!(link_mold(&[
        "-o",
        bin_safe.to_str().unwrap(),
        "--icf=safe",
        obj.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());

    assert_eq!(run_bin(&bin_none), run_bin(&bin_safe));

    let addrs_none = nm_symbol_addrs(&bin_none);
    let addrs_safe = nm_symbol_addrs(&bin_safe);

    assert_ne!(addrs_none["_dup_1"], addrs_none["_dup_2"]);
    assert_eq!(
        addrs_safe["_dup_1"], addrs_safe["_dup_2"],
        "--icf=safe should fold identical non-address-taken functions"
    );
    assert_eq!(addrs_safe["_dup_1"], addrs_safe["_dup_5"]);

    let text_none = otool_section_size(&bin_none, "__TEXT", "__text");
    let text_safe = otool_section_size(&bin_safe, "__TEXT", "__text");
    assert!(
        text_safe < text_none,
        "__TEXT,__text should shrink with --icf=safe ({} vs {})",
        text_safe,
        text_none
    );
}

#[test]
fn math_07_icf_safe_preserves_func_ptr_identity_while_all_folds() {
    let td = TestDir::new("icf_safe_vs_all");
    let src = td.write(
        "fp.c",
        r#"
        #include <stdio.h>
        __attribute__((noinline)) int fp_a(int x) { return x * 3 + 1; }
        __attribute__((noinline)) int fp_b(int x) { return x * 3 + 1; }
        typedef int (*fn_t)(int);
        volatile fn_t p1 = fp_a;
        volatile fn_t p2 = fp_b;
        int main(void) {
            printf("same=%d val=%d\n", (void*)p1 == (void*)p2 ? 1 : 0, p1(10) + p2(20));
            return 0;
        }
        "#,
    );
    let obj = td.path("fp.o");
    compile_c(&src, &obj, &[]);

    let bin_safe = td.path("bin_safe");
    let bin_all = td.path("bin_all");

    assert!(link_mold(&[
        "-o",
        bin_safe.to_str().unwrap(),
        "--icf=safe",
        obj.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());
    assert!(link_mold(&[
        "-o",
        bin_all.to_str().unwrap(),
        "--icf=all",
        obj.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());

    assert_eq!(
        run_bin(&bin_safe).trim(),
        "same=0 val=92",
        "--icf=safe must preserve function pointer identity for address-taken functions"
    );
    assert_eq!(
        run_bin(&bin_all).trim(),
        "same=1 val=92",
        "--icf=all must fold identical address-taken functions"
    );
}

#[test]
fn math_08_icf_hopcroft_chained_and_distinguishing_refinement() {
    let td = TestDir::new("icf_hopcroft");
    let src = td.write(
        "chain.c",
        r#"
        #include <stdio.h>
        __attribute__((noinline)) int leaf_a1(int x) { return x + 100; }
        __attribute__((noinline)) int leaf_a2(int x) { return x + 100; }
        __attribute__((noinline)) int leaf_b(int x)  { return x + 200; }

        __attribute__((noinline)) int wrap_a1(int x) { return leaf_a1(x) * 2; }
        __attribute__((noinline)) int wrap_a2(int x) { return leaf_a2(x) * 2; }
        __attribute__((noinline)) int wrap_b(int x)  { return leaf_b(x) * 2; }

        int main(void) {
            printf("res=%d,%d,%d\n", wrap_a1(5), wrap_a2(5), wrap_b(5));
            return 0;
        }
        "#,
    );
    let obj = td.path("chain.o");
    compile_c(&src, &obj, &[]);

    let bin = td.path("chain_bin");
    assert!(link_mold(&[
        "-o",
        bin.to_str().unwrap(),
        "--icf=safe",
        obj.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());

    assert_eq!(run_bin(&bin).trim(), "res=210,210,410");

    let addrs = nm_symbol_addrs(&bin);
    assert_eq!(
        addrs["_leaf_a1"], addrs["_leaf_a2"],
        "identical leaves must fold"
    );
    assert_eq!(
        addrs["_wrap_a1"], addrs["_wrap_a2"],
        "wrappers calling equivalent leaves must fold via Hopcroft refinement"
    );
    assert_ne!(
        addrs["_wrap_a1"], addrs["_wrap_b"],
        "wrapper calling distinct leaf_b must be refined into a separate equivalence class"
    );
}

#[test]
fn math_09_icf_invalid_flag_errors_cleanly() {
    let out = link_mold(&["--icf=bogus", "-o", "/tmp/unused_icf_err"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid --icf value"),
        "expected clean CLI error, got: {}",
        stderr
    );
}

// ============================================================================
// Model 4: Call-Graph Clustering (C3 / HFSort heuristic)
// ============================================================================

#[test]
fn math_10_call_graph_clustering_places_entry_and_callees_together() {
    let td = TestDir::new("cg_cluster");

    // Create 3 separate objects: cold filler functions in obj1, hot chain in obj2, main in obj3.
    let mut cold_src = String::new();
    for i in 0..150 {
        cold_src.push_str(&format!(
            "__attribute__((noinline)) int cold_{}(int x) {{ volatile int a = x + {}; return a * 3 + {}; }}\n",
            i, i, i * 2
        ));
    }
    let cold_c = td.write("cold.c", &cold_src);
    let cold_o = td.path("cold.o");
    compile_c(&cold_c, &cold_o, &["-O0"]);

    let hot_c = td.write(
        "hot.c",
        r#"
        __attribute__((noinline)) int hot_c(int x) { return x * 5 + 1; }
        __attribute__((noinline)) int hot_b(int x) { return hot_c(x) + hot_c(x + 1); }
        __attribute__((noinline)) int hot_a(int x) { return hot_b(x) + hot_b(x + 2); }
        "#,
    );
    let hot_o = td.path("hot.o");
    compile_c(&hot_c, &hot_o, &[]);

    let main_c = td.write(
        "main.c",
        r#"
        #include <stdio.h>
        int hot_a(int);
        int main(void) {
            printf("hot=%d\n", hot_a(7));
            return 0;
        }
        "#,
    );
    let main_o = td.path("main.o");
    compile_c(&main_c, &main_o, &[]);

    let bin = td.path("cg_bin");
    // Pass cold_o FIRST so without clustering `_main` and `_hot_*` would be far after cold_0..149.
    assert!(link_mold(&[
        "-o",
        bin.to_str().unwrap(),
        cold_o.to_str().unwrap(),
        hot_o.to_str().unwrap(),
        main_o.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());

    assert_eq!(run_bin(&bin).trim(), "hot=174");

    let addrs = nm_symbol_addrs(&bin);
    let hot_addrs = [
        addrs["_main"],
        addrs["_hot_a"],
        addrs["_hot_b"],
        addrs["_hot_c"],
    ];
    let min_hot = *hot_addrs.iter().min().unwrap();
    let max_hot = *hot_addrs.iter().max().unwrap();
    let span = max_hot - min_hot;
    assert!(
        span < 4096,
        "call-graph clustering should pack _main -> hot_a -> hot_b -> hot_c tightly (span={} bytes)",
        span
    );
    assert!(
        addrs["_main"] < addrs["_cold_0"],
        "entry cluster (_main) should be placed before uncalled cold functions"
    );
}

#[test]
fn math_11_call_graph_clustering_respects_order_file() {
    let td = TestDir::new("cg_order_file");
    let src = td.write(
        "ord.c",
        r#"
        #include <stdio.h>
        __attribute__((noinline)) int fn_z(void) { return 3; }
        __attribute__((noinline)) int fn_y(void) { return fn_z() + 2; }
        __attribute__((noinline)) int fn_x(void) { return fn_y() + 1; }
        int main(void) { printf("ord=%d\n", fn_x()); return 0; }
        "#,
    );
    let obj = td.path("ord.o");
    compile_c(&src, &obj, &[]);

    let order_file = td.write("order.txt", "_fn_z\n_fn_y\n_fn_x\n_main\n");
    let bin = td.path("ord_bin");
    assert!(link_mold(&[
        "-o",
        bin.to_str().unwrap(),
        "-order_file",
        order_file.to_str().unwrap(),
        obj.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());

    assert_eq!(run_bin(&bin).trim(), "ord=6");
    let addrs = nm_symbol_addrs(&bin);
    assert!(addrs["_fn_z"] < addrs["_fn_y"]);
    assert!(addrs["_fn_y"] < addrs["_fn_x"]);
    assert!(addrs["_fn_x"] < addrs["_main"]);
}

// ============================================================================
// Model 5: Reverse-lexicographic Suffix Merging (`__cstring`)
// ============================================================================

#[test]
fn math_12_cstring_suffix_merging_dedup_and_tail_merge() {
    let td = TestDir::new("cstring_suffix");

    let u1 = td.write(
        "u1.c",
        r#"
        const char *get_full(void) { return "hello suffix world"; }
        const char *get_dup(void)  { return "hello suffix world"; }
        "#,
    );
    let u2 = td.write(
        "u2.c",
        r#"
        const char *get_tail1(void) { return "suffix world"; }
        const char *get_tail2(void) { return "world"; }
        const char *get_tail3(void) { return "d"; }
        "#,
    );
    let main_c = td.write(
        "main.c",
        r#"
        #include <stdio.h>
        #include <string.h>
        const char *get_full(void);
        const char *get_dup(void);
        const char *get_tail1(void);
        const char *get_tail2(void);
        const char *get_tail3(void);
        int main(void) {
            const char *f = get_full();
            const char *d = get_dup();
            const char *t1 = get_tail1();
            const char *t2 = get_tail2();
            const char *t3 = get_tail3();
            int ok = strcmp(f, "hello suffix world") == 0
                  && strcmp(d, "hello suffix world") == 0
                  && strcmp(t1, "suffix world") == 0
                  && strcmp(t2, "world") == 0
                  && strcmp(t3, "d") == 0;
            int merged = (d == f) && (t1 == f + 6) && (t2 == f + 13) && (t3 == f + 17);
            printf("ok=%d merged=%d\n", ok, merged);
            return 0;
        }
        "#,
    );

    let o1 = td.path("u1.o");
    let o2 = td.path("u2.o");
    let om = td.path("main.o");
    compile_c(&u1, &o1, &[]);
    compile_c(&u2, &o2, &[]);
    compile_c(&main_c, &om, &[]);

    let bin_merged = td.path("bin_merged");
    let bin_nodedup = td.path("bin_nodedup");

    assert!(link_mold(&[
        "-o",
        bin_merged.to_str().unwrap(),
        o1.to_str().unwrap(),
        o2.to_str().unwrap(),
        om.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());
    assert!(link_mold(&[
        "-o",
        bin_nodedup.to_str().unwrap(),
        "-no_deduplicate",
        o1.to_str().unwrap(),
        o2.to_str().unwrap(),
        om.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());

    assert_eq!(
        run_bin(&bin_merged).trim(),
        "ok=1 merged=1",
        "reverse-lexicographic suffix merging must fold duplicates and proper suffixes into the superstring"
    );
    assert_eq!(run_bin(&bin_nodedup).trim(), "ok=1 merged=0");

    let sz_merged = otool_section_size(&bin_merged, "__TEXT", "__cstring");
    let sz_nodedup = otool_section_size(&bin_nodedup, "__TEXT", "__cstring");
    assert!(
        sz_merged < sz_nodedup,
        "__TEXT,__cstring should shrink with suffix merging ({} vs {})",
        sz_merged,
        sz_nodedup
    );
}

// ============================================================================
// Model 6: Alignment-based Bin Packing
// ============================================================================

#[test]
fn math_13_alignment_bin_packing_reduces_data_padding() {
    let td = TestDir::new("align_pack");
    let mut objs = Vec::new();

    // 16 alternating pairs of separate objects: 1-byte (align=1) followed by 64-byte (align=64).
    // Naive alternating layout: 16 * (1 + 63 pad + 64) = 2048 bytes.
    // Alignment bin-packed layout: 16 * 64 + 16 * 1 = 1040 bytes!
    for i in 0..16 {
        let b = (i + 1) * 10;
        let small_src = td.write(
            &format!("small_{}.c", i),
            &format!("unsigned char byte_{i} = {v};\n", i = i, v = (i + 1)),
        );
        let small_obj = td.path(&format!("small_{}.o", i));
        compile_c(&small_src, &small_obj, &[]);
        objs.push(small_obj);

        let big_src = td.write(
            &format!("big_{}.c", i),
            &format!(
                "__attribute__((aligned(64))) unsigned long long big_{i}[8] = {{ {b1}, {b2}, {b3}, {b4}, {b5}, {b6}, {b7}, {b8} }};\n",
                i = i,
                b1 = b + 1,
                b2 = b + 2,
                b3 = b + 3,
                b4 = b + 4,
                b5 = b + 5,
                b6 = b + 6,
                b7 = b + 7,
                b8 = b + 8,
            ),
        );
        let big_obj = td.path(&format!("big_{}.o", i));
        compile_c(&big_src, &big_obj, &[]);
        objs.push(big_obj);
    }

    let mut main_code = String::from("#include <stdio.h>\n#include <stdint.h>\n");
    for i in 0..16 {
        main_code.push_str(&format!(
            "extern unsigned char byte_{i}; extern unsigned long long big_{i}[8];\n",
            i = i
        ));
    }
    main_code.push_str("int main(void) { int aligned_ok = 1; unsigned long long sum = 0;\n");
    for i in 0..16 {
        main_code.push_str(&format!(
            "  if (((uintptr_t)&big_{i} & 63) != 0) aligned_ok = 0;\n  sum += byte_{i} + big_{i}[0];\n",
            i = i
        ));
    }
    main_code.push_str("  printf(\"aligned=%d sum=%llu\\n\", aligned_ok, sum); return 0; }\n");
    let main_c = td.write("main.c", &main_code);
    let main_o = td.path("main.o");
    compile_c(&main_c, &main_o, &[]);
    objs.push(main_o);

    let bin = td.path("pack_bin");
    let mut args = vec!["-o", bin.to_str().unwrap()];
    let obj_strs: Vec<&str> = objs.iter().map(|p| p.to_str().unwrap()).collect();
    args.extend_from_slice(&obj_strs);
    args.push("-lSystem");
    assert!(link_mold(&args).status.success());

    let out = run_bin(&bin);
    assert!(
        out.starts_with("aligned=1 "),
        "all 64-byte aligned globals must remain 64-byte aligned, got: {}",
        out
    );

    let data_sz = otool_section_size(&bin, "__DATA", "__data");
    assert!(
        data_sz <= 1100,
        "alignment bin packing should compress __DATA,__data near ~1040 bytes (not ~2048), got {}",
        data_sz
    );
}

#[test]
fn math_14_alignment_bin_packing_respects_order_file() {
    let td = TestDir::new("align_order_file");
    let src = td.write(
        "dord.c",
        r#"
        #include <stdio.h>
        unsigned char g_small = 7;
        __attribute__((aligned(64))) unsigned long long g_big[8] = { 1,2,3,4,5,6,7,8 };
        int main(void) { printf("v=%u,%llu\n", g_small, g_big[0]); return 0; }
        "#,
    );
    let obj = td.path("dord.o");
    compile_c(&src, &obj, &[]);

    let order_file = td.write("dorder.txt", "_g_small\n_g_big\n");
    let bin = td.path("dord_bin");
    assert!(link_mold(&[
        "-o",
        bin.to_str().unwrap(),
        "-order_file",
        order_file.to_str().unwrap(),
        obj.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());

    assert_eq!(run_bin(&bin).trim(), "v=7,1");
    let addrs = nm_symbol_addrs(&bin);
    assert!(
        addrs["_g_small"] < addrs["_g_big"],
        "-order_file must override alignment bin packing"
    );
}

// ============================================================================
// Regression & Edge-Case Hardening Tests (Deep Review)
// ============================================================================

#[test]
fn math_15_icf_hopcroft_deep_chain_over_16_levels() {
    let td = TestDir::new("icf_deep_20");
    // Construct two 20-level call chains whose machine code is identical at levels 0..19
    // and differs only at level 20. A hardcoded 16-round refinement cap would unsoundly fold
    // a_0..a_3 into b_0..b_3!
    let mut code = String::from("#include <stdio.h>\n");
    code.push_str("__attribute__((noinline)) int a_20(int x) { return x + 111; }\n");
    code.push_str("__attribute__((noinline)) int b_20(int x) { return x + 222; }\n");
    for lvl in (0..20).rev() {
        code.push_str(&format!(
            "__attribute__((noinline)) int a_{lvl}(int x) {{ return a_{next}(x) + 1; }}\n",
            lvl = lvl,
            next = lvl + 1
        ));
        code.push_str(&format!(
            "__attribute__((noinline)) int b_{lvl}(int x) {{ return b_{next}(x) + 1; }}\n",
            lvl = lvl,
            next = lvl + 1
        ));
    }
    code.push_str(
        "int main(void) { printf(\"deep=%d,%d\\n\", a_0(10), b_0(10)); return 0; }\n",
    );

    let src = td.write("deep.c", &code);
    let obj = td.path("deep.o");
    compile_c(&src, &obj, &[]);

    let bin = td.path("deep_bin");
    assert!(link_mold(&[
        "-o",
        bin.to_str().unwrap(),
        "--icf=safe",
        obj.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());

    assert_eq!(
        run_bin(&bin).trim(),
        "deep=141,252",
        "Hopcroft refinement must converge past 16 rounds and never fold a_0 with b_0"
    );
    let addrs = nm_symbol_addrs(&bin);
    assert_ne!(addrs["_a_0"], addrs["_b_0"]);
    assert_ne!(addrs["_a_1"], addrs["_b_1"]);
}

#[test]
fn math_16_icf_mutually_recursive_and_cpp_exceptions() {
    let td = TestDir::new("icf_mutrec_cpp");

    // 1. Mutually recursive identical pairs should fold cleanly under --icf=safe.
    let c_src = td.write(
        "mutrec.c",
        r#"
        #include <stdio.h>
        __attribute__((noinline)) int odd_a(int n);
        __attribute__((noinline)) int even_a(int n) { return n == 0 ? 1 : odd_a(n - 1); }
        __attribute__((noinline)) int odd_a(int n)  { return n == 0 ? 0 : even_a(n - 1); }

        __attribute__((noinline)) int odd_b(int n);
        __attribute__((noinline)) int even_b(int n) { return n == 0 ? 1 : odd_b(n - 1); }
        __attribute__((noinline)) int odd_b(int n)  { return n == 0 ? 0 : even_b(n - 1); }

        int main(void) {
            printf("mr=%d,%d,%d,%d\n", even_a(6), odd_a(6), even_b(7), odd_b(7));
            return 0;
        }
        "#,
    );
    let c_obj = td.path("mutrec.o");
    compile_c(&c_src, &c_obj, &[]);
    let c_bin = td.path("mutrec_bin");
    assert!(link_mold(&[
        "-o",
        c_bin.to_str().unwrap(),
        "--icf=safe",
        c_obj.to_str().unwrap(),
        "-lSystem"
    ])
    .status
    .success());
    assert_eq!(run_bin(&c_bin).trim(), "mr=1,0,0,1");
    let addrs = nm_symbol_addrs(&c_bin);
    assert_eq!(
        addrs["_even_a"], addrs["_even_b"],
        "mutually recursive identical pairs must fold under Hopcroft refinement"
    );
    assert_eq!(addrs["_odd_a"], addrs["_odd_b"]);

    // 2. C++ functions with distinct catch blocks / LSDAs must remain sound under --icf=safe.
    let cpp_src = td.write(
        "eh.cpp",
        r#"
        #include <cstdio>
        struct TagA {};
        struct TagB {};
        __attribute__((noinline)) void throw_a() { throw TagA{}; }
        __attribute__((noinline)) void throw_b() { throw TagB{}; }
        __attribute__((noinline)) int catch_a() {
            try { throw_a(); } catch (const TagA&) { return 10; }
            return 0;
        }
        __attribute__((noinline)) int catch_b() {
            try { throw_b(); } catch (const TagB&) { return 20; }
            return 0;
        }
        int main() {
            std::printf("eh=%d,%d\n", catch_a(), catch_b());
            return 0;
        }
        "#,
    );
    let cpp_obj = td.path("eh.o");
    let cxx = Command::new("clang++")
        .args(["-arch", "arm64", "-O2", "-c"])
        .arg(&cpp_src)
        .arg("-o")
        .arg(&cpp_obj)
        .output()
        .expect("clang++ failed");
    assert!(
        cxx.status.success(),
        "clang++ failed:\n{}",
        String::from_utf8_lossy(&cxx.stderr)
    );
    let cpp_bin = td.path("eh_bin");
    let res = link_mold(&[
        "-o",
        cpp_bin.to_str().unwrap(),
        "--icf=safe",
        cpp_obj.to_str().unwrap(),
        "-lc++",
        "-lSystem",
    ]);
    assert!(
        res.status.success(),
        "linking C++ with --icf=safe failed:\n{}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(run_bin(&cpp_bin).trim(), "eh=10,20");
}

#[test]
fn math_17_tbd_mph_corrupt_i32_min_displacement_no_panic() {
    let td = TestDir::new("tbd_mph_i32min");
    let tbd_content = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libmph_i32min.dylib'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _sym_one, _sym_two ]\n...\n";
    let tbd_path = td.write("libmph_i32min.tbd", tbd_content);

    // Populate MMTBDC04 cache.
    let _ = TbdLibrary::parse_file(&tbd_path).expect("initial parse failed");
    let (cache_path, _, _, _) = tbd_cache_key_for_path(&tbd_path).expect("cache key");
    let mut bytes = fs::read(&cache_path).unwrap();
    assert_eq!(&bytes[0..8], b"MMTBDC04");

    // Read sym_off from header bytes [52..56] and corrupt its displacement slot(s) to i32::MIN.
    let sym_off = u32::from_le_bytes(bytes[52..56].try_into().unwrap()) as usize;
    let num_buckets = u32::from_le_bytes(bytes[sym_off + 8..sym_off + 12].try_into().unwrap()) as usize;
    let disp_off = u32::from_le_bytes(bytes[sym_off + 20..sym_off + 24].try_into().unwrap()) as usize;
    for b in 0..num_buckets {
        let p = disp_off + b * 4;
        bytes[p..p + 4].copy_from_slice(&(i32::MIN as u32).to_le_bytes());
    }
    fs::write(&cache_path, &bytes).unwrap();

    // Load the corrupted cache and query it — must NEVER panic on `-i32::MIN`.
    let lib = TbdLibrary::parse_file(&tbd_path).expect("loading corrupt disp cache must not fail");
    assert!(!lib.has_symbol("_sym_one"));
    assert!(!lib.has_symbol("_sym_two"));
    assert!(!lib.has_symbol("_nonexistent"));
}

#[test]
fn math_18_icf_map_file_and_flag_precedence() {
    let td = TestDir::new("icf_map_flags");
    let src = td.write(
        "mf.c",
        r#"
        #include <stdio.h>
        __attribute__((noinline)) int f1(int x) { return x * 7 + 3; }
        __attribute__((noinline)) int f2(int x) { return x * 7 + 3; }
        int main(void) {
            printf("s=%s v=%d\n", "suffix", f1(2) + f2(3));
            return 0;
        }
        "#,
    );
    let obj = td.path("mf.o");
    compile_c(&src, &obj, &[]);

    let bin = td.path("mf_bin");
    let map_path = td.path("mf.map");
    // `-no_deduplicate` followed by `--icf=safe`: last flag wins for ICF.
    let res = link_mold(&[
        "-o",
        bin.to_str().unwrap(),
        "-no_deduplicate",
        "--icf=safe",
        "-map",
        map_path.to_str().unwrap(),
        obj.to_str().unwrap(),
        "-lSystem",
    ]);
    assert!(res.status.success());
    assert_eq!(run_bin(&bin).trim(), "s=suffix v=41");

    let addrs = nm_symbol_addrs(&bin);
    assert_eq!(
        addrs["_f1"], addrs["_f2"],
        "--icf=safe after -no_deduplicate should enable ICF (last flag wins)"
    );
    let map_text = fs::read_to_string(&map_path).unwrap();
    assert!(map_text.contains("_f1") && map_text.contains("_f2"));
}
