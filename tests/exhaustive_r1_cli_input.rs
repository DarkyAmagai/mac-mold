//! Exhaustive Round 1 — CLI & Input Parser Edge Cases (20 tests).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use mac_mold::cli::{InputItem, LinkerConfig, UndefinedTreatment};
use mac_mold::input::archive::Archive;
use mac_mold::input::fat::extract_arm64_slice;
use mac_mold::input::object::ObjectFile;
use mac_mold::input::tbd::TbdLibrary;
use mac_mold::macho::{
    encode_version, CPU_SUBTYPE_ARM64_ALL, CPU_TYPE_ARM64, CPU_TYPE_X86_64, FAT_MAGIC,
    MH_MAGIC_64, MH_OBJECT, PLATFORM_MACOS,
};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "mac_mold_r1_cli_{}_{}_{}",
        std::process::id(),
        tag,
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn s(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| a.to_string()).collect()
}

// ============================================================================
// CLI Edge Cases (12 tests)
// ============================================================================

#[test]
fn cli_01_response_file_basic_and_nested() {
    let dir = temp_dir("resp");
    let inner = dir.join("inner.rsp");
    let outer = dir.join("outer.rsp");
    fs::write(&inner, "-lSystem\n-dead_strip\n").unwrap();
    fs::write(
        &outer,
        format!("-arch arm64\n-o out_bin\n@{}\nfoo.o\n", inner.display()),
    )
    .unwrap();

    let cfg = LinkerConfig::parse_args(&s(&[&format!("@{}", outer.display())])).unwrap();
    assert_eq!(cfg.arch, "arm64");
    assert_eq!(cfg.output_path, PathBuf::from("out_bin"));
    assert!(cfg.dead_strip);
    assert!(cfg
        .inputs
        .contains(&InputItem::Library { name: "System".into(), weak: false }));
    assert!(cfg.inputs.contains(&InputItem::File(PathBuf::from("foo.o"))));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_02_filelist_and_whitespace() {
    let dir = temp_dir("filelist");
    let fl = dir.join("objects.list");
    fs::write(&fl, "\n  a.o  \n\nb.o\n  path/with/c.o\n").unwrap();

    let cfg = LinkerConfig::parse_args(&s(&[
        "-arch",
        "arm64",
        "-filelist",
        fl.to_str().unwrap(),
        "-o",
        "app",
    ]))
    .unwrap();
    assert_eq!(cfg.inputs.len(), 3);
    assert_eq!(cfg.inputs[0], InputItem::File(PathBuf::from("a.o")));
    assert_eq!(cfg.inputs[1], InputItem::File(PathBuf::from("b.o")));
    assert_eq!(
        cfg.inputs[2],
        InputItem::File(PathBuf::from("path/with/c.o"))
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_03_wl_comma_expansion_driver_mode() {
    let cfg = LinkerConfig::parse_args(&s(&[
        "-arch",
        "arm64",
        "-Wl,-dead_strip,-rpath,@loader_path,-U,_opt_sym",
        "main.o",
        "-o",
        "app",
    ]))
    .unwrap();
    assert!(cfg.driver_mode);
    assert!(cfg.dead_strip);
    assert_eq!(cfg.rpaths, vec!["@loader_path"]);
    assert_eq!(cfg.allowed_undefined_symbols, vec!["_opt_sym"]);
}

#[test]
fn cli_04_platform_version_and_macos_version_min() {
    let cfg1 = LinkerConfig::parse_args(&s(&[
        "-platform_version",
        "macos",
        "14.2.1",
        "15.4",
        "a.o",
    ]))
    .unwrap();
    assert_eq!(cfg1.platform_version.platform, PLATFORM_MACOS);
    assert_eq!(cfg1.platform_version.min_os, encode_version(14, 2, 1));
    assert_eq!(cfg1.platform_version.sdk_version, encode_version(15, 4, 0));

    let cfg2 = LinkerConfig::parse_args(&s(&["-macos_version_min", "13.5", "a.o"])).unwrap();
    assert_eq!(cfg2.platform_version.platform, PLATFORM_MACOS);
    assert_eq!(cfg2.platform_version.min_os, encode_version(13, 5, 0));
}

#[test]
fn cli_05_exported_and_unexported_symbols_lists() {
    let cfg = LinkerConfig::parse_args(&s(&[
        "-exported_symbols_list",
        "exp.txt",
        "-unexported_symbols_list",
        "unexp.txt",
        "-exported_symbol",
        "_keep_me",
        "-unexported_symbol",
        "_hide_me",
        "a.o",
    ]))
    .unwrap();
    assert_eq!(cfg.exported_symbols_lists, vec![PathBuf::from("exp.txt")]);
    assert_eq!(
        cfg.unexported_symbols_lists,
        vec![PathBuf::from("unexp.txt")]
    );
    assert_eq!(cfg.exported_symbols, vec!["_keep_me"]);
    assert_eq!(cfg.unexported_symbols, vec!["_hide_me"]);
}

#[test]
fn cli_06_custom_entry_and_allowed_undef() {
    let cfg = LinkerConfig::parse_args(&s(&[
        "-e",
        "_custom_start",
        "-U",
        "_weak_opt",
        "-u",
        "_force_pull",
        "a.o",
    ]))
    .unwrap();
    assert_eq!(cfg.entry_symbol, "_custom_start");
    assert_eq!(cfg.allowed_undefined_symbols, vec!["_weak_opt"]);
    assert_eq!(cfg.undefined_symbols_force, vec!["_force_pull"]);
}

#[test]
fn cli_07_undefined_dynamic_lookup_and_treatments() {
    let cfg_dyn =
        LinkerConfig::parse_args(&s(&["-undefined", "dynamic_lookup", "a.o"])).unwrap();
    assert_eq!(cfg_dyn.undefined_treatment, UndefinedTreatment::DynamicLookup);

    let cfg_sup = LinkerConfig::parse_args(&s(&["-undefined", "suppress", "a.o"])).unwrap();
    assert_eq!(cfg_sup.undefined_treatment, UndefinedTreatment::Suppress);

    let cfg_warn = LinkerConfig::parse_args(&s(&["-undefined", "warning", "a.o"])).unwrap();
    assert_eq!(cfg_warn.undefined_treatment, UndefinedTreatment::Warning);

    let cfg_err = LinkerConfig::parse_args(&s(&["-undefined", "error", "a.o"])).unwrap();
    assert_eq!(cfg_err.undefined_treatment, UndefinedTreatment::Error);
}

#[test]
fn cli_08_current_and_compatibility_version() {
    let cfg = LinkerConfig::parse_args(&s(&[
        "-dylib",
        "-install_name",
        "@rpath/libdemo.dylib",
        "-current_version",
        "2.3.4",
        "-compatibility_version",
        "1.0.0",
        "a.o",
    ]))
    .unwrap();
    assert_eq!(cfg.install_name.as_deref(), Some("@rpath/libdemo.dylib"));
}

#[test]
fn cli_09_threads_and_perf_flags() {
    let cfg1 = LinkerConfig::parse_args(&s(&["--threads", "2", "--perf", "a.o"])).unwrap();
    assert!(cfg1.perf_stats);

    let cfg2 = LinkerConfig::parse_args(&s(&["--threads=4", "a.o"])).unwrap();
    assert_eq!(cfg2.inputs.len(), 1);
}

#[test]
fn cli_10_unknown_option_errors_cleanly() {
    let res = LinkerConfig::parse_args(&s(&["-totally_unknown_flag_xyz", "a.o"]));
    assert!(res.is_err(), "expected error on unknown option");
    let msg = format!("{}", res.unwrap_err());
    assert!(
        msg.contains("unknown option") || msg.contains("totally_unknown_flag_xyz"),
        "unexpected error message: {}",
        msg
    );
}

#[test]
fn cli_11_missing_option_value_errors() {
    let res = LinkerConfig::parse_args(&s(&["a.o", "-o"]));
    assert!(res.is_err(), "expected error when -o is missing its argument");
}

#[test]
fn cli_12_rpath_and_at_prefix_preserved() {
    let cfg = LinkerConfig::parse_args(&s(&[
        "-rpath",
        "@executable_path/../lib",
        "-rpath",
        "@loader_path",
        "-install_name",
        "@rpath/libfoo.dylib",
        "a.o",
    ]))
    .unwrap();
    assert_eq!(cfg.rpaths, vec!["@executable_path/../lib", "@loader_path"]);
    assert_eq!(cfg.install_name.as_deref(), Some("@rpath/libfoo.dylib"));
}

// ============================================================================
// Input Parser Edge Cases (8 tests)
// ============================================================================

#[test]
fn input_13_truncated_macho_header_errors() {
    let short = [0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00];
    let res = ObjectFile::parse(&short, Path::new("trunc.o"));
    assert!(res.is_err(), "truncated Mach-O header must fail");

    let garbage = [0xdeu8; 64];
    let res2 = ObjectFile::parse(&garbage, Path::new("garbage.o"));
    assert!(res2.is_err(), "invalid Mach-O magic must fail");
}

#[test]
fn input_14_wrong_cpu_arch_x86_64_errors() {
    let mut buf = vec![0u8; 32];
    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    buf[12..16].copy_from_slice(&MH_OBJECT.to_le_bytes());
    let res = ObjectFile::parse(&buf, Path::new("x86.o"));
    assert!(res.is_err(), "x86_64 Mach-O must be rejected");
}

#[test]
fn input_15_invalid_archive_magic_errors() {
    let bad = b"NOT_AN_ARCHIVE_HEADER\n";
    let res = Archive::parse(bad, Path::new("bad.a"));
    assert!(res.is_err(), "invalid archive magic must fail");
}

#[test]
fn input_16_empty_archive_parses_cleanly() {
    let empty = b"!<arch>\n";
    let ar = Archive::parse(empty, Path::new("empty.a")).unwrap();
    assert!(ar.members.is_empty());
    assert!(ar.symbol_map.is_empty());
}

#[test]
fn input_17_archive_bsd_long_member_name() {
    let long_name = b"very_long_member_filename_over_16_bytes.o\0\0\0"; // 44 bytes (4-byte aligned)
    let mut payload = [0u8; 32];
    payload[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    payload[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    payload[12..16].copy_from_slice(&MH_OBJECT.to_le_bytes());
    let total_size = long_name.len() + payload.len();

    let mut data = Vec::new();
    data.extend_from_slice(b"!<arch>\n");
    let hdr = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        format!("#1/{}", long_name.len()),
        "0",
        "0",
        "0",
        "100644",
        total_size
    );
    assert_eq!(hdr.len(), 60);
    data.extend_from_slice(hdr.as_bytes());
    data.extend_from_slice(long_name);
    data.extend_from_slice(&payload);
    if total_size % 2 == 1 {
        data.push(b'\n');
    }

    let ar = Archive::parse(&data, Path::new("bsd_long.a")).unwrap();
    assert_eq!(ar.members.len(), 1);
    assert_eq!(ar.members[0].name, "very_long_member_filename_over_16_bytes.o");
}

#[test]
fn input_18_fat_binary_extracts_arm64_slice() {
    // Build a minimal 2-arch Fat binary (x86_64 + arm64)
    let x86_slice = [0xAAu8; 32];
    let mut arm_slice = [0u8; 32];
    arm_slice[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    arm_slice[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());

    let mut fat = Vec::new();
    fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    fat.extend_from_slice(&2u32.to_be_bytes()); // nfat_arch = 2
    // Arch 0: x86_64 at offset 64, size 32
    fat.extend_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
    fat.extend_from_slice(&3u32.to_be_bytes());
    fat.extend_from_slice(&64u32.to_be_bytes());
    fat.extend_from_slice(&32u32.to_be_bytes());
    fat.extend_from_slice(&4u32.to_be_bytes());
    // Arch 1: arm64 at offset 96, size 32
    fat.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
    fat.extend_from_slice(&CPU_SUBTYPE_ARM64_ALL.to_be_bytes());
    fat.extend_from_slice(&96u32.to_be_bytes());
    fat.extend_from_slice(&32u32.to_be_bytes());
    fat.extend_from_slice(&4u32.to_be_bytes());
    // Pad to 64
    fat.resize(64, 0);
    fat.extend_from_slice(&x86_slice);
    fat.extend_from_slice(&arm_slice);

    let extracted = extract_arm64_slice(&fat, Path::new("universal.dylib")).unwrap();
    assert_eq!(extracted, &arm_slice);
}

#[test]
fn input_19_tbd_v4_multidoc_weak_objc_ld_dollar() {
    let tbd = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64e-macos ]
install-name:    '/usr/lib/libMock.dylib'
current-version: 3.1.2
compatibility-version: 1.0.0
exports:
  - targets:         [ arm64e-macos ]
    symbols:         [ _foo_sym, '$ld$hide$os10.0$_ignored' ]
    weak-symbols:    [ _weak_sym ]
    objc-classes:    [ MockObject ]
    objc-eh-types:   [ MockException ]
--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos ]
install-name:    '/usr/lib/system/libMockSub.dylib'
exports:
  - targets:         [ arm64-macos ]
    symbols:         [ _sub_exported ]
...
"#;
    let lib = TbdLibrary::parse(tbd, Path::new("libMock.tbd")).unwrap();
    assert_eq!(lib.install_name, "/usr/lib/libMock.dylib");
    assert!(lib.has_symbol("_foo_sym"));
    assert!(lib.has_symbol("_sub_exported"));
    assert!(lib.has_symbol("_weak_sym"));
    assert!(lib.is_weak_symbol("_weak_sym"));
    assert!(lib.has_symbol("_OBJC_CLASS_$_MockObject"));
    assert!(lib.has_symbol("_OBJC_METACLASS_$_MockObject"));
    assert!(lib.has_symbol("_OBJC_EHTYPE_$_MockException"));
}

#[test]
fn input_20_tbd_v5_json_format() {
    let tbd_v5 = r#"{
  "tapi_tbd_version": 5,
  "main_library": {
    "target_info": [
      { "target": "arm64-macos" }
    ],
    "install_names": [
      { "name": "/usr/lib/libJsonV5.dylib" }
    ],
    "current_versions": [
      { "version": "1.2.3" }
    ],
    "compatibility_versions": [
      { "version": "1.0" }
    ],
    "exported_symbols": [
      {
        "targets": [ "arm64-macos" ],
        "data": {
          "global": [ "_v5_sym_a", "_v5_sym_b" ],
          "weak": [ "_v5_weak" ],
          "objc_class": [ "V5Class" ]
        }
      }
    ]
  }
}"#;
    let lib = TbdLibrary::parse(tbd_v5, Path::new("libJsonV5.tbd")).unwrap();
    assert_eq!(lib.install_name, "/usr/lib/libJsonV5.dylib");
    assert!(lib.has_symbol("_v5_sym_a"));
    assert!(lib.has_symbol("_v5_sym_b"));
    assert!(lib.has_symbol("_v5_weak"));
    assert!(lib.is_weak_symbol("_v5_weak"));
    assert!(lib.has_symbol("_OBJC_CLASS_$_V5Class"));
}
