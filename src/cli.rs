//! `ld64` and `cc`-driver compatible command-line argument parser.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{LinkerError, Result};
use crate::macho::{encode_version, PLATFORM_MACOS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind {
    Executable,
    Dylib,
    Bundle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndefinedTreatment {
    Error,
    Warning,
    Suppress,
    DynamicLookup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformVersion {
    pub platform: u32,
    pub min_os: u32,
    pub sdk_version: u32,
}

impl Default for PlatformVersion {
    fn default() -> Self {
        Self {
            platform: PLATFORM_MACOS,
            min_os: encode_version(15, 0, 0),
            sdk_version: encode_version(15, 0, 0),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IcfMode {
    /// Disable Identical Code Folding (default, matching `mold` and `lld`).
    #[default]
    None,
    /// Fold identical functions whose addresses are never taken (`--icf=safe` / `-deduplicate`).
    Safe,
    /// Fold all structurally identical functions including address-taken (`--icf=all`).
    All,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputItem {
    /// Object file (`.o`), static archive (`.a`), dylib (`.dylib`), or `.tbd`.
    File(PathBuf),
    /// Static archive loaded with `-force_load <path>`.
    ForceLoad(PathBuf),
    /// Library specified via `-l<name>` or `-weak-l<name>`.
    Library { name: String, weak: bool },
    /// Framework specified via `-framework <name>` or `-weak_framework <name>`.
    Framework { name: String, weak: bool },
}

#[derive(Debug, Clone)]
pub struct LinkerConfig {
    pub output_path: PathBuf,
    pub output_kind: OutputKind,
    pub arch: String,
    pub entry_symbol: String,
    pub platform_version: PlatformVersion,
    pub syslibroot: Option<PathBuf>,
    pub library_search_paths: Vec<PathBuf>,
    pub framework_search_paths: Vec<PathBuf>,
    pub inputs: Vec<InputItem>,
    pub weak_libraries: Vec<PathBuf>,
    pub reexport_libraries: Vec<PathBuf>,
    pub reexport_lib_names: Vec<String>,
    pub reexport_frameworks: Vec<String>,
    pub rpaths: Vec<String>,
    pub install_name: Option<String>,
    pub exported_symbols_lists: Vec<PathBuf>,
    pub unexported_symbols_lists: Vec<PathBuf>,
    pub exported_symbols: Vec<String>,
    pub unexported_symbols: Vec<String>,
    pub reexported_symbols: Vec<String>,
    pub undefined_symbols_force: Vec<String>,
    pub allowed_undefined_symbols: Vec<String>,
    pub sectcreate: Vec<(String, String, PathBuf)>,
    pub aliases: Vec<(String, String)>,
    pub order_file: Option<PathBuf>,
    pub map_file: Option<PathBuf>,
    pub dead_strip: bool,
    pub objc: bool,
    pub all_load: bool,
    pub dynamic: bool,
    pub pie: bool,
    pub demangle: bool,
    pub fixup_chains: bool,
    pub adhoc_codesign: bool,
    pub undefined_treatment: UndefinedTreatment,
    pub search_paths_first: bool,
    pub headerpad_max_install_names: bool,
    pub no_deduplicate: bool,
    pub icf: IcfMode,
    pub object_path_lto: Option<PathBuf>,
    pub lto_library: Option<PathBuf>,
    pub verbose: bool,
    pub print_version_and_exit: bool,
    pub print_help_and_exit: bool,
    pub driver_mode: bool,
    pub nostdlib: bool,
    pub nodefaultlibs: bool,
    pub perf_stats: bool,
    pub threads: Option<usize>,
    pub current_version: Option<u32>,
    pub compatibility_version: Option<u32>,
    pub headerpad: Option<u64>,
    pub flat_namespace: bool,
    pub no_uuid: bool,
    pub export_dynamic: bool,
    pub strip_debug: bool,
    pub strip_local: bool,
    pub is_bundle: bool,
}

impl Default for LinkerConfig {
    fn default() -> Self {
        Self {
            output_path: PathBuf::from("a.out"),
            output_kind: OutputKind::Executable,
            arch: "arm64".to_string(),
            entry_symbol: "_main".to_string(),
            platform_version: PlatformVersion::default(),
            syslibroot: None,
            library_search_paths: Vec::new(),
            framework_search_paths: Vec::new(),
            inputs: Vec::new(),
            weak_libraries: Vec::new(),
            reexport_libraries: Vec::new(),
            reexport_lib_names: Vec::new(),
            reexport_frameworks: Vec::new(),
            rpaths: Vec::new(),
            install_name: None,
            exported_symbols_lists: Vec::new(),
            unexported_symbols_lists: Vec::new(),
            exported_symbols: Vec::new(),
            unexported_symbols: Vec::new(),
            reexported_symbols: Vec::new(),
            undefined_symbols_force: Vec::new(),
            allowed_undefined_symbols: Vec::new(),
            sectcreate: Vec::new(),
            aliases: Vec::new(),
            order_file: None,
            map_file: None,
            dead_strip: false,
            objc: false,
            all_load: false,
            dynamic: true,
            pie: true,
            demangle: false,
            fixup_chains: true,
            adhoc_codesign: true,
            undefined_treatment: UndefinedTreatment::Error,
            search_paths_first: true,
            headerpad_max_install_names: false,
            no_deduplicate: false,
            icf: IcfMode::None,
            object_path_lto: None,
            lto_library: None,
            verbose: false,
            print_version_and_exit: false,
            print_help_and_exit: false,
            driver_mode: false,
            nostdlib: false,
            nodefaultlibs: false,
            perf_stats: false,
            threads: None,
            current_version: None,
            compatibility_version: None,
            headerpad: None,
            flat_namespace: false,
            no_uuid: false,
            export_dynamic: false,
            strip_debug: false,
            strip_local: false,
            is_bundle: false,
        }
    }
}

impl LinkerConfig {
    /// Parse raw command-line arguments (excluding `argv[0]`).
    /// Does not invoke external tools (`xcrun`); call [`Self::resolve_defaults`]
    /// afterwards when running as a real CLI invocation.
    pub fn parse_args(raw_args: &[String]) -> Result<Self> {
        let expanded = expand_response_files_and_wl(raw_args)?;
        let mut cfg = Self::default();
        cfg.driver_mode = expanded.driver_mode;

        let args = &expanded.args;
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            match arg.as_str() {
                "-o" => {
                    cfg.output_path = PathBuf::from(next_arg(args, &mut i, "-o")?);
                }
                "-arch" => {
                    cfg.arch = next_arg(args, &mut i, "-arch")?.to_string();
                }
                "-platform_version" => {
                    let plat = next_arg(args, &mut i, "-platform_version")?;
                    let minos = next_arg(args, &mut i, "-platform_version")?;
                    let sdk = next_arg(args, &mut i, "-platform_version")?;
                    cfg.platform_version = PlatformVersion {
                        platform: parse_platform(plat)?,
                        min_os: parse_version(minos)?,
                        sdk_version: parse_version(sdk)?,
                    };
                }
                "-macos_version_min" | "-macosx_version_min" => {
                    let ver = next_arg(args, &mut i, arg)?;
                    cfg.platform_version.platform = PLATFORM_MACOS;
                    cfg.platform_version.min_os = parse_version(ver)?;
                }
                "-syslibroot" | "-isysroot" => {
                    if arg == "-isysroot" {
                        cfg.driver_mode = true;
                    }
                    cfg.syslibroot = Some(PathBuf::from(next_arg(args, &mut i, arg)?));
                }
                "-L" => {
                    cfg.library_search_paths
                        .push(PathBuf::from(next_arg(args, &mut i, "-L")?));
                }
                "-l" => {
                    let name = next_arg(args, &mut i, "-l")?.to_string();
                    cfg.inputs.push(InputItem::Library { name, weak: false });
                }
                "-weak-l" => {
                    let name = next_arg(args, &mut i, "-weak-l")?.to_string();
                    cfg.inputs.push(InputItem::Library { name, weak: true });
                }
                "-weak_library" | "-reexport_library" | "-needed_library" => {
                    let path = PathBuf::from(next_arg(args, &mut i, arg)?);
                    if arg == "-weak_library" {
                        cfg.weak_libraries.push(path.clone());
                    } else if arg == "-reexport_library" {
                        cfg.reexport_libraries.push(path.clone());
                    }
                    cfg.inputs.push(InputItem::File(path));
                }
                "-reexport-l" | "-needed-l" => {
                    let name = next_arg(args, &mut i, arg)?.to_string();
                    if arg == "-reexport-l" {
                        cfg.reexport_lib_names.push(name.clone());
                    }
                    cfg.inputs.push(InputItem::Library { name, weak: false });
                }
                "-F" => {
                    cfg.framework_search_paths
                        .push(PathBuf::from(next_arg(args, &mut i, "-F")?));
                }
                "-framework" | "-reexport_framework" | "-needed_framework" => {
                    let name = next_arg(args, &mut i, arg)?.to_string();
                    if arg == "-reexport_framework" {
                        cfg.reexport_frameworks.push(name.clone());
                    }
                    cfg.inputs.push(InputItem::Framework { name, weak: false });
                }
                "-weak_framework" => {
                    let name = next_arg(args, &mut i, "-weak_framework")?.to_string();
                    cfg.inputs.push(InputItem::Framework { name, weak: true });
                }
                "-e" => {
                    cfg.entry_symbol = next_arg(args, &mut i, "-e")?.to_string();
                }
                "-dead_strip" => cfg.dead_strip = true,
                "-ObjC" => cfg.objc = true,
                "-all_load" => cfg.all_load = true,
                "-force_load" => {
                    let path = PathBuf::from(next_arg(args, &mut i, "-force_load")?);
                    cfg.inputs.push(InputItem::ForceLoad(path));
                }
                "-rpath" => {
                    cfg.rpaths.push(next_arg(args, &mut i, "-rpath")?.to_string());
                }
                "-install_name" => {
                    cfg.install_name = Some(next_arg(args, &mut i, "-install_name")?.to_string());
                }
                "-dylib" | "-shared" | "-dynamiclib" => {
                    if arg == "-shared" || arg == "-dynamiclib" {
                        cfg.driver_mode = true;
                    }
                    cfg.dynamic = true;
                    cfg.output_kind = OutputKind::Dylib;
                }
                "-bundle" => {
                    cfg.dynamic = true;
                    cfg.output_kind = OutputKind::Bundle;
                    cfg.is_bundle = true;
                }
                "-export_dynamic" => cfg.export_dynamic = true,
                "-S" => cfg.strip_debug = true,
                "-x" => cfg.strip_local = true,
                "-s" => {
                    cfg.strip_debug = true;
                    cfg.strip_local = true;
                }
                "--perf" => cfg.perf_stats = true,
                "--threads" => {
                    let val = next_arg(args, &mut i, "--threads")?;
                    cfg.threads = Some(parse_threads(val)?);
                }
                "-current_version" => {
                    let val = next_arg(args, &mut i, "-current_version")?;
                    cfg.current_version = Some(parse_version(val)?);
                }
                "-compatibility_version" => {
                    let val = next_arg(args, &mut i, "-compatibility_version")?;
                    cfg.compatibility_version = Some(parse_version(val)?);
                }
                "-headerpad" => {
                    let val = next_arg(args, &mut i, "-headerpad")?;
                    let stripped = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")).unwrap_or(val);
                    let parsed = u64::from_str_radix(stripped, 16)
                        .map_err(|_| LinkerError::Cli(format!("invalid -headerpad hex value: {}", val)))?;
                    cfg.headerpad = Some(parsed);
                }
                "-flat_namespace" => cfg.flat_namespace = true,
                "-twolevel_namespace" => cfg.flat_namespace = false,
                "-no_uuid" => cfg.no_uuid = true,
                "-dynamic" => cfg.dynamic = true,
                "-pie" => cfg.pie = true,
                "-no_pie" => cfg.pie = false,
                "-exported_symbols_list" => {
                    cfg.exported_symbols_lists
                        .push(PathBuf::from(next_arg(args, &mut i, "-exported_symbols_list")?));
                }
                "-unexported_symbols_list" => {
                    cfg.unexported_symbols_lists.push(PathBuf::from(next_arg(
                        args,
                        &mut i,
                        "-unexported_symbols_list",
                    )?));
                }
                "-exported_symbol" => {
                    cfg.exported_symbols
                        .push(next_arg(args, &mut i, "-exported_symbol")?.to_string());
                }
                "-unexported_symbol" => {
                    cfg.unexported_symbols
                        .push(next_arg(args, &mut i, "-unexported_symbol")?.to_string());
                }
                "-u" => {
                    cfg.undefined_symbols_force
                        .push(next_arg(args, &mut i, "-u")?.to_string());
                }
                "-U" => {
                    cfg.allowed_undefined_symbols
                        .push(next_arg(args, &mut i, "-U")?.to_string());
                }
                "-filelist" => {
                    let list_path = PathBuf::from(next_arg(args, &mut i, "-filelist")?);
                    read_filelist(&list_path, &mut cfg.inputs)?;
                }
                "-order_file" => {
                    cfg.order_file = Some(PathBuf::from(next_arg(args, &mut i, "-order_file")?));
                }
                "-demangle" => cfg.demangle = true,
                "-fixup_chains" => cfg.fixup_chains = true,
                "-no_fixup_chains" => cfg.fixup_chains = false,
                "-adhoc_codesign" => cfg.adhoc_codesign = true,
                "-no_adhoc_codesign" => cfg.adhoc_codesign = false,
                "-undefined" => {
                    let val = next_arg(args, &mut i, "-undefined")?;
                    cfg.undefined_treatment = match val {
                        "error" => UndefinedTreatment::Error,
                        "warning" => UndefinedTreatment::Warning,
                        "suppress" => UndefinedTreatment::Suppress,
                        "dynamic_lookup" => UndefinedTreatment::DynamicLookup,
                        other => {
                            return Err(LinkerError::Cli(format!(
                                "unknown -undefined treatment: {}",
                                other
                            )));
                        }
                    };
                }
                "-search_paths_first" => cfg.search_paths_first = true,
                "-headerpad_max_install_names" => cfg.headerpad_max_install_names = true,
                "-no_deduplicate" => {
                    cfg.no_deduplicate = true;
                    cfg.icf = IcfMode::None;
                }
                "-deduplicate" => {
                    cfg.no_deduplicate = false;
                    cfg.icf = IcfMode::Safe;
                }
                "--icf" | "-icf" => {
                    let val = next_arg(args, &mut i, arg)?;
                    cfg.icf = parse_icf_mode(val)?;
                }
                "-object_path_lto" => {
                    cfg.object_path_lto =
                        Some(PathBuf::from(next_arg(args, &mut i, "-object_path_lto")?));
                }
                "-lto_library" => {
                    cfg.lto_library =
                        Some(PathBuf::from(next_arg(args, &mut i, "-lto_library")?));
                }
                "-v" => cfg.verbose = true,
                "--version" => cfg.print_version_and_exit = true,
                "-h" | "--help" => cfg.print_help_and_exit = true,

                // Driver-mode flags that are handled or safely ignored
                "-nostdlib" => {
                    cfg.driver_mode = true;
                    cfg.nostdlib = true;
                }
                "-nodefaultlibs" => {
                    cfg.driver_mode = true;
                    cfg.nodefaultlibs = true;
                }
                "-ObjC++" => {
                    cfg.driver_mode = true;
                    cfg.objc = true;
                }
                "-m64" | "-fPIC" | "-fpic" | "-fPIE" | "-fpie" | "-pipe" | "-pthread"
                | "-rdynamic" | "-nostartfiles" | "-static-libgcc" | "-shared-libgcc"
                | "-Qunused-arguments" | "-g" | "-g0" | "-g1" | "-g2" | "-g3" => {
                    cfg.driver_mode = true;
                }
                "-target" | "--target" => {
                    cfg.driver_mode = true;
                    let _ = next_arg(args, &mut i, arg)?;
                }

                // Harmless ld64 flags taking 0 arguments
                "-bind_at_load"
                | "-interposable"
                | "-mark_dead_strippable_dylib"
                | "-no_eh_labels"
                | "-no_compact_unwind"
                | "-warn_compact_unwind"
                | "-no_warn_duplicate_libraries"
                | "-reproducible"
                | "-classic_linker"
                | "-ld_new"
                | "-arch_errors_fatal"
                | "-dead_strip_dylibs"
                | "-no_implicit_dylibs"
                | "-no_exported_symbols"
                | "-no_data_in_code_info"
                | "-no_function_starts" => {}

                "-map" => {
                    cfg.map_file = Some(PathBuf::from(next_arg(args, &mut i, "-map")?));
                }
                "-alias" => {
                    let old_sym = next_arg(args, &mut i, "-alias")?.to_string();
                    let new_sym = next_arg(args, &mut i, "-alias")?.to_string();
                    cfg.aliases.push((old_sym, new_sym));
                }
                "-alias_list" => {
                    let list_path = PathBuf::from(next_arg(args, &mut i, "-alias_list")?);
                    read_alias_list(&list_path, &mut cfg.aliases)?;
                }
                "-reexported_symbols_list" => {
                    let list_path =
                        PathBuf::from(next_arg(args, &mut i, "-reexported_symbols_list")?);
                    read_symbol_list(&list_path, &mut cfg.reexported_symbols)?;
                }
                "-sectcreate" => {
                    let seg = next_arg(args, &mut i, "-sectcreate")?.to_string();
                    let sect = next_arg(args, &mut i, "-sectcreate")?.to_string();
                    let file = PathBuf::from(next_arg(args, &mut i, "-sectcreate")?);
                    cfg.sectcreate.push((seg, sect, file));
                }

                // Harmless ld64 flags taking 1 argument
                "-seg1addr"
                | "-pagezero_size"
                | "-stack_size"
                | "-dependency_info"
                | "-cache_path_lto"
                | "-mllvm"
                | "-sdk_version"
                | "-final_output"
                | "-multiply_defined"
                | "-bundle_loader"
                | "-sub_umbrella"
                | "-sub_library"
                | "-allowable_client"
                | "-client_name"
                | "-umbrella"
                | "-fatal_warnings" => {
                    if arg != "-fatal_warnings" {
                        let _ = next_arg(args, &mut i, arg)?;
                    }
                }

                _ => {
                    if let Some(dir) = arg.strip_prefix("-L") {
                        cfg.library_search_paths.push(PathBuf::from(dir));
                    } else if let Some(name) = arg.strip_prefix("-l") {
                        cfg.inputs.push(InputItem::Library {
                            name: name.to_string(),
                            weak: false,
                        });
                    } else if let Some(name) = arg.strip_prefix("-weak-l") {
                        cfg.inputs.push(InputItem::Library {
                            name: name.to_string(),
                            weak: true,
                        });
                    } else if let Some(name) = arg.strip_prefix("-reexport-l") {
                        cfg.reexport_lib_names.push(name.to_string());
                        cfg.inputs.push(InputItem::Library {
                            name: name.to_string(),
                            weak: false,
                        });
                    } else if let Some(name) = arg.strip_prefix("-needed-l") {
                        cfg.inputs.push(InputItem::Library {
                            name: name.to_string(),
                            weak: false,
                        });
                    } else if let Some(dir) = arg.strip_prefix("-F") {
                        cfg.framework_search_paths.push(PathBuf::from(dir));
                    } else if let Some(ver) = arg
                        .strip_prefix("-mmacosx-version-min=")
                        .or_else(|| arg.strip_prefix("-mmacos-version-min="))
                    {
                        cfg.driver_mode = true;
                        cfg.platform_version.platform = PLATFORM_MACOS;
                        cfg.platform_version.min_os = parse_version(ver)?;
                    } else if let Some(val) = arg.strip_prefix("--threads=") {
                        cfg.threads = Some(parse_threads(val)?);
                    } else if let Some(val) = arg
                        .strip_prefix("--icf=")
                        .or_else(|| arg.strip_prefix("-icf="))
                    {
                        cfg.icf = parse_icf_mode(val)?;
                    } else if let Some(dir) = arg.strip_prefix("--sysroot=") {
                        cfg.driver_mode = true;
                        cfg.syslibroot = Some(PathBuf::from(dir));
                    } else if arg.starts_with("--target=")
                        || arg.starts_with("-O")
                        || arg.starts_with("-g")
                        || arg.starts_with("-f")
                        || arg.starts_with("-m")
                        || arg.starts_with("-W")
                        || arg.starts_with("-stdlib=")
                        || arg.starts_with("-std=")
                    {
                        cfg.driver_mode = true;
                    } else if arg.starts_with('-') {
                        // Unknown flag: ignore in driver mode, error in strict ld64 mode
                        // unless it's a known harmless prefix
                        if !cfg.driver_mode {
                            return Err(LinkerError::Cli(format!("unknown option: {}", arg)));
                        }
                    } else {
                        cfg.inputs.push(InputItem::File(PathBuf::from(arg)));
                    }
                }
            }
            i += 1;
        }

        Ok(cfg)
    }

    /// Effective worker thread count for parallel linker phases.
    pub fn effective_threads(&self) -> usize {
        self.threads
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
            })
            .max(1)
    }

    /// Resolve host defaults (SDK syslibroot, default search paths, `MAC_MOLD_PERF`,
    /// `MAC_MOLD_THREADS`, and implicit `-lSystem` in cc-driver mode).
    pub fn resolve_defaults(&mut self) {
        if !self.perf_stats {
            if let Ok(val) = std::env::var("MAC_MOLD_PERF") {
                let v = val.trim();
                if !v.is_empty() && v != "0" {
                    self.perf_stats = true;
                }
            }
        }

        if self.threads.is_none() {
            if let Ok(val) = std::env::var("MAC_MOLD_THREADS") {
                if let Ok(n) = parse_threads(val.trim()) {
                    self.threads = Some(n);
                }
            }
        }

        if self.syslibroot.is_none() {
            self.syslibroot = resolve_syslibroot();
        }

        if let Some(ref sdk) = self.syslibroot {
            let sdk_usr_lib = sdk.join("usr/lib");
            if !self.library_search_paths.contains(&sdk_usr_lib) {
                self.library_search_paths.push(sdk_usr_lib);
            }
            let sdk_frameworks = sdk.join("System/Library/Frameworks");
            if !self.framework_search_paths.contains(&sdk_frameworks) {
                self.framework_search_paths.push(sdk_frameworks);
            }
        }

        let sys_usr_lib = PathBuf::from("/usr/lib");
        if !self.library_search_paths.contains(&sys_usr_lib) {
            self.library_search_paths.push(sys_usr_lib);
        }
        let sys_frameworks = PathBuf::from("/System/Library/Frameworks");
        if !self.framework_search_paths.contains(&sys_frameworks) {
            self.framework_search_paths.push(sys_frameworks);
        }

        // In cc-driver mode, implicitly link libSystem unless -nostdlib was given
        // and libSystem isn't already explicitly listed.
        if self.driver_mode && !self.nostdlib {
            let has_system = self.inputs.iter().any(|item| {
                matches!(item, InputItem::Library { name, .. } if name == "System" || name == "System.B")
            });
            if !has_system {
                self.inputs.push(InputItem::Library {
                    name: "System".to_string(),
                    weak: false,
                });
            }
        }
    }
}

/// Resolve the macOS SDK path via `SDKROOT`, fast standard SDK directory probes,
/// or `xcrun --show-sdk-path` as a last-resort fallback (avoiding ~30-50ms subprocess overhead).
pub fn resolve_syslibroot() -> Option<PathBuf> {
    if let Ok(sdkroot) = std::env::var("SDKROOT") {
        let p = PathBuf::from(sdkroot.trim());
        if p.is_dir() {
            return Some(p);
        }
    }

    let standard_sdks = [
        "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
        "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk",
    ];
    for candidate in standard_sdks {
        let p = PathBuf::from(candidate);
        if p.is_dir() {
            return Some(p);
        }
    }

    if let Ok(output) = Command::new("xcrun").arg("--show-sdk-path").output() {
        if output.status.success() {
            let s = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !s.is_empty() {
                let p = PathBuf::from(s);
                if p.is_dir() {
                    return Some(p);
                }
            }
        }
    }

    None
}

struct ExpandedArgs {
    args: Vec<String>,
    driver_mode: bool,
}

fn expand_response_files_and_wl(raw_args: &[String]) -> Result<ExpandedArgs> {
    let mut out = Vec::with_capacity(raw_args.len());
    let mut driver_mode = false;
    expand_into(raw_args, &mut out, &mut driver_mode, 0)?;
    Ok(ExpandedArgs {
        args: out,
        driver_mode,
    })
}

fn is_dyld_at_path(arg: &str) -> bool {
    arg == "@rpath"
        || arg.starts_with("@rpath/")
        || arg == "@executable_path"
        || arg.starts_with("@executable_path/")
        || arg == "@loader_path"
        || arg.starts_with("@loader_path/")
}

fn expand_into(
    raw_args: &[String],
    out: &mut Vec<String>,
    driver_mode: &mut bool,
    depth: usize,
) -> Result<()> {
    if depth > 16 {
        return Err(LinkerError::Cli(
            "response file nesting depth exceeded".to_string(),
        ));
    }
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        let prev_is_value_flag = out
            .last()
            .map(|p| matches!(p.as_str(), "-rpath" | "-install_name" | "-o"))
            .unwrap_or(false);
        if !prev_is_value_flag && !is_dyld_at_path(arg) {
            if let Some(rsp_path) = arg.strip_prefix('@') {
                let path = Path::new(rsp_path);
                let content =
                    std::fs::read_to_string(path).map_err(|e| LinkerError::io(path, e))?;
                let tokens = tokenize_response_file(&content);
                expand_into(&tokens, out, driver_mode, depth + 1)?;
                i += 1;
                continue;
            }
        }
        if let Some(wl) = arg.strip_prefix("-Wl,") {
            *driver_mode = true;
            for part in wl.split(',') {
                if !part.is_empty() {
                    out.push(part.to_string());
                }
            }
        } else if arg == "-Xlinker" {
            *driver_mode = true;
            i += 1;
            if i >= raw_args.len() {
                return Err(LinkerError::Cli(
                    "missing argument after -Xlinker".to_string(),
                ));
            }
            out.push(raw_args[i].clone());
        } else {
            out.push(arg.clone());
        }
        i += 1;
    }
    Ok(())
}

/// Tokenize a response file (supports whitespace separation, single/double quotes, backslash escapes).
fn tokenize_response_file(content: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut chars = content.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' | '\n' => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            '"' => {
                in_token = true;
                while let Some(q) = chars.next() {
                    match q {
                        '"' => break,
                        '\\' => {
                            if let Some(esc) = chars.next() {
                                current.push(esc);
                            }
                        }
                        other => current.push(other),
                    }
                }
            }
            '\'' => {
                in_token = true;
                for q in chars.by_ref() {
                    if q == '\'' {
                        break;
                    }
                    current.push(q);
                }
            }
            '\\' => {
                in_token = true;
                if let Some(esc) = chars.next() {
                    current.push(esc);
                }
            }
            other => {
                in_token = true;
                current.push(other);
            }
        }
    }

    if in_token {
        tokens.push(current);
    }

    tokens
}

fn read_filelist(path: &Path, inputs: &mut Vec<InputItem>) -> Result<()> {
    let content = std::fs::read_to_string(path).map_err(|e| LinkerError::io(path, e))?;
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            inputs.push(InputItem::File(PathBuf::from(trimmed)));
        }
    }
    Ok(())
}

fn read_symbol_list(path: &Path, out: &mut Vec<String>) -> Result<()> {
    let content = std::fs::read_to_string(path).map_err(|e| LinkerError::io(path, e))?;
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            out.push(trimmed.to_string());
        }
    }
    Ok(())
}

fn read_alias_list(path: &Path, out: &mut Vec<(String, String)>) -> Result<()> {
    let content = std::fs::read_to_string(path).map_err(|e| LinkerError::io(path, e))?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let old_sym = parts
            .next()
            .ok_or_else(|| LinkerError::Cli(format!("malformed alias_list line: {}", trimmed)))?;
        let new_sym = parts
            .next()
            .ok_or_else(|| LinkerError::Cli(format!("malformed alias_list line: {}", trimmed)))?;
        out.push((old_sym.to_string(), new_sym.to_string()));
    }
    Ok(())
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str> {
    *i += 1;
    args.get(*i)
        .map(|s| s.as_str())
        .ok_or_else(|| LinkerError::Cli(format!("missing argument after {}", flag)))
}

fn parse_platform(s: &str) -> Result<u32> {
    match s.to_ascii_lowercase().as_str() {
        "macos" | "macosx" | "1" => Ok(PLATFORM_MACOS),
        "ios" | "2" => Ok(crate::macho::PLATFORM_IOS),
        "tvos" | "3" => Ok(crate::macho::PLATFORM_TVOS),
        "watchos" | "4" => Ok(crate::macho::PLATFORM_WATCHOS),
        "bridgeos" | "5" => Ok(crate::macho::PLATFORM_BRIDGEOS),
        "mac-catalyst" | "maccatalyst" | "6" => Ok(crate::macho::PLATFORM_MACCATALYST),
        "ios-simulator" | "iossimulator" | "7" => Ok(crate::macho::PLATFORM_IOSSIMULATOR),
        other => other
            .parse::<u32>()
            .map_err(|_| LinkerError::Cli(format!("unknown platform: {}", other))),
    }
}

fn parse_threads(s: &str) -> Result<usize> {
    let n: usize = s
        .parse()
        .map_err(|_| LinkerError::Cli(format!("invalid --threads value: {}", s)))?;
    if n == 0 {
        return Err(LinkerError::Cli(
            "--threads must be at least 1".to_string(),
        ));
    }
    Ok(n)
}

fn parse_icf_mode(s: &str) -> Result<IcfMode> {
    match s {
        "none" => Ok(IcfMode::None),
        "safe" => Ok(IcfMode::Safe),
        "all" => Ok(IcfMode::All),
        other => Err(LinkerError::Cli(format!(
            "invalid --icf value '{}' (expected none, safe, or all)",
            other
        ))),
    }
}

pub fn parse_version(s: &str) -> Result<u32> {
    let mut parts = s.split('.');
    let major: u32 = parts
        .next()
        .ok_or_else(|| LinkerError::Cli(format!("invalid version: {}", s)))?
        .parse()
        .map_err(|_| LinkerError::Cli(format!("invalid version: {}", s)))?;
    let minor: u32 = parts
        .next()
        .map(|p| p.parse())
        .transpose()
        .map_err(|_| LinkerError::Cli(format!("invalid version: {}", s)))?
        .unwrap_or(0);
    let patch: u32 = parts
        .next()
        .map(|p| p.parse())
        .transpose()
        .map_err(|_| LinkerError::Cli(format!("invalid version: {}", s)))?
        .unwrap_or(0);
    Ok(encode_version(major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::decode_version;

    fn strs(slice: &[&str]) -> Vec<String> {
        slice.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_direct_ld64_args() {
        let args = strs(&[
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "15.0.0",
            "15.2",
            "-syslibroot",
            "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk",
            "-L/usr/local/lib",
            "-L",
            "/opt/homebrew/lib",
            "-F",
            "/System/Library/Frameworks",
            "-o",
            "hello",
            "-e",
            "_start",
            "-dead_strip",
            "-ObjC",
            "-all_load",
            "-force_load",
            "libfoo.a",
            "-rpath",
            "@executable_path/../lib",
            "-undefined",
            "dynamic_lookup",
            "-fixup_chains",
            "-no_adhoc_codesign",
            "-demangle",
            "-search_paths_first",
            "-headerpad_max_install_names",
            "-no_deduplicate",
            "main.o",
            "-lSystem",
            "-weak-lz",
            "-framework",
            "Security",
            "-weak_framework",
            "Metal",
        ]);

        let cfg = LinkerConfig::parse_args(&args).unwrap();
        assert!(!cfg.driver_mode);
        assert_eq!(cfg.arch, "arm64");
        assert_eq!(cfg.output_path, PathBuf::from("hello"));
        assert_eq!(cfg.entry_symbol, "_start");
        assert_eq!(decode_version(cfg.platform_version.min_os), (15, 0, 0));
        assert_eq!(decode_version(cfg.platform_version.sdk_version), (15, 2, 0));
        assert_eq!(
            cfg.syslibroot,
            Some(PathBuf::from(
                "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
            ))
        );
        assert_eq!(
            cfg.library_search_paths,
            vec![
                PathBuf::from("/usr/local/lib"),
                PathBuf::from("/opt/homebrew/lib")
            ]
        );
        assert_eq!(
            cfg.framework_search_paths,
            vec![PathBuf::from("/System/Library/Frameworks")]
        );
        assert!(cfg.dead_strip);
        assert!(cfg.objc);
        assert!(cfg.all_load);
        assert!(!cfg.adhoc_codesign);
        assert!(cfg.fixup_chains);
        assert!(cfg.demangle);
        assert_eq!(cfg.undefined_treatment, UndefinedTreatment::DynamicLookup);
        assert_eq!(cfg.rpaths, vec!["@executable_path/../lib".to_string()]);
        assert_eq!(
            cfg.inputs,
            vec![
                InputItem::ForceLoad(PathBuf::from("libfoo.a")),
                InputItem::File(PathBuf::from("main.o")),
                InputItem::Library {
                    name: "System".to_string(),
                    weak: false,
                },
                InputItem::Library {
                    name: "z".to_string(),
                    weak: true,
                },
                InputItem::Framework {
                    name: "Security".to_string(),
                    weak: false,
                },
                InputItem::Framework {
                    name: "Metal".to_string(),
                    weak: true,
                },
            ]
        );
    }

    #[test]
    fn parse_rustc_cc_driver_args() {
        let args = strs(&[
            "-arch",
            "arm64",
            "-m64",
            "-fPIC",
            "-nodefaultlibs",
            "-isysroot",
            "/SDK",
            "-mmacosx-version-min=14.5",
            "foo.o",
            "-Wl,-exported_symbols_list,/tmp/syms.txt",
            "-Wl,-dead_strip",
            "-Wl,-dylib,-install_name,@rpath/libfoo.dylib",
            "-L",
            "/rust/lib",
            "-liconv",
            "-lSystem",
            "-o",
            "libfoo.dylib",
        ]);

        let cfg = LinkerConfig::parse_args(&args).unwrap();
        assert!(cfg.driver_mode);
        assert!(cfg.nodefaultlibs);
        assert!(cfg.dead_strip);
        assert_eq!(cfg.output_kind, OutputKind::Dylib);
        assert_eq!(cfg.install_name.as_deref(), Some("@rpath/libfoo.dylib"));
        assert_eq!(cfg.exported_symbols_lists, vec![PathBuf::from("/tmp/syms.txt")]);
        assert_eq!(decode_version(cfg.platform_version.min_os), (14, 5, 0));
        assert_eq!(cfg.syslibroot, Some(PathBuf::from("/SDK")));
        assert_eq!(cfg.output_path, PathBuf::from("libfoo.dylib"));
    }

    #[test]
    fn parse_response_file_and_filelist() {
        let tmp = std::env::temp_dir().join(format!("mac_mold_cli_test_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();

        let rsp = tmp.join("args.rsp");
        let fl = tmp.join("objs.filelist");
        std::fs::write(&fl, "a.o\n  b.o  \n\nc.o\n").unwrap();
        std::fs::write(
            &rsp,
            format!(
                "-arch arm64 \"-o\" \"out bin\" -filelist '{}' -Wl,-dead_strip\n",
                fl.display()
            ),
        )
        .unwrap();

        let args = strs(&[&format!("@{}", rsp.display())]);
        let cfg = LinkerConfig::parse_args(&args).unwrap();
        assert!(cfg.driver_mode);
        assert!(cfg.dead_strip);
        assert_eq!(cfg.output_path, PathBuf::from("out bin"));
        assert_eq!(
            cfg.inputs,
            vec![
                InputItem::File(PathBuf::from("a.o")),
                InputItem::File(PathBuf::from("b.o")),
                InputItem::File(PathBuf::from("c.o")),
            ]
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parse_perf_and_tier7_flags() {
        let args = strs(&[
            "--perf",
            "-ObjC",
            "-export_dynamic",
            "-S",
            "-x",
            "-bundle",
            "-undefined",
            "dynamic_lookup",
            "-U",
            "_missing_weak_fn",
            "-Wl,-U,_another_weak",
            "-no_implicit_dylibs",
            "-mark_dead_strippable_dylib",
            "-reexport_library",
            "/usr/lib/libfoo.dylib",
            "-reexport-lbar",
            "-reexport_framework",
            "Foundation",
            "-weak_library",
            "/usr/lib/libopt.dylib",
            "-weak-lopt2",
            "-weak_framework",
            "Metal",
            "main.o",
        ]);

        let cfg = LinkerConfig::parse_args(&args).unwrap();
        assert!(cfg.perf_stats);
        assert!(cfg.objc);
        assert!(cfg.export_dynamic);
        assert!(cfg.strip_debug);
        assert!(cfg.strip_local);
        assert!(cfg.is_bundle);
        assert_eq!(cfg.output_kind, OutputKind::Bundle);
        assert_eq!(cfg.undefined_treatment, UndefinedTreatment::DynamicLookup);
        assert_eq!(
            cfg.allowed_undefined_symbols,
            vec!["_missing_weak_fn".to_string(), "_another_weak".to_string()]
        );
        assert_eq!(
            cfg.weak_libraries,
            vec![PathBuf::from("/usr/lib/libopt.dylib")]
        );
        assert_eq!(
            cfg.reexport_libraries,
            vec![PathBuf::from("/usr/lib/libfoo.dylib")]
        );
        assert_eq!(cfg.reexport_lib_names, vec!["bar".to_string()]);
        assert_eq!(cfg.reexport_frameworks, vec!["Foundation".to_string()]);
        assert_eq!(
            cfg.inputs,
            vec![
                InputItem::File(PathBuf::from("/usr/lib/libfoo.dylib")),
                InputItem::Library {
                    name: "bar".to_string(),
                    weak: false,
                },
                InputItem::Framework {
                    name: "Foundation".to_string(),
                    weak: false,
                },
                InputItem::File(PathBuf::from("/usr/lib/libopt.dylib")),
                InputItem::Library {
                    name: "opt2".to_string(),
                    weak: true,
                },
                InputItem::Framework {
                    name: "Metal".to_string(),
                    weak: true,
                },
                InputItem::File(PathBuf::from("main.o")),
            ]
        );
    }

    #[test]
    fn parse_threads_and_r1_flags() {
        let args = strs(&[
            "--threads",
            "2",
            "-current_version",
            "1.2.3",
            "-compatibility_version",
            "1.0",
            "-headerpad",
            "100",
            "-flat_namespace",
            "-no_uuid",
            "-no_adhoc_codesign",
            "-e",
            "_custom_entry",
            "a.o",
        ]);
        let cfg = LinkerConfig::parse_args(&args).unwrap();
        assert_eq!(cfg.threads, Some(2));
        assert_eq!(cfg.effective_threads(), 2);
        assert_eq!(cfg.current_version.map(decode_version), Some((1, 2, 3)));
        assert_eq!(cfg.compatibility_version.map(decode_version), Some((1, 0, 0)));
        assert_eq!(cfg.headerpad, Some(0x100));
        assert!(cfg.flat_namespace);
        assert!(cfg.no_uuid);
        assert!(!cfg.adhoc_codesign);
        assert_eq!(cfg.entry_symbol, "_custom_entry");

        let cfg2 =
            LinkerConfig::parse_args(&strs(&["--threads=4", "-twolevel_namespace", "a.o"])).unwrap();
        assert_eq!(cfg2.threads, Some(4));
        assert!(!cfg2.flat_namespace);

        assert!(LinkerConfig::parse_args(&strs(&["--threads=0", "a.o"])).is_err());
    }

    #[test]
    fn parse_production_wave1_flags() {
        let tmp = std::env::temp_dir().join(format!("mac_mold_w1_cli_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let alias_file = tmp.join("aliases.txt");
        let reexp_file = tmp.join("reexp.txt");
        std::fs::write(&alias_file, "# comment\n_orig _aliased\n").unwrap();
        std::fs::write(&reexp_file, "# comment\n_reexp_sym\n").unwrap();

        let args = strs(&[
            "-bundle",
            "-sectcreate",
            "__TEXT",
            "__info_plist",
            "Info.plist",
            "-alias",
            "_foo",
            "_bar",
            "-alias_list",
            alias_file.to_str().unwrap(),
            "-reexported_symbols_list",
            reexp_file.to_str().unwrap(),
            "-order_file",
            "order.txt",
            "-map",
            "link.map",
            "-exported_symbol",
            "_exp1",
            "-unexported_symbol",
            "_unexp1",
            "-headerpad_max_install_names",
            "-interposable",
            "-bind_at_load",
            "-sub_umbrella",
            "CoreFoundation",
            "-sub_library",
            "libfoo",
            "-allowable_client",
            "MyApp",
            "-client_name",
            "MyApp",
            "-umbrella",
            "AppKit",
            "--help",
            "a.o",
        ]);
        let cfg = LinkerConfig::parse_args(&args).unwrap();
        assert_eq!(cfg.output_kind, OutputKind::Bundle);
        assert_eq!(
            cfg.sectcreate,
            vec![(
                "__TEXT".to_string(),
                "__info_plist".to_string(),
                PathBuf::from("Info.plist")
            )]
        );
        assert_eq!(
            cfg.aliases,
            vec![
                ("_foo".to_string(), "_bar".to_string()),
                ("_orig".to_string(), "_aliased".to_string()),
            ]
        );
        assert_eq!(cfg.reexported_symbols, vec!["_reexp_sym".to_string()]);
        assert_eq!(cfg.order_file, Some(PathBuf::from("order.txt")));
        assert_eq!(cfg.map_file, Some(PathBuf::from("link.map")));
        assert_eq!(cfg.exported_symbols, vec!["_exp1".to_string()]);
        assert_eq!(cfg.unexported_symbols, vec!["_unexp1".to_string()]);
        assert!(cfg.headerpad_max_install_names);
        assert!(cfg.print_help_and_exit);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
