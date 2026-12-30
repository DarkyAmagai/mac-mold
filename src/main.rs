use std::process::ExitCode;
use std::time::Instant;

use mac_mold::cli::LinkerConfig;
use mac_mold::VERSION;

fn main() -> ExitCode {
    let total_start = Instant::now();
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut config = match LinkerConfig::parse_args(&raw_args) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("mac-mold: {}", err);
            return ExitCode::FAILURE;
        }
    };

    if config.print_help_and_exit {
        println!(
            "mac-mold {} — fast native Mach-O arm64 linker for macOS\n\
             \n\
             Usage:\n\
               mac-mold [ld64/cc options] <inputs...> -o <output>\n\
               RUSTFLAGS=\"-C linker=/path/to/mac-mold\" cargo build\n\
             \n\
             Key options:\n\
               -o <path>                        Output path (default: a.out)\n\
               -arch <arch>                     Target architecture (arm64, arm64e)\n\
               -dylib / -dynamiclib / -bundle   Output dynamic library or Mach-O bundle\n\
               -L<dir> / -l<name>               Library search path / library\n\
               -F<dir> / -framework <name>      Framework search path / framework\n\
               -syslibroot / -isysroot <sdk>    macOS SDK syslibroot\n\
               -dead_strip / -ObjC / -all_load  Dead stripping & archive loading\n\
               -rpath <path> / -install_name    Runtime search path / dylib install name\n\
               -sectcreate <seg> <sect> <file>  Embed raw file as Mach-O section\n\
               -alias <old> <new> / -alias_list Symbol aliasing\n\
               -order_file <file> / -map <file> Section ordering / link map output\n\
               --icf=none|safe|all              Identical Code Folding (default: none)\n\
               --threads <N>                    Cap worker threads (or MAC_MOLD_THREADS)\n\
               --perf                           Print per-phase timing (or MAC_MOLD_PERF=1)\n\
               -v / --version / -h / --help     Version and usage information",
            VERSION
        );
        return ExitCode::SUCCESS;
    }

    if config.print_version_and_exit {
        println!("mac-mold {} (arm64 Mach-O linker)", VERSION);
        return ExitCode::SUCCESS;
    }

    if config.verbose {
        eprintln!("mac-mold {} (arm64 Mach-O linker)", VERSION);
        if config.inputs.is_empty() {
            return ExitCode::SUCCESS;
        }
    }

    config.resolve_defaults();
    let cli_ms = total_start.elapsed().as_secs_f64() * 1000.0;

    if config.arch != "arm64" && config.arch != "arm64e" {
        eprintln!("mac-mold: unsupported architecture '{}'", config.arch);
        return ExitCode::FAILURE;
    }

    if config.inputs.is_empty() {
        eprintln!("mac-mold: no input files");
        return ExitCode::FAILURE;
    }

    if let Err(err) = mac_mold::linker::link_cli(&config) {
        eprintln!("mac-mold: {}", err);
        return ExitCode::FAILURE;
    }

    if config.perf_stats {
        let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;
        eprintln!(
            "[mac-mold perf] cli+defaults: {:.2} ms | total: {:.2} ms",
            cli_ms, total_ms
        );
    }

    ExitCode::SUCCESS
}
