//! Parallel Mach-O arm64 linking engine for `mac-mold`.

pub mod arm64;
pub mod codesign;
pub mod fixups;
pub mod layout;
pub mod opt;
pub mod resolve;
pub mod sha256;
pub mod unwind;
pub mod writer;

use std::time::Instant;

use crate::cli::LinkerConfig;
use crate::error::{LinkerError, Result};

/// Link all inputs described by `config` and emit a signed arm64 Mach-O binary.
pub fn link(config: &LinkerConfig) -> Result<()> {
    link_inner(config, false)
}

/// CLI fast-exit entry point: links and emits the binary, then skips dropping large
/// in-memory linker structures before process exit (matching `mold`).
pub fn link_cli(config: &LinkerConfig) -> Result<()> {
    link_inner(config, true)
}

fn link_inner(config: &LinkerConfig, fast_exit: bool) -> Result<()> {
    if config.arch != "arm64" && config.arch != "arm64e" {
        return Err(LinkerError::UnsupportedArchitecture(config.arch.clone()));
    }

    let t_resolve = Instant::now();
    let resolved = resolve::resolve(config)?;
    if config.perf_stats {
        eprintln!(
            "[mac-mold perf] resolve={:.2}ms (objs={} atoms={} globals={} dylibs={})",
            t_resolve.elapsed().as_secs_f64() * 1000.0,
            resolved.objects.len(),
            resolved.atoms.len(),
            resolved.globals.len(),
            resolved.used_dylibs.len(),
        );
    }

    if fast_exit {
        writer::write_output_fast_exit(config, &resolved)?;
        std::mem::forget(resolved);
    } else {
        writer::write_output(config, &resolved)?;
    }
    Ok(())
}
