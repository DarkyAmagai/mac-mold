pub mod cli;
pub mod error;
pub mod hash;
pub mod input;
pub mod linker;
pub mod macho;
pub mod mmap;

pub use hash::{FxBuildHasher, FxHashMap, FxHashSet, FxHasher};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
