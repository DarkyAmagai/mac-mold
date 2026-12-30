use std::fmt;
use std::path::PathBuf;

pub type Result<T> = std::result::Result<T, LinkerError>;

#[derive(Debug)]
pub enum LinkerError {
    Io {
        path: Option<PathBuf>,
        source: std::io::Error,
    },
    Cli(String),
    InvalidMachO {
        path: PathBuf,
        message: String,
    },
    InvalidArchive {
        path: PathBuf,
        message: String,
    },
    InvalidTbd {
        path: PathBuf,
        message: String,
    },
    LibraryNotFound {
        name: String,
        searched: Vec<PathBuf>,
    },
    FrameworkNotFound {
        name: String,
        searched: Vec<PathBuf>,
    },
    UndefinedSymbol {
        name: String,
        referenced_from: Vec<String>,
    },
    UndefinedSymbols(Vec<(String, Vec<String>)>),
    DuplicateSymbol {
        name: String,
        first: String,
        second: String,
    },
    UnsupportedRelocation {
        kind: u8,
        section: String,
        file: String,
    },
    RelocationOverflow {
        symbol: String,
        kind: u8,
        value: i64,
        file: String,
    },
    UnsupportedArchitecture(String),
    CodeSign(String),
    Internal(String),
    NotImplemented(String),
}

impl LinkerError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source,
        }
    }

    pub fn invalid_macho(path: impl Into<PathBuf>, message: impl Into<String>) -> Self {
        Self::InvalidMachO {
            path: path.into(),
            message: message.into(),
        }
    }

    pub fn invalid_archive(path: impl Into<PathBuf>, message: impl Into<String>) -> Self {
        Self::InvalidArchive {
            path: path.into(),
            message: message.into(),
        }
    }

    pub fn invalid_tbd(path: impl Into<PathBuf>, message: impl Into<String>) -> Self {
        Self::InvalidTbd {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for LinkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                path: Some(path),
                source,
            } => write!(f, "I/O error on '{}': {}", path.display(), source),
            Self::Io { path: None, source } => write!(f, "I/O error: {}", source),
            Self::Cli(msg) => write!(f, "command-line error: {}", msg),
            Self::InvalidMachO { path, message } => {
                write!(f, "invalid Mach-O '{}': {}", path.display(), message)
            }
            Self::InvalidArchive { path, message } => {
                write!(f, "invalid archive '{}': {}", path.display(), message)
            }
            Self::InvalidTbd { path, message } => {
                write!(f, "invalid TBD '{}': {}", path.display(), message)
            }
            Self::LibraryNotFound { name, searched } => {
                write!(f, "library '{}' not found", name)?;
                if !searched.is_empty() {
                    write!(f, " (searched: ")?;
                    for (i, dir) in searched.iter().enumerate() {
                        if i > 0 {
                            write!(f, ", ")?;
                        }
                        write!(f, "{}", dir.display())?;
                    }
                    write!(f, ")")?;
                }
                Ok(())
            }
            Self::FrameworkNotFound { name, searched } => {
                write!(f, "framework '{}' not found", name)?;
                if !searched.is_empty() {
                    write!(f, " (searched: ")?;
                    for (i, dir) in searched.iter().enumerate() {
                        if i > 0 {
                            write!(f, ", ")?;
                        }
                        write!(f, "{}", dir.display())?;
                    }
                    write!(f, ")")?;
                }
                Ok(())
            }
            Self::UndefinedSymbol {
                name,
                referenced_from,
            } => {
                write!(f, "undefined symbol: {}", name)?;
                for src in referenced_from {
                    write!(f, "\n  referenced from: {}", src)?;
                }
                Ok(())
            }
            Self::UndefinedSymbols(syms) => {
                writeln!(f, "undefined symbols for architecture arm64:")?;
                for (name, refs) in syms {
                    writeln!(f, "  \"{}\", referenced from:", name)?;
                    for src in refs {
                        writeln!(f, "      {}", src)?;
                    }
                }
                Ok(())
            }
            Self::DuplicateSymbol {
                name,
                first,
                second,
            } => write!(
                f,
                "duplicate symbol '{}' in:\n  {}\n  {}",
                name, first, second
            ),
            Self::UnsupportedRelocation {
                kind,
                section,
                file,
            } => write!(
                f,
                "unsupported ARM64 relocation type {} in section '{}' of '{}'",
                kind, section, file
            ),
            Self::RelocationOverflow {
                symbol,
                kind,
                value,
                file,
            } => write!(
                f,
                "relocation overflow (type {}, value {:#x}) for symbol '{}' in '{}'",
                kind, value, symbol, file
            ),
            Self::UnsupportedArchitecture(arch) => {
                write!(f, "unsupported architecture: {}", arch)
            }
            Self::CodeSign(msg) => write!(f, "code signing error: {}", msg),
            Self::Internal(msg) => write!(f, "internal linker error: {}", msg),
            Self::NotImplemented(msg) => write!(f, "not implemented: {}", msg),
        }
    }
}

impl std::error::Error for LinkerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<std::io::Error> for LinkerError {
    fn from(source: std::io::Error) -> Self {
        Self::Io { path: None, source }
    }
}
