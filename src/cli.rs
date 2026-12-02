use std::path::PathBuf;

use clap::Parser;

/// Compare the internal files of two Android APK files.
///
/// The APKs are read as ZIP archives; every file entry is hashed with
/// SHA-256 and compared by its full internal path. Only differences are
/// printed to stdout, one `STATUS /path/to/file` line per change.
#[derive(Debug, Parser)]
#[command(name = "what_update", version, about, long_about = None)]
pub struct Cli {
    /// Path of the old APK.
    #[arg(long, value_name = "APK")]
    pub old: PathBuf,

    /// Path of the new APK.
    #[arg(long, value_name = "APK")]
    pub new: PathBuf,

    /// Comma separated file extensions to keep (e.g. `lua,luac,png`).
    #[arg(long, value_name = "EXT")]
    pub ext: Option<String>,

    /// Comma separated hex magic bytes to keep (e.g. `FABE,FACE`).
    #[arg(long, value_name = "HEX")]
    pub magic: Option<String>,

    /// Only keep files located under this internal directory (e.g. `/assets/scripts`).
    #[arg(long, value_name = "PATH")]
    pub path: Option<String>,
}
