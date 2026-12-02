mod apk;
mod cli;
mod diff;
mod filter;

use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;

use crate::cli::Cli;
use crate::filter::Filters;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("what_update: error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<()> {
    let filters = Filters::new(
        cli.ext.as_deref(),
        cli.magic.as_deref(),
        cli.path.as_deref(),
    )?;

    // Only the longest requested magic is kept, so the header prefix is read once.
    let magic_len = filters.max_magic_len();
    let old = apk::index_apk(&cli.old, magic_len)?;
    let new = apk::index_apk(&cli.new, magic_len)?;

    let changes = diff::diff(&old, &new, &filters);

    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for change in &changes {
        // A closed pipe (`| head`) is a normal way to stop reading.
        if let Err(err) = writeln!(out, "{} {}", change.status.prefix(), change.path) {
            if err.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(err.into());
        }
    }
    if let Err(err) = out.flush() {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(err.into());
    }

    Ok(())
}
