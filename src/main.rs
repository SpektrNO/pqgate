//! Command-line program: inventory, baseline, gate, and policy sync.

use clap::{Parser, Subcommand, ValueEnum};
use pqgate::policy::{today, Policy};
use pqgate::report::{print_summary, print_table, write_cbom, write_json, write_sarif};
use pqgate::scan::scan_with_policy;
use pqgate::{load_baseline, new_blocked, sync_policy, write_baseline};
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "pqgate",
    version,
    about = "Scan repositories for cryptographic lock-ins against a versioned transition policy."
)]
struct Cli {
    /// Policy id, policy file, or NIST catalog JSON. Defaults to .pqgate/policy.json, then the bundled policy.
    #[arg(long, global = true)]
    policy: Option<String>,
    /// Evaluate the policy on this date (YYYY-MM-DD). Defaults to today.
    #[arg(long, global = true)]
    as_of: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Table,
    Json,
    Sarif,
    Cbom,
}

#[derive(Subcommand)]
enum Command {
    /// Inventory cryptographic constructions in one or more trees.
    Scan {
        #[arg(required = true, num_args = 1..)]
        paths: Vec<PathBuf>,
        #[arg(long)]
        shelf_years: Option<i64>,
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum, default_value_t = Format::Table)]
        format: Format,
    },
    /// Record fingerprints of configurations the gate currently blocks.
    Baseline {
        #[arg(required = true, num_args = 1..)]
        paths: Vec<PathBuf>,
        #[arg(long)]
        shelf_years: Option<i64>,
        #[arg(long)]
        strict_hndl: bool,
        #[arg(short, long, default_value = "pqgate-baseline.json")]
        output: PathBuf,
    },
    /// Fail when a new blocked configuration appears.
    Gate {
        #[arg(required = true, num_args = 1..)]
        paths: Vec<PathBuf>,
        #[arg(long)]
        shelf_years: Option<i64>,
        #[arg(long)]
        strict_hndl: bool,
        #[arg(long, default_value = "pqgate-baseline.json")]
        baseline: PathBuf,
    },
    /// Download or copy a NIST catalog and write .pqgate/policy.json.
    Sync {
        /// Local file or URL. Defaults to the NIST crypto-status catalog.
        #[arg(long)]
        from: Option<String>,
        #[arg(long, default_value = ".pqgate")]
        output: PathBuf,
    },
    /// Print the active policy id, date, and detector count.
    Policy,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("pqgate: {err}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, pqgate::Error> {
    let cli = Cli::parse();
    let as_of = cli.as_of.clone().unwrap_or_else(today);
    match cli.command {
        Command::Scan {
            paths,
            shelf_years,
            json,
            format,
        } => {
            let policy = Policy::load(cli.policy.as_deref(), &as_of)?;
            let findings = scan_with_policy(&paths, shelf_years, &[], &policy)?;
            let format = if json { Format::Json } else { format };
            match format {
                Format::Table => {
                    print_table(&findings);
                    print_summary(&findings);
                }
                Format::Json => write_json(&findings)?,
                Format::Sarif => write_sarif(&findings, io::stdout())?,
                Format::Cbom => write_cbom(&findings, io::stdout())?,
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Baseline {
            paths,
            shelf_years,
            strict_hndl,
            output,
        } => {
            let policy = Policy::load(cli.policy.as_deref(), &as_of)?;
            let findings =
                scan_with_policy(&paths, shelf_years, std::slice::from_ref(&output), &policy)?;
            let count = write_baseline(&output, &findings, strict_hndl)?;
            println!("wrote {count} blocked fingerprints to {}", output.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::Gate {
            paths,
            shelf_years,
            strict_hndl,
            baseline,
        } => {
            let policy = Policy::load(cli.policy.as_deref(), &as_of)?;
            let findings = scan_with_policy(
                &paths,
                shelf_years,
                std::slice::from_ref(&baseline),
                &policy,
            )?;
            let known = load_baseline(&baseline)?;
            let fresh = new_blocked(&findings, &known, strict_hndl);
            if fresh.is_empty() {
                println!("gate ok: no new blocked configurations");
                Ok(ExitCode::SUCCESS)
            } else {
                println!("gate failed: {} new blocked configuration(s)", fresh.len());
                print_table(&fresh);
                Ok(ExitCode::from(1))
            }
        }
        Command::Sync { from, output } => {
            let message = sync_policy(from.as_deref(), &output)?;
            println!("{message}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Policy => {
            let policy = Policy::load(cli.policy.as_deref(), &as_of)?;
            println!("policy {}", policy.id);
            println!("source {}", policy.source);
            println!("as-of {}", policy.as_of);
            println!("detectors {}", policy.rules.len());
            println!("catalog {}", policy.catalog_url);
            Ok(ExitCode::SUCCESS)
        }
    }
}
