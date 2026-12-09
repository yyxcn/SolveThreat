//! SolveThreat static analyzer: reads a Rust/Anchor repo, emits structured JSON on stdout.
//! Reads source only. It never builds, runs, or imports the target code.
mod extract;
mod model;
mod project;
mod rules;

use anyhow::{Context, Result};
use clap::Parser;
use model::{Analysis, ParseError, SCHEMA_VERSION};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "tf-analyzer", about = "Extract Solana/Anchor program structure as JSON")]
struct Args {
    /// Repository root to analyze
    #[arg(long)]
    path: PathBuf,
    /// Pretty-print the JSON
    #[arg(long)]
    pretty: bool,
    /// Refuse files larger than this (KiB); oversized files are reported, not parsed
    #[arg(long, default_value_t = 2048)]
    max_file_kib: u64,
    /// Print a human-readable finding summary instead of JSON
    #[arg(long)]
    summary: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let proj = project::discover(&args.path).with_context(|| format!("cannot read {:?}", args.path))?;

    let mut analysis = Analysis {
        schema_version: SCHEMA_VERSION,
        root: proj.root.to_string_lossy().to_string(),
        is_anchor_workspace: proj.is_anchor_workspace,
        ..Default::default()
    };

    let crates = std::mem::take(&mut analysis.crates);
    let all: Vec<_> = proj.crates.iter().map(|c| c.src_dir.clone()).collect();
    analysis.crates = crates;

    for src_dir in &all {
        for file in project::rust_files(&proj.root, src_dir) {
            let rel = project::rel(&proj.root, &file);
            let too_big = std::fs::metadata(&file).map(|m| m.len() > args.max_file_kib * 1024).unwrap_or(false);
            if too_big {
                analysis.parse_errors.push(ParseError { file: rel, message: "skipped: file too large".into() });
                continue;
            }
            let src = match std::fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    analysis.parse_errors.push(ParseError { file: rel, message: e.to_string() });
                    continue;
                }
            };
            let mut out = extract::Out { file: rel.clone(), analysis: &mut analysis };
            if let Err(message) = extract::file(&mut out, &src) {
                analysis.parse_errors.push(ParseError { file: rel, message });
            }
        }
    }
    analysis.crates = proj.crates;
    rules::run(&mut analysis, &proj.root);

    if args.summary {
        print_summary(&analysis);
        return Ok(());
    }

    let json = if args.pretty {
        serde_json::to_string_pretty(&analysis)?
    } else {
        serde_json::to_string(&analysis)?
    };
    println!("{json}");
    Ok(())
}

fn print_summary(a: &model::Analysis) {
    println!("SolveThreat static analysis");
    println!("  root        : {}", a.root);
    println!(
        "  programs    : {}   instructions: {}   accounts structs: {}   functions: {}",
        a.programs.len(),
        a.programs.iter().map(|p| p.instructions.len()).sum::<usize>(),
        a.accounts_structs.len(),
        a.functions.len()
    );
    if !a.parse_errors.is_empty() {
        println!("  parse errors: {}", a.parse_errors.len());
    }
    let count = |s: &str| a.findings.iter().filter(|f| f.severity == s).count();
    println!(
        "\n  findings: {}  (critical {}, high {}, medium {}, low {})",
        a.findings.len(),
        count("critical"),
        count("high"),
        count("medium"),
        count("low")
    );
    for f in &a.findings {
        println!("\n[{}] {} {}  ({})", f.severity.to_uppercase(), f.rule_id, f.title, f.confidence);
        println!("  {}:{}  {}", f.file, f.line, f.account.as_deref().unwrap_or("-"));
        if let Some(fun) = &f.function {
            println!("  instruction: {fun}");
        }
        for line in f.code_evidence.lines() {
            println!("  | {}", line.trim_end());
        }
        println!("  why: {}", f.description);
        println!("  fix: {}", f.recommendation);
    }
    if a.findings.is_empty() {
        println!("\n  no findings.");
    }
}
