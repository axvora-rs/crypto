//! Crypto inventory and CycloneDX CBOM tooling (Rust port of scripts/).

mod check_cbom;
mod export_cbom;
mod inventory;
mod paths;

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else {
        eprintln!("{}", usage());
        return ExitCode::from(2);
    };
    let rest: Vec<String> = args.collect();
    let result = match command.as_str() {
        "inventory" => run_inventory(&rest),
        "export-cbom" => run_export_cbom(&rest),
        "check-cbom" => run_check_cbom(&rest),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => {
            eprintln!("unknown command `{other}`\n{}", usage());
            Err(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}

fn usage() -> &'static str {
    "Usage: axvora-crypto-tools <command> [options]\n\
     \n\
     Commands:\n\
       inventory [--self-test] [--lockfile PATH]...\n\
       export-cbom [--check]\n\
       check-cbom [--self-test]"
}

fn run_inventory(args: &[String]) -> Result<(), ()> {
    let mut self_test = false;
    let mut lockfiles: Vec<PathBuf> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--self-test" => self_test = true,
            "--lockfile" => {
                i += 1;
                let Some(path) = args.get(i) else {
                    eprintln!("crypto inventory check failed: --lockfile needs a path");
                    return Err(());
                };
                lockfiles.push(PathBuf::from(path));
            }
            other => {
                eprintln!("crypto inventory check failed: unknown argument `{other}`");
                return Err(());
            }
        }
        i += 1;
    }
    if self_test {
        return inventory::self_test().map_err(|error| {
            eprintln!("crypto inventory check failed: {error}");
        });
    }
    let root = paths::crypto_root();
    let locks = if lockfiles.is_empty() {
        inventory::discover_lockfiles(&root)
    } else {
        lockfiles
    };
    inventory::validate(&root, &locks).map_err(|error| {
        eprintln!("crypto inventory check failed: {error}");
    })?;
    println!("crypto inventory ok ({} lockfile(s))", locks.len());
    Ok(())
}

fn run_export_cbom(args: &[String]) -> Result<(), ()> {
    let mut check = false;
    for arg in args {
        match arg.as_str() {
            "--check" => check = true,
            other => {
                eprintln!("CBOM export failed: unknown argument `{other}`");
                return Err(());
            }
        }
    }
    let root = paths::crypto_root();
    export_cbom::run(&root, check).map_err(|error| {
        eprintln!("CBOM export failed: {error}");
    })
}

fn run_check_cbom(args: &[String]) -> Result<(), ()> {
    let mut self_test = false;
    for arg in args {
        match arg.as_str() {
            "--self-test" => self_test = true,
            other => {
                eprintln!("CBOM check failed: unknown argument `{other}`");
                return Err(());
            }
        }
    }
    let root = paths::crypto_root();
    check_cbom::run(&root, self_test).map_err(|error| {
        eprintln!("CBOM check failed: {error}");
    })
}
