mod manifest;
mod rpc;

use anyhow::{Context, Result, bail};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str =
    "usage: hermesd [--check] <plugins-dir>\n  --check  start every plugin, handshake, then stop";

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hermesd: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let mut check = false;
    let mut dir = None;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--check" => check = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ if dir.is_none() && !arg.starts_with('-') => dir = Some(PathBuf::from(arg)),
            _ => bail!("unexpected argument {arg:?}\n{USAGE}"),
        }
    }
    let Some(dir) = dir else { bail!("{USAGE}") };

    let plugins = manifest::discover(&dir)?;
    let mut running = Vec::new();
    for p in &plugins {
        let mut proc = rpc::PluginProcess::spawn(p).with_context(|| p.manifest.id.clone())?;
        let summary = proc
            .initialize(p)
            .await
            .with_context(|| p.manifest.id.clone())?;
        eprintln!(
            "hermesd: {} {} ready, {summary}",
            p.manifest.id,
            p.manifest.kind.as_str()
        );
        running.push(proc);
    }
    eprintln!("hermesd: {} plugin(s) running", running.len());

    if !check {
        tokio::signal::ctrl_c().await?;
    }
    for proc in running {
        proc.shutdown().await;
    }
    Ok(())
}
