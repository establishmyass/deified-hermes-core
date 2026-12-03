use anyhow::{Context, Result, bail};
use hermes_core::agent::Agent;
use hermes_core::channel;
use hermes_core::config::Config;
use hermes_core::identity::{self, Identity};
use hermes_core::manifest::{self, Kind};
use hermes_core::model::Router;
use hermes_core::peer::RpcError;
use hermes_core::plugin::PluginProcess;
use hermes_core::store::Store;
use hermes_core::tools::Tools;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

const USAGE: &str = "usage: hermesd [--check] [--config FILE] <plugins-dir>
  --config FILE  default hermes.toml
  --check        load config, start every plugin, handshake, then stop";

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
    let mut config = PathBuf::from("hermes.toml");
    let mut dir = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--check" => check = true,
            "--config" => config = args.next().context("--config needs a file")?.into(),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ if dir.is_none() && !arg.starts_with('-') => dir = Some(PathBuf::from(arg)),
            _ => bail!("unexpected argument {arg:?}\n{USAGE}"),
        }
    }
    let Some(dir) = dir else { bail!("{USAGE}") };

    let cfg = Config::load(&config)?;
    std::fs::create_dir_all(&cfg.data_dir)
        .with_context(|| format!("creating {}", cfg.data_dir.display()))?;
    restrict(&cfg.data_dir)?;
    let store = Store::open(&cfg.data_dir.join("hermes.db"))?;
    let router = Router::new(&cfg)?;

    let mut tools = Tools::default();
    let mut channels = Vec::new();
    // Whether some channel takes connections from other machines; see Identity::new.
    let mut exposed = false;
    let mut running = Vec::new();
    for p in &manifest::discover(&dir)? {
        let id = &p.manifest.id;
        let (proc, mut incoming) =
            PluginProcess::spawn(p, cfg.workspace.as_deref()).with_context(|| id.clone())?;
        let reply = proc
            .initialize(p, &cfg.identity.origin)
            .await
            .with_context(|| id.clone())?;
        match p.manifest.kind {
            Kind::Tool => {
                let n = tools
                    .register(id, proc.peer.clone())
                    .await
                    .with_context(|| id.clone())?;
                eprintln!("hermesd: {id} ready, {n} tool(s)");
                // MCP servers may send notifications or requests (sampling, …) we don't support yet.
                let peer = proc.peer.clone();
                tokio::spawn(async move {
                    while let Some(m) = incoming.recv().await {
                        if let Some(rid) = m.id {
                            let _ = peer.respond(rid, Err(RpcError::not_found(&m.method)));
                        }
                    }
                });
            }
            Kind::Channel => {
                // A channel that doesn't say where it listens counts as reachable from anywhere.
                exposed |= !reply["listen"].as_str().is_some_and(identity::is_loopback);
                eprintln!("hermesd: {id} ready, channel");
                channels.push((proc.peer.clone(), incoming));
            }
            Kind::Hook => eprintln!("hermesd: {id} ready, hook (hook points arrive after V1)"),
        }
        running.push(proc);
    }

    // Behind a reverse proxy the channel listens on loopback, yet browsers arrive from elsewhere.
    exposed |= !identity::origin_is_local(&cfg.identity.origin);
    let identity = Arc::new(Identity::new(&store, exposed)?);
    match identity.setup_code() {
        Some(code) => eprintln!(
            "hermesd: no account yet; open {} to create it with setup code {code}",
            cfg.identity.origin
        ),
        None if store.owner()?.is_none() => eprintln!(
            "hermesd: no account yet; open {} to create your account",
            cfg.identity.origin
        ),
        None => {}
    }
    let agent = Agent::new(store, router, tools);
    for (peer, incoming) in channels {
        tokio::spawn(channel::serve(
            agent.clone(),
            identity.clone(),
            peer,
            incoming,
        ));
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

/// The data dir holds the whole history; only the owner may read it.
fn restrict(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("chmod {}", dir.display()))
}
