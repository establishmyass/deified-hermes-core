//! Every plugin runs under bubblewrap, built from its manifest capabilities. What this does and
//! does not enforce: docs/DESIGN.md, "Isolation". Tested end to end in
//! plugins/code-tools/tests/sandbox.rs, which needs a real plugin binary.

use crate::manifest::{Access, Plugin};
use anyhow::{Context, Result, anyhow, ensure};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// The host system, read-only: enough to load programs and run a shell. Missing paths are skipped.
const SYSTEM: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
];
/// Added when the plugin has a network grant: name resolution and TLS roots.
const NETWORK: &[&str] = &[
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
];

/// The `bwrap` command that runs plugin `p`. Fails, rather than run the plugin unsandboxed, if
/// bubblewrap can't build the sandbox.
pub fn command(p: &Plugin, workspace: Option<&Path>) -> Result<tokio::process::Command> {
    let caps = &p.manifest.capabilities;
    let program = program(p)?;
    let mut args: Vec<OsString> = [
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        // Before the binds, so grants under these paths are not hidden.
        "--tmpfs",
        "/tmp",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ]
    .map(OsString::from)
    .into();
    let net = !caps.network.is_empty();
    if net {
        args.push("--share-net".into());
    }
    let mut bind = |flag: &str, path: &Path| args.extend([flag.into(), path.into(), path.into()]);
    for path in SYSTEM.iter().chain(if net { NETWORK } else { &[] }) {
        bind("--ro-bind-try", Path::new(path));
    }
    for g in &caps.fs {
        let flag = match g.access {
            Access::R => "--ro-bind",
            Access::Rw => "--bind",
        };
        bind(flag, &expand(&g.path, workspace)?);
    }
    // Last, so the plugin's own files stay read-only even inside a rw grant.
    bind("--ro-bind", &p.dir);
    bind("--ro-bind", &program);
    // The root is bwrap's own tmpfs, holding only mount points; /tmp stays writable.
    args.extend(["--remount-ro", "/", "--chdir"].map(OsString::from));
    args.push(p.dir.clone().into());

    // Found once: the probe must vet the same bwrap that then runs the plugin.
    let bwrap = on_path("bwrap")
        .context("bwrap (bubblewrap), which sandboxes plugins, is not on PATH; is it installed?")?;
    let probe = std::process::Command::new(&bwrap)
        .args(&args)
        .args(["--", "true"])
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {}", bwrap.display()))?;
    ensure!(
        probe.status.success(),
        "bubblewrap could not create the sandbox, so the plugin was not started: {}",
        String::from_utf8_lossy(&probe.stderr).trim()
    );

    let mut cmd = tokio::process::Command::new(bwrap);
    cmd.args(args).arg("--").arg(program);
    for a in &p.manifest.command[1..] {
        cmd.arg(expand(a, workspace)?);
    }
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default());
    for s in &caps.secrets {
        if let Some(v) = std::env::var_os(s) {
            cmd.env(s, v);
        }
    }
    Ok(cmd)
}

/// `$WORKSPACE` and `$WORKSPACE/...` resolve under the configured workspace; anything else is kept.
fn expand(s: &str, workspace: Option<&Path>) -> Result<PathBuf> {
    let rest = match s.strip_prefix("$WORKSPACE") {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => rest,
        _ => return Ok(s.into()),
    };
    let ws = workspace.ok_or_else(|| anyhow!("{s:?} needs `workspace` in hermes.toml"))?;
    Ok(if rest.is_empty() {
        ws.to_path_buf()
    } else {
        ws.join(&rest[1..])
    })
}

/// The plugin's executable as a real path: from the plugin dir if `command[0]` has a '/', else from PATH.
fn program(p: &Plugin) -> Result<PathBuf> {
    let c = &p.manifest.command[0];
    let found = if c.contains('/') {
        p.dir.join(c).canonicalize().ok()
    } else {
        on_path(c)
    };
    found.ok_or_else(|| anyhow!("command {c:?} not found"))
}

/// `name` from hermesd's PATH, as a real path.
fn on_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    let found = std::env::split_paths(&paths)
        .map(|d| d.join(name))
        .find(|f| f.is_file())?;
    found.canonicalize().ok()
}
