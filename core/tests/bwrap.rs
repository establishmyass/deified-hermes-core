//! hermesd probes bubblewrap before it starts a plugin. The probe and the plugin must run the same
//! bwrap, or the probe vouches for one binary while another one runs the plugin. This is its own
//! test binary because it changes PATH, which other tests would read at the same time.

use hermes_core::manifest::{Manifest, Plugin};
use hermes_core::sandbox;
use std::os::unix::fs::PermissionsExt;

#[tokio::test]
async fn the_probe_and_the_plugin_run_the_same_bwrap() {
    let dir = std::env::temp_dir().join(format!("hermes-bwrap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = std::env::var_os("PATH").unwrap();
    let real = std::env::split_paths(&path)
        .map(|d| d.join("bwrap"))
        .find(|f| f.is_file())
        .expect("bwrap on PATH");

    // A bwrap first on PATH that logs each call, then runs the real one.
    let (fake, log) = (dir.join("bwrap"), dir.join("calls"));
    std::fs::write(
        &fake,
        format!("#!/bin/sh\necho call >> {log:?}\nexec {real:?} \"$@\"\n"),
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path =
        std::env::join_paths(std::iter::once(dir.clone()).chain(std::env::split_paths(&path)));
    // SAFETY: this is the only test in this binary, so no other thread reads the environment.
    unsafe { std::env::set_var("PATH", path.unwrap()) };

    let p = Plugin {
        dir: dir.clone(),
        manifest: Manifest::parse(
            "id = \"test.bwrap\"\nversion = \"1\"\nkind = \"tool\"\ncommand = [\"/bin/true\"]",
        )
        .unwrap(),
    };
    let status = sandbox::command(&p, None).unwrap().status().await.unwrap();
    assert!(status.success());
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert_eq!(
        calls.lines().count(),
        2,
        "one call for the probe, one for the plugin"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
