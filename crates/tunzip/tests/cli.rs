//! CLI integration tests for the `tunzip` binary.

use std::process::Command;

#[test]
fn cli_init_creates_config_and_distinct_0600_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config.yaml");
    let data = tmp.path().join("data");

    // Pre-write a minimal config pointing data_dir into the tempdir so init stays isolated.
    std::fs::write(&cfg, format!("data_dir: {}\n", data.display())).unwrap();

    let bin = env!("CARGO_BIN_EXE_tunzip");
    let out = Command::new(bin)
        .args(["--config", cfg.to_str().unwrap(), "--json", "init"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mesh_id = json["mesh_id"].as_str().unwrap();
    let engine_id = json["engine_id"].as_str().unwrap();
    assert!(!mesh_id.is_empty());
    assert!(!engine_id.is_empty());
    assert_ne!(mesh_id, engine_id);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for key in ["mesh.key", "engine.key"] {
            let p = data.join("keys").join(key);
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{key} should have 0600 permissions");
        }
    }

    // `tunzip ls --json` returns empty array without dialing the edge when no daemon runs.
    let ls = Command::new(bin)
        .args(["--config", cfg.to_str().unwrap(), "--json", "ls"])
        .output()
        .unwrap();
    assert!(
        ls.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ls.stderr)
    );
    let shares: serde_json::Value = serde_json::from_slice(&ls.stdout).unwrap();
    assert_eq!(shares, serde_json::json!([]));
}
