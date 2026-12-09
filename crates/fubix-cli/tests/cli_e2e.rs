//! End-to-end integration tests for the `fubix` CLI against a real local `fubix-server`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::process::{Command, Output};

use fubix_server::config::{AdmissionConfig, StorageConfig};
use fubix_server::{Config, build_state};
use tokio::net::TcpListener;

async fn start_server() -> (String, tempfile::TempDir, tokio::task::JoinHandle<()>) {
    let data = tempfile::tempdir().unwrap();
    let config = Config {
        storage: StorageConfig {
            path: data.path().to_path_buf(),
            shards: 2,
            ..StorageConfig::default()
        },
        admission: AdmissionConfig {
            require_admission: true,
            proof_of_work_difficulty: 2,
            challenge_window_secs: 600,
            ..AdmissionConfig::default()
        },
        ..Config::default()
    };
    let state = build_state(config, fubix_server::Clock::System).unwrap();
    let app = fubix_server::router(&state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), data, handle)
}

fn run_cli(origin: &str, key_file: &Path, state_file: &Path, extra_args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_fubix");
    Command::new(bin)
        .arg("--origin")
        .arg(origin)
        .arg("--key-file")
        .arg(key_file)
        .arg("--state")
        .arg(state_file)
        .arg("--local-only")
        .args(extra_args)
        .env_remove("FUBIX_RECOVERY_KEY")
        .env_remove("FUBIX_PASSPHRASE")
        .env_remove("FUBIX_PASSPHRASE_FILE")
        .env_remove("FUBIX_LINK")
        .env_remove("FUBIX_CONFIG")
        .output()
        .unwrap()
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end subprocess test walks a full multi-step binary and Shelf workflow"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_to_end_binary_roundtrip_shelf_and_non_tty_hygiene() {
    let (origin, _server_dir, handle) = start_server().await;
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("private").join("recovery.key");
    let state_file = dir.path().join("private").join("state.redb");

    // Empty passphrase file must be rejected without --allow-empty-passphrase.
    let empty_pass = dir.path().join("empty.pass");
    std::fs::write(&empty_pass, "\n").unwrap();
    let out = run_cli(
        &origin,
        &key_file,
        &state_file,
        &["--passphrase-file", empty_pass.to_str().unwrap(), "init"],
    );
    assert_eq!(out.status.code(), Some(2));

    // Non-empty passphrase file wraps the key file cleanly.
    let pass_file = dir.path().join("pass.txt");
    std::fs::write(&pass_file, "correct-horse-battery-staple\n").unwrap();
    let init_out = run_cli(
        &origin,
        &key_file,
        &state_file,
        &[
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--json",
            "init",
        ],
    );
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout).unwrap();
    assert_eq!(init_json["wrapped"], true);
    let recovery_key = init_json["recovery_key"].as_str().unwrap().to_owned();

    // Non-TTY output (without --plain!) must contain ZERO ANSI escape bytes.
    let show_out = run_cli(
        &origin,
        &key_file,
        &state_file,
        &[
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "key",
            "show",
        ],
    );
    assert!(show_out.status.success());
    assert!(
        !show_out.stdout.contains(&0x1b),
        "piped non-TTY output leaked ANSI escape sequences"
    );

    // Titles longer than 256 bytes must be rejected BEFORE creating a Drop.
    let payload_path = dir.path().join("payload.bin");
    let raw_bytes: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
    std::fs::write(&payload_path, &raw_bytes).unwrap();
    let long_title = "x".repeat(257);
    let bad_title = run_cli(
        &origin,
        &key_file,
        &state_file,
        &[
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "new",
            "--title",
            &long_title,
            payload_path.to_str().unwrap(),
        ],
    );
    assert_eq!(bad_title.status.code(), Some(2));

    // Create a binary Drop with a valid title.
    let create_out = run_cli(
        &origin,
        &key_file,
        &state_file,
        &[
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--json",
            "new",
            "--title",
            "binary-fixture",
            payload_path.to_str().unwrap(),
        ],
    );
    assert!(
        create_out.status.success(),
        "new failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let create_json: serde_json::Value = serde_json::from_slice(&create_out.stdout).unwrap();
    let scope = create_json["scope"].as_str().unwrap().to_owned();
    let short_ref = format!("@{}", &scope[..8]);

    // Verify Unix mode 0600 on state.redb.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&state_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state.redb must be owner-only (0600)");
    }

    // Open by @<scope-prefix> (never putting secret link on argv!) into --output and verify byte-exact binary match.
    let downloaded = dir.path().join("downloaded.bin");
    let open_out = run_cli(
        &origin,
        &key_file,
        &state_file,
        &[
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "open",
            &short_ref,
            "--output",
            downloaded.to_str().unwrap(),
        ],
    );
    assert!(
        open_out.status.success(),
        "open --output failed: {}",
        String::from_utf8_lossy(&open_out.stderr)
    );
    assert_eq!(std::fs::read(&downloaded).unwrap(), raw_bytes);

    // Shelf show --reveal-link, export, import, and compact.
    let show_shelf = run_cli(
        &origin,
        &key_file,
        &state_file,
        &[
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--json",
            "shelf",
            "show",
            &scope[..8],
            "--reveal-link",
        ],
    );
    assert!(show_shelf.status.success());
    let show_json: serde_json::Value = serde_json::from_slice(&show_shelf.stdout).unwrap();
    assert!(show_json["link"].as_str().unwrap().contains("/#v10/"));

    let export_path = dir.path().join("private").join("shelf.bak");
    let export_out = run_cli(
        &origin,
        &key_file,
        &state_file,
        &[
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "shelf",
            "export",
            export_path.to_str().unwrap(),
        ],
    );
    assert!(export_out.status.success());

    // Test init --import into a second device directory + shelf import.
    let device2_key = dir.path().join("device2").join("recovery.key");
    let device2_state = dir.path().join("device2").join("state.redb");
    let import_key = Command::new(env!("CARGO_BIN_EXE_fubix"))
        .arg("--key-file")
        .arg(&device2_key)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .arg("init")
        .arg("--import")
        .env("FUBIX_RECOVERY_KEY", &recovery_key)
        .output()
        .unwrap();
    assert!(
        import_key.status.success(),
        "init --import failed: {}",
        String::from_utf8_lossy(&import_key.stderr)
    );
    let import_shelf = run_cli(
        &origin,
        &device2_key,
        &device2_state,
        &[
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "shelf",
            "import",
            export_path.to_str().unwrap(),
        ],
    );
    assert!(
        import_shelf.status.success(),
        "shelf import failed: {}",
        String::from_utf8_lossy(&import_shelf.stderr)
    );

    // Test key rewrap with a new passphrase file.
    let new_pass = dir.path().join("new-pass.txt");
    std::fs::write(&new_pass, "rotated-passphrase-2026\n").unwrap();
    let rewrap = run_cli(
        &origin,
        &device2_key,
        &device2_state,
        &[
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "key",
            "rewrap",
            "--new-passphrase-file",
            new_pass.to_str().unwrap(),
        ],
    );
    assert!(rewrap.status.success());
    let verify_new = run_cli(
        &origin,
        &device2_key,
        &device2_state,
        &[
            "--passphrase-file",
            new_pass.to_str().unwrap(),
            "shelf",
            "list",
        ],
    );
    assert!(verify_new.status.success());
    assert!(String::from_utf8_lossy(&verify_new.stdout).contains("binary-fixture"));

    handle.abort();
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end subprocess test walks a full multi-device delegation and revocation workflow"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_to_end_nested_delegation_status_and_revoke_workflow() {
    let (origin, _server_dir, handle) = start_server().await;
    let dir = tempfile::tempdir().unwrap();

    // Three devices: owner, editor (with --can-delegate --depth 1), sub-editor.
    let owner_key = dir.path().join("owner").join("recovery.key");
    let owner_state = dir.path().join("owner").join("state.redb");
    let ed_key = dir.path().join("editor").join("recovery.key");
    let ed_state = dir.path().join("editor").join("state.redb");
    let sub_key = dir.path().join("sub").join("recovery.key");
    let sub_state = dir.path().join("sub").join("state.redb");

    for (k, s) in [
        (&owner_key, &owner_state),
        (&ed_key, &ed_state),
        (&sub_key, &sub_state),
    ] {
        let out = run_cli(&origin, k, s, &["init", "--unsafe-plaintext"]);
        assert!(out.status.success());
    }

    // Owner creates a Drop.
    let note = dir.path().join("note.txt");
    std::fs::write(&note, "v1\n").unwrap();
    let created = run_cli(
        &origin,
        &owner_key,
        &owner_state,
        &["--json", "new", note.to_str().unwrap()],
    );
    assert!(created.status.success());
    let created_json: serde_json::Value = serde_json::from_slice(&created.stdout).unwrap();
    let owner_link = created_json["link"].as_str().unwrap().to_owned();

    // Editor invites with --rights edit --can-delegate.
    let inv1 = run_cli(
        &origin,
        &ed_key,
        &ed_state,
        &[
            "--json",
            "invite",
            "--rights",
            "edit",
            "--can-delegate",
            "--note",
            "team lead",
        ],
    );
    assert!(inv1.status.success());
    let inv1_json: serde_json::Value = serde_json::from_slice(&inv1.stdout).unwrap();
    let inv1_token = inv1_json["invitation"].as_str().unwrap().to_owned();

    // Offering without --yes must display fingerprint and refuse until confirmed.
    let offer_unconfirmed = run_cli(
        &origin,
        &owner_key,
        &owner_state,
        &[
            "grant",
            "offer",
            &owner_link,
            &inv1_token,
            "--rights",
            "edit",
            "--can-delegate",
            "--depth",
            "1",
        ],
    );
    assert_eq!(offer_unconfirmed.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&offer_unconfirmed.stderr);
    assert!(stderr.contains("Invitation fingerprint:"));
    assert!(stderr.contains("team lead"));

    // Offering with --yes succeeds.
    let offer1 = run_cli(
        &origin,
        &owner_key,
        &owner_state,
        &[
            "--json",
            "grant",
            "offer",
            &owner_link,
            &inv1_token,
            "--rights",
            "edit",
            "--can-delegate",
            "--depth",
            "1",
            "--yes",
        ],
    );
    assert!(offer1.status.success());
    let offer1_json: serde_json::Value = serde_json::from_slice(&offer1.stdout).unwrap();
    let offer1_token = offer1_json["offer"].as_str().unwrap().to_owned();
    let grant1_id = offer1_json["grant_id"].as_str().unwrap().to_owned();

    // Editor countersigns and owner installs.
    let cs1 = run_cli(
        &origin,
        &ed_key,
        &ed_state,
        &["--json", "countersign", &offer1_token],
    );
    assert!(cs1.status.success());
    let cs1_json: serde_json::Value = serde_json::from_slice(&cs1.stdout).unwrap();
    let ed_link = cs1_json["link"].as_str().unwrap().to_owned();
    let grant1_token = cs1_json["grant"].as_str().unwrap().to_owned();

    let inst1 = run_cli(
        &origin,
        &owner_key,
        &owner_state,
        &["grant", "install", &owner_link, &grant1_token],
    );
    assert!(inst1.status.success());
    assert!(String::from_utf8_lossy(&inst1.stdout).contains(&grant1_id));

    // Sub-editor invites and editor issues a nested sub-grant using --parent.
    let inv2 = run_cli(
        &origin,
        &sub_key,
        &sub_state,
        &["--json", "invite", "--rights", "edit"],
    );
    assert!(inv2.status.success());
    let inv2_token =
        serde_json::from_slice::<serde_json::Value>(&inv2.stdout).unwrap()["invitation"]
            .as_str()
            .unwrap()
            .to_owned();

    let offer2 = run_cli(
        &origin,
        &ed_key,
        &ed_state,
        &[
            "--json",
            "grant",
            "offer",
            &ed_link,
            &inv2_token,
            "--rights",
            "edit",
            "--parent",
            &grant1_token,
            "--yes",
        ],
    );
    assert!(
        offer2.status.success(),
        "nested offer failed: {}",
        String::from_utf8_lossy(&offer2.stderr)
    );
    let offer2_token =
        serde_json::from_slice::<serde_json::Value>(&offer2.stdout).unwrap()["offer"]
            .as_str()
            .unwrap()
            .to_owned();

    // Sub-editor countersigns with --parent!
    let cs2 = run_cli(
        &origin,
        &sub_key,
        &sub_state,
        &[
            "--json",
            "countersign",
            &offer2_token,
            "--parent",
            &grant1_token,
        ],
    );
    assert!(
        cs2.status.success(),
        "nested countersign failed: {}",
        String::from_utf8_lossy(&cs2.stderr)
    );
    let cs2_json: serde_json::Value = serde_json::from_slice(&cs2.stdout).unwrap();
    let sub_link = cs2_json["link"].as_str().unwrap().to_owned();
    let grant2_token = cs2_json["grant"].as_str().unwrap().to_owned();
    let grant2_id = cs2_json["grant_id"].as_str().unwrap().to_owned();

    // Editor installs nested sub-grant using --parent!
    let inst2 = run_cli(
        &origin,
        &ed_key,
        &ed_state,
        &[
            "grant",
            "install",
            &ed_link,
            &grant2_token,
            "--parent",
            &grant1_token,
        ],
    );
    assert!(
        inst2.status.success(),
        "nested install failed: {}",
        String::from_utf8_lossy(&inst2.stderr)
    );

    // Sub-editor can now edit the Drop!
    std::fs::write(&note, "v2 from sub-editor\n").unwrap();
    let sub_edit = run_cli(
        &origin,
        &sub_key,
        &sub_state,
        &["edit", &sub_link, note.to_str().unwrap()],
    );
    assert!(
        sub_edit.status.success(),
        "sub-editor edit failed: {}",
        String::from_utf8_lossy(&sub_edit.stderr)
    );

    // Owner checks `status`: full 26-char GrantIds appear and revoke accepts either full or prefix.
    let status_out = run_cli(&origin, &owner_key, &owner_state, &["status", &owner_link]);
    assert!(status_out.status.success());
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    assert!(status_text.contains(&grant1_id));
    assert!(status_text.contains(&grant2_id));

    let revoke_out = run_cli(
        &origin,
        &owner_key,
        &owner_state,
        &["revoke", &owner_link, &grant2_id[..10]],
    );
    assert!(
        revoke_out.status.success(),
        "revoke by prefix failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pinned_witnesses_advance_after_writes_and_retry_is_idempotent() {
    use std::fmt::Write as _;
    use std::sync::Arc;
    let (origin, _server_dir, server) = start_server().await;
    let dir = tempfile::tempdir().unwrap();
    let mut config = String::new();
    let mut operators = Vec::new();
    for index in 0..2 {
        let path = dir.path().join(format!("log-{index}"));
        let store = Arc::new(fubix_witness::store::WitnessStore::open(&path, None).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let key = data_encoding::HEXLOWER.encode(&store.verifying_key().to_bytes());
        writeln!(
            config,
            "[[witnesses]]\nurl = \"http://{addr}\"\npubkey = \"{key}\""
        )
        .unwrap();
        let app = fubix_witness::server::router(store.clone(), 4);
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        operators.push((store, task));
    }
    let file = dir.path().join("client.toml");
    std::fs::write(&file, config).unwrap();
    let key = dir.path().join("private/key");
    let state = dir.path().join("private/state.redb");
    let cli = |args: &[&str]| {
        let mut flags = vec!["--config", file.to_str().unwrap(), "--json"];
        flags.extend_from_slice(args);
        let output = run_cli(&origin, &key, &state, &flags);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    };
    cli(&["init", "--unsafe-plaintext"]);
    let document = dir.path().join("document");
    std::fs::write(&document, "original").unwrap();
    let created = cli(&["new", document.to_str().unwrap()]);
    let result: serde_json::Value = serde_json::from_slice(&created.stdout).unwrap();
    let link = result["link"].as_str().unwrap();
    let status =
        || -> serde_json::Value { serde_json::from_slice(&cli(&["status", link]).stdout).unwrap() };
    let offline_state = dir.path().join("private/offline.redb");
    let offline_reader = || {
        let output = run_cli(
            &origin,
            &key,
            &offline_state,
            &["--config", file.to_str().unwrap(), "--json", "status", link],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    assert_eq!(offline_reader()["witnessed_generation"], 2);
    let initial = status();
    assert_eq!(
        initial["witnessed_generation"],
        2,
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    assert_eq!(initial["generation"], 3);
    cli(&["witness", "sync", link]);
    assert!(operators.iter().all(|(store, _)| store.tree_size() == 1));
    std::fs::write(&document, "new content").unwrap();
    let edit = cli(&["edit", link, document.to_str().unwrap()]);
    assert_eq!(
        status()["witnessed_generation"],
        4,
        "{}",
        String::from_utf8_lossy(&edit.stderr)
    );
    std::fs::write(&document, "second edit while reader is offline").unwrap();
    cli(&["edit", link, document.to_str().unwrap()]);
    assert_eq!(offline_reader()["witnessed_generation"], 6);
    operators[1].1.abort();
    std::fs::write(&document, "write during outage").unwrap();
    let edit = cli(&["edit", link, document.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&edit.stderr).contains("Write saved"));
    let pending = status();
    assert_eq!(pending["generation"], 8);
    assert_eq!(pending["witnessed_generation"], 6);
    operators[0].1.abort();
    server.abort();
}
