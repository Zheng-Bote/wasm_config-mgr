use wasm_config_mgr::cli::{execute_command, parse_cli_args};

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_string()).collect()
}

fn setup_ini(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let ini = dir.path().join("input.ini");
    std::fs::write(&ini, "[database]\nhost = example.internal\n").unwrap();
    ini
}

// secure-file-io AC-1: Geschriebene Container- und Klartext-Dateien haben auf Unix Modus 0600.
#[cfg(unix)]
#[test]
fn test_written_files_are_restricted_to_0600() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let ini = setup_ini(&dir);
    let wcfg = dir.path().join("out.wcfg");
    let out_ini = dir.path().join("out.ini");
    let key_hex = "ab".repeat(32);

    let enc = parse_cli_args(&args(&[
        "wasm_config-mgr",
        "encrypt",
        "--input",
        &ini.to_string_lossy(),
        "--output",
        &wcfg.to_string_lossy(),
        "--raw-key",
        &key_hex,
    ]))
    .expect("valid encrypt args");
    execute_command(enc).expect("encrypt succeeds");
    assert_eq!(
        std::fs::metadata(&wcfg).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let dec = parse_cli_args(&args(&[
        "wasm_config-mgr",
        "decrypt",
        "--input",
        &wcfg.to_string_lossy(),
        "--output",
        &out_ini.to_string_lossy(),
        "--raw-key",
        &key_hex,
    ]))
    .expect("valid decrypt args");
    execute_command(dec).expect("decrypt succeeds");
    assert_eq!(
        std::fs::metadata(&out_ini).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::read_to_string(&out_ini).unwrap(),
        "[database]\nhost = example.internal\n"
    );
}

// secure-file-io AC-2: Schreibvorgänge sind atomar und hinterlassen bei Fehlern keine korrupte Zieldatei oder Temp-Reste.
#[test]
fn test_atomic_write_failure_leaves_no_temp_or_corrupt_target() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ini = setup_ini(&dir);
    let wcfg = dir.path().join("out.wcfg");
    let key_hex = "cd".repeat(32);

    let enc = parse_cli_args(&args(&[
        "wasm_config-mgr",
        "encrypt",
        "--input",
        &ini.to_string_lossy(),
        "--output",
        &wcfg.to_string_lossy(),
        "--raw-key",
        &key_hex,
    ]))
    .expect("valid encrypt args");
    execute_command(enc).expect("encrypt succeeds");

    // Output path is an existing directory -> rename fails after writing the temp file.
    let target_dir = dir.path().join("existing_directory");
    std::fs::create_dir(&target_dir).unwrap();
    let dec = parse_cli_args(&args(&[
        "wasm_config-mgr",
        "decrypt",
        "--input",
        &wcfg.to_string_lossy(),
        "--output",
        &target_dir.to_string_lossy(),
        "--raw-key",
        &key_hex,
    ]))
    .expect("valid decrypt args");
    assert!(execute_command(dec).is_err());
    assert!(target_dir.is_dir());
    let entries: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries.iter().all(|name| !name.contains(".tmp.")),
        "no temporary file may remain: {entries:?}"
    );
    assert!(!entries.iter().any(|name| name == "existing_directory/.tmp"));

    // Nonexistent parent directory -> error and no partial target file.
    let missing = dir.path().join("missing_dir").join("out.ini");
    let dec = parse_cli_args(&args(&[
        "wasm_config-mgr",
        "decrypt",
        "--input",
        &wcfg.to_string_lossy(),
        "--output",
        &missing.to_string_lossy(),
        "--raw-key",
        &key_hex,
    ]))
    .expect("valid decrypt args");
    assert!(execute_command(dec).is_err());
    assert!(!missing.exists());
}

// secure-file-io AC-3: Key-Dateien mit zu offenen Rechten werden auf Unix abgelehnt; 0600 wird akzeptiert.
#[cfg(unix)]
#[test]
fn test_key_file_permissions_are_checked() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let ini = setup_ini(&dir);
    let wcfg = dir.path().join("out.wcfg");
    let key_file = dir.path().join("secret-key-filename.key");
    let key_hex = "ef".repeat(32);
    std::fs::write(&key_file, &key_hex).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();

    let err = parse_cli_args(&args(&[
        "wasm_config-mgr",
        "encrypt",
        "--input",
        &ini.to_string_lossy(),
        "--output",
        &wcfg.to_string_lossy(),
        "--key-file",
        &key_file.to_string_lossy(),
    ]))
    .expect_err("insecure key file permissions must be rejected");
    let message = err.to_string();
    assert!(message.contains("insecure permissions"), "{message}");
    assert!(!message.contains(&key_hex));
    assert!(!message.contains("secret-key-filename"));
    assert!(!wcfg.exists());

    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let enc = parse_cli_args(&args(&[
        "wasm_config-mgr",
        "encrypt",
        "--input",
        &ini.to_string_lossy(),
        "--output",
        &wcfg.to_string_lossy(),
        "--key-file",
        &key_file.to_string_lossy(),
    ]))
    .expect("0600 key file must be accepted");
    execute_command(enc).expect("encrypt with secure key file succeeds");
    assert!(wcfg.exists());
}

// secure-file-io AC-4: CLI-Fehlermeldungen enthalten keine übergebenen Secrets.
#[test]
fn test_cli_errors_do_not_leak_secret_values() {
    let secret = "super-secret-value-that-must-not-leak";
    let err = parse_cli_args(&args(&[
        "wasm_config-mgr",
        "encrypt",
        "--input",
        "in.ini",
        "--output",
        "out.wcfg",
        "--raw-key",
        secret,
    ]))
    .expect_err("invalid raw key must fail");
    assert!(!err.to_string().contains(secret), "{err}");

    let err = parse_cli_args(&args(&[
        "wasm_config-mgr",
        "token",
        "--client",
        "client",
        "--section",
        "section",
        "--key",
        "key",
        "--ed25519-privkey",
        secret,
    ]))
    .expect_err("invalid Ed25519 seed must fail");
    assert!(!err.to_string().contains(secret), "{err}");
}
