use wasm_config_mgr::{
    cli::parse_cli_args,
    crypto::{SEALED_PREFIX_ED25519, SEALED_PREFIX_HMAC, unseal_value_ed25519, unseal_value_hmac},
    provider::{ConfigProvider, ProviderError},
};

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_string()).collect()
}

// test-isolation-cleanup AC-1: Tests nutzen isolierte tempfile-Verzeichnisse und keine geteilte globale Env-Mutation.
#[test]
fn test_tests_use_isolated_tempdirs_and_no_env_mutation() {
    let manifest = include_str!("../Cargo.toml");
    assert!(manifest.contains("[dev-dependencies]"));
    assert!(manifest.contains("tempfile ="));

    let provider_tests = include_str!("provider_test.rs");
    assert!(provider_tests.contains("tempfile::tempdir"));
    assert!(!provider_tests.contains("std::env::set_var"));
    assert!(!provider_tests.contains("Once::new"));

    let integration_tests = include_str!("integration_test.rs");
    assert!(integration_tests.contains("tempfile::tempdir"));
    assert!(!integration_tests.contains("wasm_config_mgr_test_ac7"));
}

// test-isolation-cleanup AC-2: Malformed sealed Tokens (Format, Nonce, Hex) werden abgelehnt.
#[test]
fn test_malformed_sealed_tokens_are_rejected() {
    let hmac_secret = b"0123456789abcdef0123456789abcdef";
    for bad in [
        SEALED_PREFIX_HMAC.to_string(),
        format!("{SEALED_PREFIX_HMAC}zz:00"),
        format!("{SEALED_PREFIX_HMAC}000000000000:00"),
        "wcfg-sealed:v2:hmac:00:00".to_string(),
    ] {
        assert!(
            unseal_value_hmac(&bad, hmac_secret, "client", "sec", "key", "ENV").is_err(),
            "malformed HMAC token must be rejected: {bad}"
        );
    }

    let seed = [7u8; 32];
    for bad in [
        SEALED_PREFIX_ED25519.to_string(),
        format!("{SEALED_PREFIX_ED25519}00:00:00"),
        format!(
            "{SEALED_PREFIX_ED25519}{}:{}:{}",
            "00".repeat(32),
            "00".repeat(12),
            "00".repeat(16)
        ),
        format!(
            "wcfg-sealed:v2:ed25519:{}:{}:{}",
            "00".repeat(32),
            "00".repeat(12),
            "00".repeat(16)
        ),
    ] {
        assert!(
            unseal_value_ed25519(&bad, &seed, "client", "sec", "key", "ENV").is_err(),
            "malformed Ed25519 token must be rejected: {bad}"
        );
    }
}

// test-isolation-cleanup AC-2: CLI-Key-Auflösung validiert Raw-Key, Key-File, Passphrase und fehlende Key-Quellen ohne Env-Mutation.
#[test]
fn test_cli_key_resolution_edge_cases() {
    let key_hex = "ab".repeat(32);
    assert!(
        parse_cli_args(&args(&[
            "wasm_config-mgr",
            "encrypt",
            "--input",
            "in.ini",
            "--output",
            "out.wcfg",
            "--raw-key",
            &key_hex,
        ]))
        .is_ok()
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let key_file = dir.path().join("master.key");
    std::fs::write(&key_file, &key_hex).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let key_file_str = key_file.to_string_lossy().into_owned();
    assert!(
        parse_cli_args(&args(&[
            "wasm_config-mgr",
            "decrypt",
            "--input",
            "in.wcfg",
            "--key-file",
            &key_file_str,
        ]))
        .is_ok()
    );

    assert!(
        parse_cli_args(&args(&[
            "wasm_config-mgr",
            "encrypt",
            "--input",
            "in.ini",
            "--output",
            "out.wcfg",
            "--passphrase",
            "test-passphrase",
        ]))
        .is_ok()
    );

    assert!(
        parse_cli_args(&args(&[
            "wasm_config-mgr",
            "encrypt",
            "--input",
            "in.ini",
            "--output",
            "out.wcfg",
            "--raw-key",
            "too-short",
        ]))
        .is_err()
    );

    let missing = parse_cli_args(&args(&[
        "wasm_config-mgr",
        "encrypt",
        "--input",
        "in.ini",
        "--output",
        "out.wcfg",
        "--key-env",
        "WASM_CONFIG_TEST_MISSING_KEY_ENV_XYZ",
        "--passphrase-env",
        "WASM_CONFIG_TEST_MISSING_PASS_ENV_XYZ",
    ]))
    .expect_err("missing key sources must fail");
    assert!(missing.to_string().contains("no encryption key provided"));

    let missing_env = ConfigProvider::get_sealed(
        "nonexistent.wcfg",
        "section",
        "key",
        "token",
        "ENV",
        Some("WASM_CONFIG_TEST_MISSING_PROVIDER_ENV_XYZ"),
    )
    .expect_err("missing master key env must fail");
    assert!(matches!(missing_env, ProviderError::MissingMasterKey(_)));
}

// test-isolation-cleanup AC-3: Example/query_db_config.py enthält keinen toten Code nach return 0.
#[test]
fn test_example_script_has_no_unreachable_code() {
    let script = include_str!("../Example/query_db_config.py");
    assert!(!script.contains("Erwartetermaßen"));
    assert!(!script.contains("erfolgreich im Speicher entsiegelt"));
    assert_eq!(script.matches("return 0").count(), 1);
    assert!(script.trim_end().ends_with("sys.exit(main())"));
}

// test-isolation-cleanup AC-4: docs/design/config-provider.md verweist auf die realen Handler-Dateien.
#[test]
fn test_provider_design_doc_references_real_files() {
    let doc = include_str!("../docs/design/config-provider.md");
    assert!(doc.contains("src/provider/http.rs"));
    assert!(!doc.contains("spin/src/lib.rs"));
}
