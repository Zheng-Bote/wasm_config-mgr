use wasm_config_mgr::{
    auth::{authorize_entry, generate_hmac_token},
    cli::{TokenKeySpec, parse_cli_args, usage},
    crypto::KeyMaterial,
    ini::IniDocument,
};
use zeroize::Zeroizing;

fn sample_ini() -> &'static str {
    r#"
[__policy__]
client.billing_service.hmac_secret = 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
client.billing_service.allow = database.password

[database]
password = "s3cr3t_db_p@ssw0rd!"
"#
}

// secret-redaction-zeroize AC-1: Debug-Ausgaben von TokenKeySpec, Command und AuthorizedEntry enthalten keine Secrets, Tokens oder Klartextwerte.
#[test]
fn test_debug_redaction_for_secret_bearing_types() {
    let secret_bytes = vec![0xABu8; 32];
    let token_key = TokenKeySpec::HmacSecret(Zeroizing::new(secret_bytes.clone()));
    let debug_token_key = format!("{token_key:?}");
    assert!(!debug_token_key.contains(&hex::encode(&secret_bytes)));
    assert!(debug_token_key.contains("REDACTED"));

    let ed_seed = [0xCDu8; 32];
    let ed_key = TokenKeySpec::Ed25519Seed(Zeroizing::new(ed_seed));
    let debug_ed_key = format!("{ed_key:?}");
    assert!(!debug_ed_key.contains(&hex::encode(ed_seed)));
    assert!(debug_ed_key.contains("REDACTED"));

    let key_hex = "ab".repeat(32);
    let token_str = format!("hmac:billing_service:{}", "cd".repeat(32));
    let cmd = parse_cli_args(&[
        "wasm_config-mgr".into(),
        "get".into(),
        "--input".into(),
        "in.wcfg".into(),
        "--section".into(),
        "database".into(),
        "--key".into(),
        "password".into(),
        "--token".into(),
        token_str.clone(),
        "--raw-key".into(),
        key_hex.clone(),
    ])
    .expect("valid CLI args");
    let debug_cmd = format!("{cmd:?}");
    assert!(!debug_cmd.contains(&token_str));
    assert!(!debug_cmd.contains(&key_hex));
    assert!(debug_cmd.contains("REDACTED"));

    let token_cmd = parse_cli_args(&[
        "wasm_config-mgr".into(),
        "token".into(),
        "--client".into(),
        "billing_service".into(),
        "--section".into(),
        "database".into(),
        "--key".into(),
        "password".into(),
        "--hmac-secret".into(),
        key_hex.clone(),
    ])
    .expect("valid token CLI args");
    let debug_token_cmd = format!("{token_cmd:?}");
    assert!(!debug_token_cmd.contains(&key_hex));
    assert!(debug_token_cmd.contains("REDACTED"));

    let doc = IniDocument::parse(sample_ini()).expect("valid INI");
    let manifest = doc.extract_policy().expect("valid policy");
    let client_secret =
        hex::decode("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff").unwrap();
    let token = generate_hmac_token("billing_service", "database", "password", &client_secret);
    let signature_hex = token.rsplit(':').next().unwrap().to_string();
    let entry =
        authorize_entry(&doc, &manifest, &token, "database", "password").expect("authorized entry");

    let debug_entry = format!("{entry:?}");
    assert!(!debug_entry.contains("s3cr3t_db_p@ssw0rd!"));
    assert!(!debug_entry.contains(&signature_hex));
    assert!(
        !debug_entry.contains("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
    );
    assert!(debug_entry.contains("REDACTED"));

    let debug_doc = format!("{doc:?}");
    assert!(!debug_doc.contains("s3cr3t_db_p@ssw0rd!"));
    assert!(
        !debug_doc.contains("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
    );

    let debug_policy = format!("{manifest:?}");
    assert!(
        !debug_policy.contains("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
    );
    assert!(debug_policy.contains("REDACTED"));
}

// secret-redaction-zeroize AC-2: Sensible Puffer in INI, CLI und Crypto sind mit Zeroizing/Secret-Typen gekapselt.
#[test]
fn test_secret_buffers_are_zeroizing_wrapped() {
    let doc = IniDocument::parse(sample_ini()).expect("valid INI");
    for entries in doc.sections().values() {
        for value in entries.values() {
            let _: &Zeroizing<String> = value;
        }
    }

    let key_hex = "ef".repeat(32);
    let key_material = KeyMaterial::from_raw_str(&key_hex).expect("valid raw key");
    let debug_key = format!("{key_material:?}");
    assert!(!debug_key.contains(&key_hex));
    assert!(debug_key.contains("REDACTED"));

    let spec = TokenKeySpec::HmacSecret(Zeroizing::new(vec![1, 2, 3]));
    match spec {
        TokenKeySpec::HmacSecret(buf) => {
            let _: Zeroizing<Vec<u8>> = buf;
        }
        TokenKeySpec::Ed25519Seed(_) => panic!("expected HMAC secret variant"),
    }
}

// secret-redaction-zeroize AC-4: CLI-Usage warnt vor Secrets in argv und nennt sicherere Alternativen; READMEs dokumentieren dies.
#[test]
fn test_usage_and_docs_warn_about_argv_secrets() {
    let usage_text = usage();
    assert!(usage_text.contains("SECURITY:"));
    assert!(usage_text.contains("command-line flags"));
    assert!(usage_text.contains("WASM_CONFIG_MASTER_KEY"));
    assert!(usage_text.contains("WASM_CONFIG_PASSPHRASE"));
    assert!(usage_text.contains("WASM_CONFIG_TOKEN"));
    assert!(usage_text.contains("--key-file"));
    assert!(usage_text.contains("stdin"));

    let readme = include_str!("../README.md");
    assert!(readme.contains("Secret Handling"));
    assert!(readme.contains("process listings"));

    let readme_de = include_str!("../README_de.md");
    assert!(readme_de.contains("Umgang mit Geheimnissen"));
    assert!(readme_de.contains("Prozesslisten"));
}
