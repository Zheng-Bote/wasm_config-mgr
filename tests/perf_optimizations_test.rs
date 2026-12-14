use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use wasm_config_mgr::{
    auth::generate_hmac_token,
    crypto::{
        CONTAINER_VERSION, CryptoError, HEADER_LEN, KDF_ARGON2ID, KeyMaterial, decrypt_ini,
        encrypt_ini,
    },
    ini::IniDocument,
    provider::ConfigProvider,
};

// perf-optimizations AC-1: Inline-Comment-Erkennung ist linear (Single-Pass) und behandelt auch sehr lange Zeilen korrekt.
#[test]
fn test_parse_value_inline_comment_scan_is_single_pass_on_long_lines() {
    let long_value = "a".repeat(100_000);
    let input = format!(
        "[section]\n\
         key = {long_value} \t# trailing comment\n\
         hash_value = ab#cd\n\
         semi_value = a;b\n\
         spaced = value ; comment\n\
         tabbed = value\t# comment\n"
    );
    let doc = IniDocument::parse(&input).expect("long INI line should parse");
    assert_eq!(doc.get("section", "key"), Some(long_value.as_str()));
    assert_eq!(doc.get("section", "hash_value"), Some("ab#cd"));
    assert_eq!(doc.get("section", "semi_value"), Some("a;b"));
    assert_eq!(doc.get("section", "spaced"), Some("value"));
    assert_eq!(doc.get("section", "tabbed"), Some("value"));
}

// perf-optimizations AC-2: Provider cached nicht; Container-Rotation wirkt sofort ohne Klartext-/Key-Retention.
#[test]
fn test_provider_does_not_cache_containers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wcfg_path = dir.path().join("rotation.wcfg");
    let secret_hex = "4f8b2c19a7d3e605112233445566778899aabbccddeeff00123456789abcdef0";
    let master_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let token = generate_hmac_token(
        "test_app",
        "database",
        "password",
        &hex::decode(secret_hex).unwrap(),
    );
    let key = KeyMaterial::from_raw_str(master_hex).unwrap();

    let render_container = |password: &str| {
        format!(
            "[__policy__]\nclient.test_app.hmac_secret = {secret_hex}\nclient.test_app.allow = database.*\n\n[database]\npassword = \"{password}\"\n"
        )
    };

    std::fs::write(
        &wcfg_path,
        encrypt_ini(&render_container("first-value"), &key).unwrap(),
    )
    .unwrap();
    let sealed_first = ConfigProvider::get_sealed_with_key_material(
        &wcfg_path.to_string_lossy(),
        "database",
        "password",
        &token,
        "DB_PASS",
        &key,
    )
    .expect("first read succeeds");
    assert_eq!(
        ConfigProvider::unseal_hmac(
            &sealed_first,
            "test_app",
            "database",
            "password",
            "DB_PASS",
            secret_hex,
        )
        .unwrap()
        .as_str(),
        "first-value"
    );

    std::fs::write(
        &wcfg_path,
        encrypt_ini(&render_container("rotated-value"), &key).unwrap(),
    )
    .unwrap();
    let sealed_second = ConfigProvider::get_sealed_with_key_material(
        &wcfg_path.to_string_lossy(),
        "database",
        "password",
        &token,
        "DB_PASS",
        &key,
    )
    .expect("second read succeeds");
    assert_eq!(
        ConfigProvider::unseal_hmac(
            &sealed_second,
            "test_app",
            "database",
            "password",
            "DB_PASS",
            secret_hex,
        )
        .unwrap()
        .as_str(),
        "rotated-value"
    );
}

// perf-optimizations AC-3: Release-Profil setzt LTO, codegen-units=1 und strip; Größenänderung ist dokumentiert.
#[test]
fn test_release_profile_is_optimized_and_documented() {
    let manifest = include_str!("../Cargo.toml");
    let profile = manifest
        .split("[profile.release]")
        .nth(1)
        .expect("Cargo.toml must define [profile.release]");
    assert!(profile.contains("lto = true"));
    assert!(profile.contains("codegen-units = 1"));
    assert!(profile.contains("strip = true"));

    let design = include_str!("../docs/archive/design/perf-optimizations.md");
    assert!(design.contains("455637"));
    assert!(design.contains("387296"));
    assert!(design.contains("438934"));
    assert!(design.contains("357818"));
}

// perf-optimizations AC-4: KDF-Profil v1 bleibt für bestehende WCFG-v1-Container kompatibel; unbekannte KDF-IDs werden abgelehnt.
#[test]
fn test_kdf_parameters_are_versioned_and_v1_containers_remain_readable() {
    let passphrase = "legacy-compat-pass";
    let key_material = KeyMaterial::from_passphrase(passphrase).unwrap();
    let salt = [0x11u8; 16];
    let nonce = [0x22u8; 12];
    let plaintext = "[database]\nhost = legacy.example\n";

    let params = Params::new(19 * 1024, 2, 1, Some(32)).unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, &mut derived)
        .unwrap();

    let mut header = Vec::new();
    header.extend_from_slice(b"WCFG");
    header.push(CONTAINER_VERSION);
    header.push(KDF_ARGON2ID);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    assert_eq!(header.len(), HEADER_LEN);

    let cipher = Aes256Gcm::new_from_slice(&derived).unwrap();
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &header,
            },
        )
        .unwrap();
    let legacy_container = [header, ciphertext].concat();

    let decrypted = decrypt_ini(&legacy_container, &key_material)
        .expect("existing v1 container with KDF 0x01 must remain readable");
    assert_eq!(decrypted.as_str(), plaintext);

    let fresh = encrypt_ini(plaintext, &key_material).unwrap();
    assert_eq!(fresh[4], CONTAINER_VERSION);
    assert_eq!(fresh[5], KDF_ARGON2ID);

    let mut unknown_kdf = fresh.clone();
    unknown_kdf[5] = 0x7f;
    assert!(matches!(
        decrypt_ini(&unknown_kdf, &key_material),
        Err(CryptoError::UnsupportedKdf(0x7f))
    ));
}
