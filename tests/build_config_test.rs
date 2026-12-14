use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use wasm_config_mgr::crypto::KeyMaterial;

// clippy-wasi-warnings AC-1: Die Lint-Bereinigung nutzt keine pauschalen Allow-Attribute im betroffenen Code.
#[test]
fn test_clippy_fixes_use_no_blanket_allow_suppressions() {
    for (name, source) in [
        ("src/cli/mod.rs", include_str!("../src/cli/mod.rs")),
        ("src/crypto/mod.rs", include_str!("../src/crypto/mod.rs")),
        (
            "src/provider/mod.rs",
            include_str!("../src/provider/mod.rs"),
        ),
    ] {
        assert!(
            !source.contains("#![allow("),
            "{name} must not contain module/crate-level blanket allow attributes"
        );
        assert!(
            !source.contains("allow(unsafe_op_in_unsafe_fn)"),
            "{name} must not suppress unsafe_op_in_unsafe_fn"
        );
        assert!(
            !source.contains("allow(clippy::"),
            "{name} must not suppress clippy lints"
        );
    }
}

// clippy-wasi-warnings AC-2: wit-bindgen ist auf eine Edition-2024-kompatible Version (>= 0.64) aktualisiert.
#[test]
fn test_wit_bindgen_version_is_edition_2024_compatible() {
    let lock = include_str!("../Cargo.lock");
    let marker = "name = \"wit-bindgen\"\nversion = \"";
    let start = lock
        .find(marker)
        .expect("Cargo.lock must contain wit-bindgen")
        + marker.len();
    let end = start + lock[start..].find('"').expect("version must be quoted");
    let version = &lock[start..end];
    let mut parts = version.split('.');
    let major: u32 = parts.next().unwrap().parse().expect("major version");
    let minor: u32 = parts.next().unwrap().parse().expect("minor version");
    assert!(
        (major, minor) >= (0, 64),
        "wit-bindgen {version} must be >= 0.64 for Edition 2024 bindings"
    );
}

// clippy-wasi-warnings AC-3: Das Feature wit-bindgen verdrahtet die optionale Abhängigkeit und der Provider nutzt sie.
#[test]
fn test_wit_bindgen_feature_wiring() {
    let manifest = include_str!("../Cargo.toml");
    assert!(manifest.contains("wit-bindgen = { version = \""));
    assert!(manifest.contains("wit-bindgen = [\"dep:wit-bindgen\"]"));

    let provider = include_str!("../src/provider/mod.rs");
    assert!(provider.contains("#[cfg(feature = \"wit-bindgen\")]"));
    assert!(provider.contains("wit_bindgen::generate!"));
}

// dependency-advisories AC-1: ed25519-dalek 3.0.0 und curve25519-dalek 5.1.0 sind gelockt; die verwundbare 4.x-Version ist entfernt.
#[test]
fn test_dependency_advisories_dalek_upgraded() {
    let manifest = include_str!("../Cargo.toml");
    assert!(manifest.contains("curve25519-dalek = \"5.1.0\""));
    assert!(manifest.contains("ed25519-dalek = { version = \"3.0.0\""));

    let lock = include_str!("../Cargo.lock");
    assert!(lock.contains("name = \"curve25519-dalek\"\nversion = \"5.1.0\""));
    assert!(
        !lock.contains("name = \"curve25519-dalek\"\nversion = \"4."),
        "vulnerable curve25519-dalek 4.x must not remain in Cargo.lock"
    );
}

// dependency-advisories AC-2: serde/serde_core/serde_derive sind auf >= 1.0.230 aktualisiert und nicht mehr yanked.
#[test]
fn test_dependency_advisories_serde_not_yanked() {
    let lock = include_str!("../Cargo.lock");
    for package in ["serde", "serde_core", "serde_derive"] {
        let marker = format!("name = \"{package}\"\nversion = \"");
        let start = lock
            .find(&marker)
            .unwrap_or_else(|| panic!("Cargo.lock must contain {package}"))
            + marker.len();
        let end = start + lock[start..].find('"').expect("version must be quoted");
        let version = &lock[start..end];
        assert_ne!(version, "1.0.229", "{package} must not use yanked 1.0.229");
        assert!(
            version >= "1.0.230",
            "{package} version {version} must be >= 1.0.230"
        );
    }
}

// clippy-wasi-warnings AC-4: Die KeyMaterial-Parser-Refaktorierung behält das Verhalten für Hex, Base64 und 32 Rohbytes bei.
#[test]
fn test_key_material_parsing_unchanged_after_lint_fixes() {
    let hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    assert!(matches!(
        KeyMaterial::from_raw_str(hex),
        Ok(KeyMaterial::RawKey(_))
    ));

    let raw = [7u8; 32];
    assert!(matches!(
        KeyMaterial::from_raw_str(&BASE64.encode(raw)),
        Ok(KeyMaterial::RawKey(_))
    ));

    let raw_ascii = "0123456789abcdef0123456789abcdef";
    assert_eq!(raw_ascii.len(), 32);
    assert!(matches!(
        KeyMaterial::from_raw_str(raw_ascii),
        Ok(KeyMaterial::RawKey(_))
    ));

    assert!(KeyMaterial::from_raw_str("too-short").is_err());
}
