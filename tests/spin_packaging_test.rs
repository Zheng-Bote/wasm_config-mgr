const SPIN_MANIFEST: &str = include_str!("../spin/spin.toml");
const DB_TEMPLATE: &str = include_str!("../Example/db_config.ini");

fn contains_long_hex(value: &str, min_len: usize) -> bool {
    let mut run = 0usize;
    for ch in value.chars() {
        if ch.is_ascii_hexdigit() {
            run += 1;
            if run >= min_len {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

// spin-package-secrets AC-1: spin/spin.toml enthält keine festen Master-Key-/Client-Secret-Werte.
#[test]
fn test_spin_manifest_has_no_hardcoded_secrets() {
    assert!(
        !SPIN_MANIFEST.contains("environment ="),
        "manifest must not embed a static environment with secrets"
    );
    assert!(
        !SPIN_MANIFEST.contains("WASM_CONFIG_MASTER_KEY ="),
        "manifest must inject the master key at runtime"
    );
    assert!(
        !contains_long_hex(SPIN_MANIFEST, 64),
        "manifest must not contain a hardcoded 64-hex key"
    );
}

// spin-package-secrets AC-2: Das Spin-Paket bindet nur den verschlüsselten Container ein; die Beispiel-INI enthält nur Platzhalter.
#[test]
fn test_spin_package_excludes_plaintext_config_and_template_has_placeholders() {
    assert!(
        !SPIN_MANIFEST.contains("db_config.ini"),
        "plaintext INI must never be bundled into the Spin package"
    );
    assert!(
        !SPIN_MANIFEST.contains("source = \"Example/\""),
        "the whole Example directory must not be bundled"
    );
    assert!(
        SPIN_MANIFEST.contains("source = \"../Example/db_config.wcfg\""),
        "only the encrypted container should be mounted"
    );

    assert!(DB_TEMPLATE.contains("__PYTHON_DB_APP_HMAC_SECRET__"));
    assert!(DB_TEMPLATE.contains("__REPORTING_WORKER_HMAC_SECRET__"));
    assert!(DB_TEMPLATE.contains("__DATABASE_PASSWORD__"));
    assert!(DB_TEMPLATE.contains("__ADMIN_ROOT_API_TOKEN__"));
    assert!(
        !contains_long_hex(DB_TEMPLATE, 64),
        "template must not contain hardcoded 64-hex secrets"
    );
    for line in DB_TEMPLATE
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("client.") && line.contains(".hmac_secret"))
    {
        assert!(
            line.contains("= __"),
            "hmac_secret must be a placeholder: {line}"
        );
    }
}

// spin-package-secrets AC-3: Manifest-Pfade sind relativ zum Manifest-Verzeichnis; Key-/Container-Injektion ist dokumentiert.
#[test]
fn test_spin_manifest_paths_and_runtime_injection() {
    assert!(
        SPIN_MANIFEST.contains(
            "source = \"../target/wasm32-wasip2/release/wasm_config_provider_spin.wasm\""
        )
    );
    assert!(SPIN_MANIFEST.contains("destination = \"Example/db_config.wcfg\""));
    assert!(SPIN_MANIFEST.contains("workdir = \"..\""));
    assert!(SPIN_MANIFEST.contains(
        "command = \"cargo build --bin wasm_config_provider_spin --target wasm32-wasip2 --release\""
    ));
    assert!(SPIN_MANIFEST.contains("spin up --file spin/spin.toml --env WASM_CONFIG_MASTER_KEY"));
}

// spin-package-secrets AC-4: Beispiele und READMEs dokumentieren die Runtime-Injektion und enthalten keine festen Secrets.
#[test]
fn test_spin_docs_and_examples_updated() {
    for doc in [
        include_str!("../README.md"),
        include_str!("../README_de.md"),
        include_str!("../Example/SPIN_HTTP_EXAMPLE.md"),
        include_str!("../Example/SPIN_HTTP_EXAMPLE_de.md"),
    ] {
        assert!(doc.contains("--env WASM_CONFIG_MASTER_KEY"));
        assert!(doc.contains("Example/db_config.wcfg"));
        assert!(!doc.contains("CLIENT_SECRET = bytes.fromhex(\""));
    }

    for example_readme in [
        include_str!("../Example/README.md"),
        include_str!("../Example/README_de.md"),
    ] {
        assert!(example_readme.contains("__PYTHON_DB_APP_HMAC_SECRET__"));
        assert!(example_readme.contains("WASM_CONFIG_MASTER_KEY"));
    }

    let script = include_str!("../Example/query_db_config.py");
    assert!(script.contains("os.environ.get(\"WASM_CONFIG_MASTER_KEY\")"));
    assert!(script.contains("os.environ.get(\"CLIENT_HMAC_SECRET\")"));
    assert!(script.contains("secrets.token_hex(32)"));
    assert!(script.contains("render_runtime_ini"));
    assert!(!script.contains("MASTER_KEY_HEX = \""));
    assert!(!script.contains("CLIENT_HMAC_SECRET_HEX = \""));
}
