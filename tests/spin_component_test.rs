const SPIN_BIN: &str = include_str!("../src/bin/wasm_config_provider_spin.rs");
const SPIN_MANIFEST: &str = include_str!("../spin/spin.toml");
const CARGO_TOML: &str = include_str!("../Cargo.toml");

// spin-http-component AC-1: Das WASI-Binary exportiert wasi:http/incoming-handler über wasip2.
#[test]
fn test_spin_component_exports_wasi_http_incoming_handler() {
    assert!(CARGO_TOML.contains("wasip2 = \"2.0.2\""));
    assert!(SPIN_BIN.contains("wasip2::exports::http::incoming_handler::Guest"));
    assert!(SPIN_BIN.contains("wasip2::http::proxy::export!(SpinHttpProvider)"));
    assert!(
        SPIN_BIN.contains("fn handle(request: IncomingRequest, response_out: ResponseOutparam)")
    );
}

// spin-http-component AC-2: Incoming-Request wird an handle_http_request weitergereicht und als OutgoingResponse beantwortet.
#[test]
fn test_spin_component_maps_request_and_response() {
    assert!(SPIN_BIN.contains("handle_http_request(&method, &uri, &headers, &body)"));
    assert!(SPIN_BIN.contains("request.method()"));
    assert!(SPIN_BIN.contains("request.path_with_query()"));
    assert!(SPIN_BIN.contains(".headers()"));
    assert!(SPIN_BIN.contains(".entries()"));
    assert!(SPIN_BIN.contains("OutgoingResponse::new(fields)"));
    assert!(SPIN_BIN.contains("set_status_code(response.status)"));
    assert!(SPIN_BIN.contains("OutgoingBody::finish(body, None)"));
}

// spin-http-component AC-3: Die Komponente nutzt die Kernfunktion und duplziert keine Krypto-/Auth-Logik.
#[test]
fn test_spin_component_reuses_core_handler_without_crypto_duplication() {
    assert!(SPIN_BIN.contains("wasm_config_mgr::provider::http::"));
    assert!(SPIN_BIN.contains("handle_http_request"));
    for forbidden in [
        "Aes256Gcm",
        "encrypt_ini",
        "decrypt_ini",
        "generate_hmac_token",
        "generate_ed25519_token",
    ] {
        assert!(
            !SPIN_BIN.contains(forbidden),
            "spin component must not duplicate crypto/auth logic: {forbidden}"
        );
    }
}

// spin-http-component AC-4: CGI-Wrapper entfernt, Spin-Manifest/Trigger und Doku beschreiben die echte Component.
#[test]
fn test_spin_component_trigger_and_docs() {
    for removed in ["REQUEST_METHOD", "PATH_INFO", "HTTP_AUTHORIZATION"] {
        assert!(
            !SPIN_BIN.contains(removed),
            "CGI wrapper must be removed: {removed}"
        );
    }
    assert!(SPIN_MANIFEST.contains("route = \"/v1/config/...\""));
    assert!(SPIN_MANIFEST.contains("component = \"config-service\""));
    assert!(
        SPIN_MANIFEST.contains(
            "cargo build --bin wasm_config_provider_spin --target wasm32-wasip2 --release"
        )
    );

    for doc in [
        include_str!("../README.md"),
        include_str!("../README_de.md"),
        include_str!("../Example/SPIN_HTTP_EXAMPLE.md"),
        include_str!("../Example/SPIN_HTTP_EXAMPLE_de.md"),
    ] {
        assert!(doc.contains("wasip2"));
        assert!(doc.contains("wasi:http/incoming-handler"));
    }
}
