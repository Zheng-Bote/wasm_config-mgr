use tempfile::TempDir;
use wasm_config_mgr::{
    auth::{AuthError, generate_hmac_token},
    cli::CliError,
    crypto::{KeyMaterial, encrypt_ini},
    provider::{
        ConfigProvider, DEFAULT_CONTAINER_PATH, ProviderError,
        http::{
            HttpResponse, MAX_REQUEST_BODY_BYTES, handle_http_request_with_key_material,
            parse_get_request_json,
        },
        resolve_container_path,
    },
};

fn assert_error_json(response: &HttpResponse, expected_status: u16) {
    assert_eq!(response.status, expected_status);
    assert_eq!(
        response
            .headers
            .first()
            .map(|(k, v)| (k.as_str(), v.as_str())),
        Some(("Content-Type", "application/json"))
    );
    let json: serde_json::Value =
        serde_json::from_str(&response.body).expect("error response must be valid JSON");
    assert_eq!(json["status"], "error");
    assert_eq!(json["code"], expected_status);
    assert!(json["message"].is_string());
}

fn setup_test_container() -> (TempDir, std::path::PathBuf, String, String) {
    let dir = tempfile::tempdir().expect("create isolated temp dir");
    let tmp_dir = dir.path();
    let ini_path = tmp_dir.join("test.ini");
    let wcfg_path = tmp_dir.join("test.wcfg");

    let client_secret_hex = "4f8b2c19a7d3e605112233445566778899aabbccddeeff00123456789abcdef0";
    let master_key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let ini_content = format!(
        r#"
[__policy__]
client.test_app.hmac_secret = {client_secret_hex}
client.test_app.allow = database.*

[database]
password = "super_secure_provider_password_123"
api-key = "api-key-value"
"#
    );

    std::fs::write(&ini_path, ini_content).unwrap();
    let key = KeyMaterial::from_raw_str(master_key_hex).unwrap();
    let encrypted = encrypt_ini(&std::fs::read_to_string(&ini_path).unwrap(), &key).unwrap();
    std::fs::write(&wcfg_path, encrypted).unwrap();

    (
        dir,
        wcfg_path,
        client_secret_hex.to_string(),
        master_key_hex.to_string(),
    )
}

// config-provider AC-1: Das WIT-Interface wasm-config:provider/reader@0.1.0 wird definiert und exportiert Funktionen get-sealed und unseal.
#[test]
fn test_provider_ac1_wit_interface_binding() {
    let (_dir, wcfg_path, secret_hex, master_hex) = setup_test_container();
    let key = KeyMaterial::from_raw_str(&master_hex).unwrap();
    let secret_bytes = hex::decode(&secret_hex).unwrap();
    let token = generate_hmac_token("test_app", "database", "password", &secret_bytes);

    let sealed_res = ConfigProvider::get_sealed_with_key_material(
        &wcfg_path.to_string_lossy(),
        "database",
        "password",
        &token,
        "DB_PASS",
        &key,
    );
    assert!(sealed_res.is_ok());
    let sealed_val = sealed_res.unwrap();
    assert!(sealed_val.starts_with("wcfg-sealed:v1:hmac:"));

    let unsealed_res = ConfigProvider::unseal_hmac(
        &sealed_val,
        "test_app",
        "database",
        "password",
        "DB_PASS",
        &secret_hex,
    );
    assert_eq!(
        unsealed_res.unwrap().as_str(),
        "super_secure_provider_password_123"
    );
}

// config-provider AC-2: Die WIT-Funktion get-sealed validiert den Zugriff gegen Token und Policy und gibt den Wert Ende-zu-Ende versiegelt zurück; unautorisierte Zugriffe liefern einen Fehler.
#[test]
fn test_provider_ac2_get_sealed_and_unseal() {
    let (_dir, wcfg_path, secret_hex, master_hex) = setup_test_container();
    let key = KeyMaterial::from_raw_str(&master_hex).unwrap();
    let secret_bytes = hex::decode(&secret_hex).unwrap();

    // 1. Invalid signature token -> error
    let invalid_token =
        generate_hmac_token("test_app", "database", "password", b"wrong_secret_123");
    let err_sig = ConfigProvider::get_sealed_with_key_material(
        &wcfg_path.to_string_lossy(),
        "database",
        "password",
        &invalid_token,
        "DB_PASS",
        &key,
    );
    assert!(matches!(
        err_sig,
        Err(ProviderError::Query(CliError::Auth(
            AuthError::InvalidSignature(_)
        )))
    ));

    // 2. Disallowed key -> error
    let forbidden_token = generate_hmac_token("test_app", "admin", "secret", &secret_bytes);
    let err_perm = ConfigProvider::get_sealed_with_key_material(
        &wcfg_path.to_string_lossy(),
        "admin",
        "secret",
        &forbidden_token,
        "ADMIN_PASS",
        &key,
    );
    assert!(matches!(
        err_perm,
        Err(ProviderError::Query(CliError::Auth(
            AuthError::AccessDenied { .. }
        )))
    ));
}

// config-provider AC-3: Der Spin-HTTP-Endpunkt verarbeitet POST /v1/config/get mit Authorization: Bearer <token> und JSON-Body und antwortet mit HTTP 200 und JSON.
#[test]
fn test_provider_ac3_http_success_response() {
    let (_dir, wcfg_path, secret_hex, master_hex) = setup_test_container();
    let key = KeyMaterial::from_raw_str(&master_hex).unwrap();
    let secret_bytes = hex::decode(&secret_hex).unwrap();
    let token = generate_hmac_token("test_app", "database", "password", &secret_bytes);

    let headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];
    let body = r#"{"section":"database","key":"password","env_name":"DB_PASS"}"#;

    let response = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &headers,
        body,
        &wcfg_path.to_string_lossy(),
        &key,
    );
    assert_eq!(response.status, 200);
    let json: serde_json::Value =
        serde_json::from_str(&response.body).expect("success response must be valid JSON");
    assert_eq!(json["status"], "ok");
    assert_eq!(json["env_name"], "DB_PASS");
    assert!(
        json["sealed_value"]
            .as_str()
            .unwrap()
            .starts_with("wcfg-sealed:v1:hmac:")
    );
    assert!(!response.body.contains("super_secure_provider_password_123"));
}

// config-provider AC-4: Der Spin-HTTP-Endpunkt lehnt ungültige Tokens oder unautorisierte Schlüssel mit HTTP 401/403 und einer JSON-Fehlermeldung ohne Klartext-Leaks ab.
#[test]
fn test_provider_ac4_http_unauthorized_rejection() {
    let (_dir, wcfg_path, _secret_hex, master_hex) = setup_test_container();
    let key = KeyMaterial::from_raw_str(&master_hex).unwrap();

    // 1. Missing Authorization header -> HTTP 401
    let body = r#"{"section":"database","key":"password","env_name":"DB_PASS"}"#;
    let container_path = wcfg_path.to_string_lossy();
    let resp_no_auth = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &[],
        body,
        &container_path,
        &key,
    );
    assert_eq!(resp_no_auth.status, 401);
    assert!(resp_no_auth.body.contains("Missing Authorization header"));

    // 2. Invalid Token -> HTTP 401
    let bad_headers = vec![(
        "Authorization".to_string(),
        "Bearer invalid_token".to_string(),
    )];
    let resp_bad_token = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &bad_headers,
        body,
        &container_path,
        &key,
    );
    assert_eq!(resp_bad_token.status, 401);
    assert!(resp_bad_token.body.contains(r#""status":"error""#));

    // 3. Invalid HTTP Method -> HTTP 405
    let resp_method = handle_http_request_with_key_material(
        "GET",
        "/v1/config/get",
        &bad_headers,
        body,
        &container_path,
        &key,
    );
    assert_eq!(resp_method.status, 405);
}

// http-handler-robustness AC-1: JSON-Requests mit Escapes, Kommas und Doppelpunkten werden korrekt geparst; ungültige Requests liefern Fehler.
#[test]
fn test_provider_http_parse_json_with_escapes_and_invalid_payloads() {
    let req = parse_get_request_json(
        r#"{"section":"db:main","key":"pass,word","env_name":"DB:,\"PASS"}"#,
    )
    .expect("valid JSON with escapes, commas and colons should parse");
    assert_eq!(req.section, "db:main");
    assert_eq!(req.key, "pass,word");
    assert_eq!(req.env_name, "DB:,\"PASS");

    assert!(parse_get_request_json("{not json").is_err());
    assert!(parse_get_request_json("[]").is_err());
    assert!(
        parse_get_request_json(r#"{"section":"database"}"#)
            .expect_err("missing key must fail")
            .contains("key")
    );
    assert!(parse_get_request_json(r#"{"section":123,"key":"x"}"#).is_err());
    assert!(
        parse_get_request_json(r#"{"section":"database","key":"password","env_name":42}"#).is_err()
    );
    assert!(
        parse_get_request_json(
            r#"{"container_path":"../../etc/passwd","section":"database","key":"password"}"#
        )
        .expect_err("request-supplied container_path must be rejected")
        .contains("container_path")
    );
}

// http-handler-robustness AC-4: Fehlendes env_name wird über derive_env_name aus section und key gebildet.
#[test]
fn test_provider_http_default_env_name_uses_derive_env_name() {
    let (_dir, wcfg_path, secret_hex, master_hex) = setup_test_container();
    let key = KeyMaterial::from_raw_str(&master_hex).unwrap();
    let secret_bytes = hex::decode(&secret_hex).unwrap();
    let token = generate_hmac_token("test_app", "database", "api-key", &secret_bytes);
    let headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];
    let body = r#"{"section":"database","key":"api-key"}"#;

    let response = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &headers,
        body,
        &wcfg_path.to_string_lossy(),
        &key,
    );
    assert_eq!(response.status, 200);
    let json: serde_json::Value =
        serde_json::from_str(&response.body).expect("valid JSON response");
    assert_eq!(json["env_name"], "DATABASE_API_KEY");
    assert!(
        json["sealed_value"]
            .as_str()
            .unwrap()
            .starts_with("wcfg-sealed:v1:hmac:")
    );
}

// http-handler-robustness AC-3: Typisierte Fehler werden auf HTTP 401/403/404/400/500 abgebildet.
#[test]
fn test_provider_http_status_mapping_typed_errors() {
    let (_dir, wcfg_path, secret_hex, master_hex) = setup_test_container();
    let key = KeyMaterial::from_raw_str(&master_hex).unwrap();
    let secret_bytes = hex::decode(&secret_hex).unwrap();
    let container_path = wcfg_path.to_string_lossy().to_string();
    let body = |section: &str, key: &str, env: &str| {
        format!(r#"{{"section":"{section}","key":"{key}","env_name":"{env}"}}"#)
    };
    let auth = |client: &str, section: &str, key: &str| {
        vec![(
            "Authorization".to_string(),
            format!(
                "Bearer {}",
                generate_hmac_token(client, section, key, &secret_bytes)
            ),
        )]
    };

    // Unknown client -> 401
    let resp = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &auth("ghost_app", "database", "password"),
        &body("database", "password", "DB_PASS"),
        &container_path,
        &key,
    );
    assert_error_json(&resp, 401);

    // Disallowed key -> 403
    let resp = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &auth("test_app", "admin", "secret"),
        &body("admin", "secret", "ADMIN_PASS"),
        &container_path,
        &key,
    );
    assert_error_json(&resp, 403);

    // Entry not found -> 404
    let resp = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &auth("test_app", "database", "missing"),
        &body("database", "missing", "MISSING_VALUE"),
        &container_path,
        &key,
    );
    assert_error_json(&resp, 404);

    // Invalid JSON request -> 400
    let resp = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &auth("test_app", "database", "password"),
        "{",
        &container_path,
        &key,
    );
    assert_error_json(&resp, 400);

    // Internal provider error (missing configured container file) -> 500 without path leak
    let missing_path = "/nonexistent/wasm_config_mgr_missing.wcfg";
    let resp = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &auth("test_app", "database", "password"),
        &body("database", "password", "DB_PASS"),
        missing_path,
        &key,
    );
    assert_error_json(&resp, 500);
    assert!(!resp.body.contains("nonexistent"));
    assert!(!resp.body.contains("wasm_config_mgr_missing"));
}

// http-handler-robustness AC-2: Fehlerantworten escapen Anführungszeichen, Backslashes und Steuerzeichen als gültiges JSON.
#[test]
fn test_provider_http_error_json_escapes_special_characters() {
    let message = "quoted \" text \\ newline\n tab\t control\u{0001}";
    let response = HttpResponse::error_json(500, message);
    let json: serde_json::Value =
        serde_json::from_str(&response.body).expect("escaped error response must be valid JSON");
    assert_eq!(json["status"], "error");
    assert_eq!(json["code"], 500);
    assert_eq!(json["message"], message);
}

// http-handler-robustness AC-5: Überschreitet der Request-Body das Größenlimit, antwortet der Handler mit HTTP 413.
#[test]
fn test_provider_http_request_body_size_limit() {
    let oversized = format!(
        r#"{{"section":"database","key":"password","padding":"{}"}}"#,
        "a".repeat(MAX_REQUEST_BODY_BYTES)
    );
    assert!(oversized.len() > MAX_REQUEST_BODY_BYTES);
    let key = KeyMaterial::from_raw_str(&"ab".repeat(32)).unwrap();

    let response = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &[],
        &oversized,
        "unused.wcfg",
        &key,
    );
    assert_error_json(&response, 413);
}

// secret-redaction-zeroize AC-3: ConfigProvider::unseal_hmac liefert Zeroizing und leakt secret_hex nicht in Fehlern.
#[test]
fn test_provider_unseal_hmac_zeroizes_result_and_secret() {
    let (_dir, wcfg_path, secret_hex, master_hex) = setup_test_container();
    let key = KeyMaterial::from_raw_str(&master_hex).unwrap();
    let secret_bytes = hex::decode(&secret_hex).unwrap();
    let token = generate_hmac_token("test_app", "database", "password", &secret_bytes);

    let sealed = ConfigProvider::get_sealed_with_key_material(
        &wcfg_path.to_string_lossy(),
        "database",
        "password",
        &token,
        "DB_PASS",
        &key,
    )
    .expect("sealed value retrieval succeeds");

    let unsealed: zeroize::Zeroizing<String> = ConfigProvider::unseal_hmac(
        &sealed,
        "test_app",
        "database",
        "password",
        "DB_PASS",
        &secret_hex,
    )
    .expect("unseal succeeds");
    assert_eq!(unsealed.as_str(), "super_secure_provider_password_123");

    let bad_secret = "zz_secret_value_not_hex_123";
    let err = ConfigProvider::unseal_hmac(
        &sealed, "test_app", "database", "password", "DB_PASS", bad_secret,
    )
    .expect_err("invalid secret hex must fail");
    assert!(matches!(err, ProviderError::InvalidSecretHex(_)));
    assert!(!err.to_string().contains(bad_secret));
}

// container-path-hardening AC-1: container_path im Request wird abgelehnt; der Server nutzt den konfigurierten Pfad (Default/Override).
#[test]
fn test_provider_http_container_path_is_server_configured() {
    assert_eq!(resolve_container_path(None), DEFAULT_CONTAINER_PATH);
    assert_eq!(resolve_container_path(Some("")), DEFAULT_CONTAINER_PATH);
    assert_eq!(resolve_container_path(Some("   ")), DEFAULT_CONTAINER_PATH);
    assert_eq!(
        resolve_container_path(Some(" custom/path.wcfg ")),
        "custom/path.wcfg"
    );

    let (_dir, wcfg_path, secret_hex, master_hex) = setup_test_container();
    let key = KeyMaterial::from_raw_str(&master_hex).unwrap();
    let secret_bytes = hex::decode(&secret_hex).unwrap();
    let token = generate_hmac_token("test_app", "database", "password", &secret_bytes);
    let headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];
    let container_path = wcfg_path.to_string_lossy();

    let malicious_body = r#"{"container_path":"../../etc/passwd","section":"database","key":"password","env_name":"DB_PASS"}"#;
    let response = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &headers,
        malicious_body,
        &container_path,
        &key,
    );
    assert_error_json(&response, 400);
    assert!(!response.body.contains("/etc/passwd"));

    let valid_body = r#"{"section":"database","key":"password","env_name":"DB_PASS"}"#;
    let response = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &headers,
        valid_body,
        &container_path,
        &key,
    );
    assert_eq!(response.status, 200);
}

// container-path-hardening AC-2: Traversal-/Dateifehler liefern generische Fehler ohne interne Pfade oder Existenzinfos.
#[test]
fn test_provider_http_file_errors_do_not_leak_paths() {
    let (_dir, wcfg_path, secret_hex, master_hex) = setup_test_container();
    let key = KeyMaterial::from_raw_str(&master_hex).unwrap();
    let secret_bytes = hex::decode(&secret_hex).unwrap();
    let token = generate_hmac_token("test_app", "database", "password", &secret_bytes);
    let headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];
    let body = r#"{"section":"database","key":"password","env_name":"DB_PASS"}"#;

    for bad_path in [
        "../../etc/passwd",
        "/nonexistent/wasm_config_mgr_missing.wcfg",
    ] {
        let response = handle_http_request_with_key_material(
            "POST",
            "/v1/config/get",
            &headers,
            body,
            bad_path,
            &key,
        );
        assert_error_json(&response, 500);
        assert!(!response.body.contains("etc/passwd"));
        assert!(!response.body.contains("nonexistent"));
        assert!(!response.body.contains("wasm_config_mgr_missing"));
    }

    let traversal_body = r#"{"container_path":"../../etc/passwd","section":"database","key":"password","env_name":"DB_PASS"}"#;
    let response = handle_http_request_with_key_material(
        "POST",
        "/v1/config/get",
        &headers,
        traversal_body,
        &wcfg_path.to_string_lossy(),
        &key,
    );
    assert_error_json(&response, 400);
    assert!(!response.body.contains("etc/passwd"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let denied_dir = tempfile::tempdir().expect("tempdir");
        let denied_file = denied_dir.path().join("unreadable-secret.wcfg");
        std::fs::write(&denied_file, b"not-a-container").unwrap();
        std::fs::set_permissions(&denied_file, std::fs::Permissions::from_mode(0o000)).unwrap();

        let result = ConfigProvider::get_sealed_with_key_material(
            &denied_file.to_string_lossy(),
            "database",
            "password",
            &token,
            "DB_PASS",
            &key,
        );
        let _ = std::fs::set_permissions(&denied_file, std::fs::Permissions::from_mode(0o600));
        assert!(matches!(result, Err(ProviderError::ContainerRead)));

        let denied_path = denied_dir.path().join("unreadable.wcfg");
        std::fs::write(&denied_path, b"not-a-container").unwrap();
        std::fs::set_permissions(&denied_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let response = handle_http_request_with_key_material(
            "POST",
            "/v1/config/get",
            &headers,
            body,
            &denied_path.to_string_lossy(),
            &key,
        );
        let _ = std::fs::set_permissions(&denied_path, std::fs::Permissions::from_mode(0o600));
        assert_error_json(&response, 500);
        assert!(!response.body.contains("unreadable"));
    }
}

// container-path-hardening AC-3: Design-Doku, READMEs und Beispiele dokumentieren den serverseitigen Pfad-Vertrag ohne container_path im Request.
#[test]
fn test_container_path_hardening_docs_and_examples_updated() {
    let design = include_str!("../docs/archive/design/config-provider.md");
    assert!(design.contains(
        "get-sealed: func(section: string, key: string, token: string, env-name: string)"
    ));
    assert!(design.contains("WASM_CONFIG_CONTAINER_PATH"));
    assert!(design.contains("\"section\": \"database\""));
    assert!(!design.contains("\"container_path\": \"Example/db_config.wcfg\""));

    for doc in [
        include_str!("../README.md"),
        include_str!("../README_de.md"),
        include_str!("../Example/SPIN_HTTP_EXAMPLE.md"),
        include_str!("../Example/SPIN_HTTP_EXAMPLE_de.md"),
    ] {
        assert!(doc.contains("WASM_CONFIG_CONTAINER_PATH"));
        assert!(!doc.contains("\"container_path\": \"Example/db_config.wcfg\""));
        assert!(!doc.contains("\"container_path\":\"Example/db_config.wcfg\""));
    }
}

// container-path-hardening AC-4: WIT-Signatur und HTTP-Parser erlauben keine clientseitige Pfadangabe.
#[test]
fn test_container_path_hardening_wit_and_http_contract_consistent() {
    let wit = include_str!("../wit/config-provider.wit");
    assert!(wit.contains(
        "get-sealed: func(section: string, key: string, token: string, env-name: string)"
    ));
    assert!(!wit.contains("container-path"));

    let http = include_str!("../src/provider/http.rs");
    assert!(http.contains("field `container_path` is not allowed"));
}

// container-path-hardening AC-1: Konfigurierte Pfade werden nicht durch Request-Daten überschrieben.
#[test]
fn test_container_path_hardening_rejects_all_request_supplied_paths() {
    let (_dir, wcfg_path, secret_hex, master_hex) = setup_test_container();
    let key = KeyMaterial::from_raw_str(&master_hex).unwrap();
    let secret_bytes = hex::decode(&secret_hex).unwrap();
    let token = generate_hmac_token("test_app", "database", "password", &secret_bytes);
    let headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];

    for bad_path in [
        "../../etc/passwd",
        "/etc/passwd",
        "Example/db_config.wcfg",
        "C:\\\\Windows\\\\system.ini",
    ] {
        let body = format!(
            r#"{{"container_path":"{bad_path}","section":"database","key":"password","env_name":"DB_PASS"}}"#
        );
        let response = handle_http_request_with_key_material(
            "POST",
            "/v1/config/get",
            &headers,
            &body,
            &wcfg_path.to_string_lossy(),
            &key,
        );
        assert_error_json(&response, 400);
        assert!(!response.body.contains(bad_path));
    }
}
