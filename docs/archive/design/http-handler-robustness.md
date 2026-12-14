---
feature: http-handler-robustness
status: archived
archive-after:
touches:
  - src/**
  - tests/**
  - Cargo.toml
  - Cargo.lock
  - README.md
  - README_de.md
  - Example/**
release: 0.2.0
---

# Tech Spec — Robuster HTTP-Handler (`http-handler-robustness`)

Setzt das PRD `docs/prd/http-handler-robustness.md` um.

## Architektur

1. **JSON-Parsing/Ausgabe (`src/provider/http.rs`):**
   - `serde_json = "1.0.157"` wird als direkte Abhängigkeit genutzt.
   - `parse_get_request_json` deserialisiert in `serde_json::Value`, prüft Objekttyp, Pflichtfelder (`section`, `key`) und Feldtypen; das optionale Feld `env_name` wird typisiert validiert. `container_path` ist nicht erlaubt und wird abgelehnt (siehe `container-path-hardening`). Unbekannte Felder bleiben ignorierbar.
   - `HttpResponse::error_json` und Erfolgsantworten werden mit `serde_json::json!` serialisiert, sodass alle Sonder- und Steuerzeichen gültig escaped sind.
2. **Typisierte Fehler (`src/provider/mod.rs`):**
   - `ProviderError` ersetzt `Result<String, String>` in `ConfigProvider::get_sealed`/`unseal_hmac`; Varianten für Container-Lese-Fehler, fehlenden/ungültigen Master-Key, `CliError`-Fehler, ungültiges Secret-Hex und Unseal-Fehler.
   - Die WIT-Guest-Implementierung mappt `ProviderError` per `to_string()` auf den WIT-`result<string, string>`-Vertrag.
   - `status_for_provider_error` in `src/provider/http.rs` matcht exhaustiv auf `ProviderError`/`CliError`/`AuthError` statt auf Fehlerstrings.
3. **Default-`env_name`:** Fehlt `env_name`, wird `crate::cli::derive_env_name(section, key)` verwendet.
4. **Body-Limit:** Konstante `MAX_REQUEST_BODY_BYTES = 16 * 1024`; Überschreitung liefert HTTP 413 vor Auth/Parsing.
5. **Content-Type:** Wird in Handler-Doku und README/Beispielen dokumentiert, nicht erzwungen.

## Sicherheit

- Keine Änderung an Krypto-, Auth- oder Policy-Logik; Antwort-Sealing bleibt aktiv.
- Fehlerantworten enthalten keine Klartext-Geheimnisse; JSON-Escaping verhindert Injection in Antwort-Bodies.

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | `parse_get_request_json` mit `serde_json` | `tests/provider_test.rs::test_provider_http_parse_json_with_escapes_and_invalid_payloads` |
| AC-2 | `serde_json::json!` in Erfolgs-/Fehlerantworten | `tests/provider_test.rs::test_provider_http_error_json_escapes_special_characters`, `::test_provider_ac3_http_success_response` |
| AC-3 | `ProviderError` + `status_for_provider_error` | `tests/provider_test.rs::test_provider_http_status_mapping_typed_errors` |
| AC-4 | `derive_env_name` im Parser | `tests/provider_test.rs::test_provider_http_default_env_name_uses_derive_env_name` |
| AC-5 | `MAX_REQUEST_BODY_BYTES`-Check | `tests/provider_test.rs::test_provider_http_request_body_size_limit` |

## Offene Punkte

- Keine.
