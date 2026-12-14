---
feature: spin-http-component
status: archived
archive-after:
touches:
  - src/bin/**
  - spin/**
  - tests/**
  - Cargo.toml
  - Cargo.lock
  - README.md
  - README_de.md
  - Example/**
release: 0.2.0
---

# Tech Spec — Spin-HTTP-Service als echte wasi:http-Component (`spin-http-component`)

Setzt das PRD `docs/prd/spin-http-component.md` um.

## Architektur

1. **Abhängigkeit:** `wasip2 = "2.0.2+wasi-0.2.12"` als target-spezifische Dependency für `cfg(target_arch = "wasm32")`. Keine `spin-sdk`-Abhängigkeit; `wasip2` liefert vorgefertigte Bindings für das `wasi:http/proxy`-World inklusive `wasi:http/incoming-handler@0.2.12` und passt zur WASI-Version des `wasm32-wasip2`-Targets.
2. **Component-Export (`src/bin/wasm_config_provider_spin.rs`):**
   - Implementiert `wasip2::exports::http::incoming_handler::Guest::handle` für `SpinHttpProvider`.
   - `wasip2::http::proxy::export!(SpinHttpProvider)` exportiert `wasi:http/incoming-handler@0.2.12`.
   - Konvertiert `IncomingRequest` (Methode, Pfad inkl. Query, Header, Body) in die Parameter von `handle_http_request` (`src/provider/http.rs`).
   - Body-Lesen ist auf `MAX_REQUEST_BODY_BYTES` begrenzt (Abbruch bei Überschreitung; Handler liefert 413).
   - Schreibt `HttpResponse` per `OutgoingResponse`/`OutgoingBody` zurück (Status, Header, Body, `finish`).
   - Der alte CGI-Wrapper wurde entfernt; native Builds erhalten eine klare Fehlermeldung, dass `wasm32-wasip2` + Spin erforderlich ist.
3. **Spin-Manifest (`spin/spin.toml`):** Trigger `route = "/v1/config/..."`, `component = "config-service"`, Build-Kommando `cargo build --bin wasm_config_provider_spin --target wasm32-wasip2 --release`; Quellpfad relativ zum Manifest (`../target/...`).

## Sicherheit

- Keine Duplizierung von Krypto-, Auth- oder Policy-Logik; `handle_http_request` bleibt einzige Quelle für Response-Sealing und Status-Mapping.
- Body-Limit und JSON-Fehlerbehandlung bleiben aktiv.

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | `wasip2` + `proxy::export!` | `tests/spin_component_test.rs::test_spin_component_exports_wasi_http_incoming_handler` |
| AC-2 | Request-/Response-Mapping auf `handle_http_request` | `tests/spin_component_test.rs::test_spin_component_maps_request_and_response` |
| AC-3 | Wiederverwendung `handle_http_request`, keine Krypto-Duplikate | `tests/spin_component_test.rs::test_spin_component_reuses_core_handler_without_crypto_duplication` |
| AC-4 | CGI-Entfernung, Manifest/Doku, WASM-Build | `tests/spin_component_test.rs::test_spin_component_trigger_and_docs` |

## Verifikation mit Spin

- Mit Spin `4.3.1` verifiziert:
  - `spin build --file spin/spin.toml` baut die Komponente erfolgreich.
  - `spin up --file spin/spin.toml --env WASM_CONFIG_MASTER_KEY=...` startet den HTTP-Trigger unter `/v1/config/...`.
  - `POST /v1/config/get` mit gültigem Bearer-Token liefert `HTTP 200`, `Content-Type: application/json` und eine `wcfg-sealed:v1:hmac:...`-Antwort; die Antwort wurde mit dem Client-Secret erfolgreich entsiegelt.
  - Ohne Authorization-Header antwortet der Dienst mit `HTTP 401` und JSON-Fehlerbody.
- Zusätzlich: `cargo build --target wasm32-wasip2 --release`, `cargo clippy --target wasm32-wasip2 --features wit-bindgen -- -D warnings` sowie Nachweis des Exports `wasi:http/incoming-handler@0.2.12` im erzeugten Wasm-Binary.
