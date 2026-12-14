---
feature: container-path-hardening
status: archived
archive-after:
touches:
  - src/**
  - wit/**
  - tests/**
  - spin/**
  - docs/design/**
  - README.md
  - README_de.md
  - Example/**
release: 0.2.0
---

# Tech Spec — Serverseitig konfigurierter Container-Pfad (`container-path-hardening`)

Setzt das PRD `docs/prd/container-path-hardening.md` um.

## Architektur

1. **Serverseitige Pfadauflösung (`src/provider/mod.rs`):**
   - `CONTAINER_PATH_ENV = "WASM_CONFIG_CONTAINER_PATH"`, `DEFAULT_CONTAINER_PATH = "Example/db_config.wcfg"`.
   - `resolve_container_path(configured)` trimmt den Wert und fällt bei `None`/leer auf den Default zurück; `configured_container_path()` liest die Umgebungsvariable.
   - `ConfigProvider::get_sealed` lädt den Container ausschließlich über den aufgelösten Serverpfad; `get_sealed_with_key_material` bleibt die vertrauenswürdige In-Process-Embedding-API mit explizitem Pfad.
   - `ProviderError::ContainerRead` enthält keine Pfad- oder Fehlerdetails mehr (`Failed to read configured container`).
2. **HTTP-Vertrag (`src/provider/http.rs`):**
   - `ConfigGetRequest` enthält nur `section`, `key`, `env_name`.
   - `parse_get_request_json` lehnt jedes Vorkommen von `container_path` mit einer generischen 400-Meldung ab.
   - `handle_http_request` nutzt `configured_container_path()`; `handle_http_request_with_key_material` nimmt den serverseitigen Pfad als expliziten Parameter (für Tests/Embeddings ohne globale Env-Mutation).
3. **WIT-Vertrag (`wit/config-provider.wit`):**
   - `get-sealed: func(section, key, token, env-name)` ohne `container-path`; die Guest-Implementierung nutzt denselben serverseitigen Pfad.
4. **Dokumentation/Beispiele:** `docs/design/config-provider.md`, `README.md`, `README_de.md`, `Example/SPIN_HTTP_EXAMPLE.md`, `Example/SPIN_HTTP_EXAMPLE_de.md`, `spin/spin.toml` und `docs/design/http-handler-robustness.md` beschreiben den Vertrag.

## Sicherheit

- Request-Daten beeinflussen den gelesenen Dateipfad nicht mehr; Traversal- und Enumeration-Oracle über `container_path` entfallen.
- Fehlerantworten bei Lesefehlern enthalten keine Pfade, Dateinamen oder Existenzinformationen.
- Keine Änderung an Krypto-, Auth- oder Policy-Logik; Antwort-Sealing und Zeroize bleiben aktiv.

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | `container_path` abgelehnt, Serverpfad via Env/Default | `tests/provider_test.rs::test_provider_http_container_path_is_server_configured`, `::test_container_path_hardening_rejects_all_request_supplied_paths` |
| AC-2 | generischer `ContainerRead`, Traversal-/Missing-/Permission-Tests | `tests/provider_test.rs::test_provider_http_file_errors_do_not_leak_paths` |
| AC-3 | Design-Doku, READMEs und Beispiele aktualisiert | `tests/provider_test.rs::test_container_path_hardening_docs_and_examples_updated` |
| AC-4 | WIT-/HTTP-Vertrag konsistent; Gates grün | `tests/provider_test.rs::test_container_path_hardening_wit_and_http_contract_consistent` |

## Offene Punkte

- ADR 0003 (`docs/adr/0003-wit-component-and-spin-http-provider.md`) ist schreibgeschützt und muss vom Architekten/Menschen auf die neue `get-sealed`-Signatur und den entfernten `container_path`-Request-Vertrag aktualisiert werden.
