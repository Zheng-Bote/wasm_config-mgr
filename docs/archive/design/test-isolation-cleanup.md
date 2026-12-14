---
feature: test-isolation-cleanup
status: archived
archive-after:
touches:
  - tests/**
  - src/provider/**
  - docs/design/config-provider.md
  - Example/query_db_config.py
  - Cargo.toml
  - Cargo.lock
release: 0.2.0
---

# Tech Spec — Testisolation und Bereinigung (`test-isolation-cleanup`)

Setzt das PRD `docs/prd/test-isolation-cleanup.md` um.

## Architektur

1. **Testisolation:**
   - `tempfile = "3"` als Dev-Dependency.
   - `tests/provider_test.rs` nutzt `tempfile::TempDir` pro Test und gibt Verzeichnis/Container/Tokens zurück; der Test-Env-Once/`set_var`-Mechanismus entfällt.
   - `tests/integration_test.rs::test_ac7...` nutzt `tempfile::tempdir()` statt festem `/tmp/wasm_config_mgr_test_ac7`.
   - `src/provider/mod.rs` bietet `get_sealed_with_key_material`; `src/provider/http.rs` bietet `handle_http_request_with_key_material`. Tests injizieren den Master-Key direkt statt über Prozess-Environment; `get_sealed`/`handle_http_request` bleiben als Env-basierte Einstiege erhalten.
2. **Edge-Case-Tests:** `tests/hygiene_test.rs` prüft malformed HMAC/Ed25519-Sealed-Tokens, CLI-Key-Auflösung (Raw-Key, Key-File, Passphrase, ungültige/fehlende Quellen) und `MissingMasterKey`.
3. **Doku/Cleanup:** `docs/design/config-provider.md` verweist auf `src/provider/http.rs`; `Example/query_db_config.py` enthält keinen toten Code (bereits in #8 bereinigt, per Test abgesichert).

## Sicherheit

- Keine Änderung an Krypto-/Auth-/Policy-Logik; `get_sealed_with_key_material`/`handle_http_request_with_key_material` nutzen denselben Autorisierungs- und Sealing-Pfad.

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | tempfile + Key-Material-Injection statt Env-Mutation | `tests/hygiene_test.rs::test_tests_use_isolated_tempdirs_and_no_env_mutation` |
| AC-2 | Malformed-Token- und CLI-Key-Tests; bestehende Edge-Tests aus #3/#5/#6/#9 | `tests/hygiene_test.rs::test_malformed_sealed_tokens_are_rejected`, `::test_cli_key_resolution_edge_cases` |
| AC-3 | Dead-Code-Bereinigung im Beispielskript verifiziert | `tests/hygiene_test.rs::test_example_script_has_no_unreachable_code` |
| AC-4 | Doku-Verweise korrigiert | `tests/hygiene_test.rs::test_provider_design_doc_references_real_files` |

## Offene Punkte

- Pfad-Traversal-Test für `container_path` bleibt Issue #14 vorbehalten (dortige API-/ADR-Entscheidung erforderlich).
