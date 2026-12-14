---
feature: spin-package-secrets
status: archived
archive-after:
touches:
  - spin/**
  - Example/**
  - tests/**
  - README.md
  - README_de.md
release: 0.2.0
---

# Tech Spec — Spin-Paket ohne Klartext-Geheimnisse (`spin-package-secrets`)

Setzt das PRD `docs/prd/spin-package-secrets.md` um.

## Architektur

1. **Spin-Manifest (`spin/spin.toml`):**
   - Entfernt `environment = { WASM_CONFIG_MASTER_KEY = ... }`; der Master-Key wird per `spin up --file spin/spin.toml --env WASM_CONFIG_MASTER_KEY="$WASM_CONFIG_MASTER_KEY"` injiziert.
   - Mountet nur `../Example/db_config.wcfg` nach `Example/db_config.wcfg`; kein Einbinden des gesamten `Example/`-Verzeichnisses oder der Klartext-INI.
   - Korrigiert `source` relativ zum Manifest (`../target/wasm32-wasip2/release/wasm_config_provider_spin.wasm`) und setzt `workdir = ".."` für den Build aus dem Repo-Root.
2. **Beispielvorlage (`Example/db_config.ini`):**
   - Versionierte, als NON-PRODUCTION gekennzeichnete Vorlage mit `__...__`-Platzhaltern für Client-HMAC-Secrets, DB-Passwort und Admin-Token.
3. **Beispielskript (`Example/query_db_config.py`):**
   - Liest `WASM_CONFIG_MASTER_KEY`, `CLIENT_HMAC_SECRET`, `REPORTING_WORKER_HMAC_SECRET` aus der Umgebung oder generiert ephemere Zufallswerte (`secrets.token_hex(32)`).
   - Rendert die Vorlage mit Zufalls-DB-Passwort/Admin-Token in eine temporäre INI, verschlüsselt sie nach `Example/db_config.wcfg` und löscht die temporäre Datei danach.
4. **Dokumentation:** `README.md`, `README_de.md`, `Example/README*.md`, `Example/SPIN_HTTP_EXAMPLE*.md` beschreiben Secret-Generierung/-Injektion und entfernen feste Demo-Secrets.

## Sicherheit

- Kein Klartext-Secret und kein fester Schlüssel im Spin-Manifest oder in versionierten Beispiel-/Doku-Dateien.
- Der verschlüsselte Container bleibt das einzige eingebundene Artefakt; der Master-Key bleibt außerhalb des Pakets und wird zur Laufzeit injiziert.

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | `spin/spin.toml` ohne `environment`/Schlüssel | `tests/spin_packaging_test.rs::test_spin_manifest_has_no_hardcoded_secrets` |
| AC-2 | nur `../Example/db_config.wcfg` gemountet; Platzhalter-Template | `tests/spin_packaging_test.rs::test_spin_package_excludes_plaintext_config_and_template_has_placeholders` |
| AC-3 | relative Pfade, `workdir = ".."`, `--env`-Dokumentation | `tests/spin_packaging_test.rs::test_spin_manifest_paths_and_runtime_injection` |
| AC-4 | Doku-/Skript-Anpassung ohne feste Secrets | `tests/spin_packaging_test.rs::test_spin_docs_and_examples_updated` |

## Offene Punkte

- `spin build`/`spin up` selbst kann in der Agent-Umgebung nicht ausgeführt werden (Spin-CLI nicht verfügbar); der WASI-Build der Komponente wird per `cargo build/check` verifiziert.
