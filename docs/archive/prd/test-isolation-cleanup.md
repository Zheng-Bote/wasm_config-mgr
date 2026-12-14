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

# PRD — Testisolation und Bereinigung (`test-isolation-cleanup`)

## Problem

Tests nutzten feste Temp-Pfade und eine gemeinsame globale Umgebungsvariable mit `unsafe set_var`. Mehrere sicherheitsrelevante Edge-Cases waren nur unvollständig abgedeckt, `docs/design/config-provider.md` verwies auf ein nicht existierendes `spin/src/lib.rs`, und das Beispielskript enthielt toten Code.

## Ziel

Tests laufen parallel isoliert mit `tempfile`, ohne Prozess-Env-Mutation; die relevanten Edge-Cases sind getestet; Doku-Verweise und Beispielskript sind bereinigt.

## Nutzer

- **Entwickler / CI:** Deterministische, parallel ausführbare Tests und korrekte Doku.

## Nicht-Ziele

- Pfad-Traversal-Absicherung für `container_path` (Issue #14 benötigt ADR-/API-Entscheidung; Test dazu folgt dort).

## Akzeptanzkriterien

- **AC-1** Tests verwenden isolierte `tempfile`-Verzeichnisse und keine geteilte globale Env-Mutation (`set_var`/`Once`).
- **AC-2** Edge-Case-Tests für malformed sealed Tokens und CLI-Key-Auflösung ergänzt; bestehende HTTP-JSON-, Low-Order-, Duplikat- und Env-Name-Tests decken die übrigen Fälle ab.
- **AC-3** `Example/query_db_config.py` enthält keinen toten Code nach `return 0`.
- **AC-4** `docs/design/config-provider.md` verweist auf die realen Handler-Dateien (`src/provider/http.rs`).
