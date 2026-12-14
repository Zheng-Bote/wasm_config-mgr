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

# PRD — Robuster HTTP-Handler (`http-handler-robustness`)

## Problem

Der HTTP-Provider (`POST /v1/config/get`) parst JSON manuell über `split(',')`/`split(':')`, escaped Antworten unvollständig und leitet HTTP-Statuscodes aus fragilen Substring-Suchen in Fehlermeldungen ab. Das führt zu Fehlparsing bei Escapes/Kommas/Doppelpunkten, ungültigem JSON, JSON-Injection und falschen Statuscodes (z. B. 500 statt 401/404).

## Ziel

Der HTTP-Provider parst Requests mit striktem JSON, gibt alle Antworten als gültiges JSON aus, bildet typisierte Provider-Fehler auf korrekte HTTP-Statuscodes ab, leitet Default-`env_name` über `derive_env_name` ab und begrenzt die Request-Body-Größe.

## Nutzer

- **HTTP-Clients / Microservices:** Verlässliche JSON-Schnittstelle mit klaren Statuscodes.
- **Betreiber:** Schutz vor übergroßen Request-Bodies und irreführenden Fehlerantworten.

## Nicht-Ziele

- Pfad-Traversal-Absicherung für `container_path` (separates Issue #14).
- Spin-HTTP-Component-Umbau (separates Issue #12).
- Erzwingen des `Content-Type`-Headers; JSON wird immer strikt validiert, der Header wird nur dokumentiert.

## Akzeptanzkriterien

- **AC-1** JSON-Requests mit Escapes, Kommas oder Doppelpunkten in String-Werten werden korrekt geparst; ungültiges JSON liefert HTTP 400.
- **AC-2** Alle Fehler- und Erfolgsantworten sind gültiges JSON; Anführungszeichen, Backslashes und Steuerzeichen werden korrekt escaped.
- **AC-3** Typisierte Fehler werden auf HTTP-Statuscodes abgebildet: UnknownClient → 401, AccessDenied → 403, EntryNotFound → 404, ungültige Anfrage → 400, interner Fehler → 500.
- **AC-4** Fehlt `env_name`, wird der Default-Name über `derive_env_name` aus `section` und `key` gebildet (z. B. `api-key` → `DATABASE_API_KEY`).
- **AC-5** Request-Bodies über dem Limit (16 KiB) werden mit HTTP 413 und JSON-Fehlermeldung abgelehnt.
