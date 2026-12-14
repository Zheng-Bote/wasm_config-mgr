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

# PRD — Serverseitig konfigurierter Container-Pfad (`container-path-hardening`)

## Problem

Der HTTP-Client bestimmte `container_path` frei im Request-Body; `ConfigProvider::get_sealed` las genau diesen Pfad vom Host-Dateisystem. Jeder Client mit gültigem Token konnte dadurch beliebige lesbare Container-Dateien ansprechen (Pfad-Traversal, Enumeration, Fehler-Oracle über Dateipfade).

## Ziel

`container_path` wird aus dem HTTP-Request- und WIT-Vertrag entfernt. Der Container-Pfad wird serverseitig über `WASM_CONFIG_CONTAINER_PATH` (Default `Example/db_config.wcfg`) konfiguriert; Requests mit `container_path` werden abgelehnt und Dateifehler preisen keine internen Pfade preis.

## Nutzer

- **Betreiber:** Pinnt den erlaubten Container serverseitig und vermeidet beliebiges Datei-Lesen.
- **HTTP-/WIT-Clients:** Eindeutiger Vertrag ohne clientseitige Pfadangabe.

## Nicht-Ziele

- Clientseitige Allowlist oder relative Pfade im Request (Entscheidung: vollständig entfernen).
- Änderung der Krypto-, Auth- oder Policy-Logik.
- ADR-Update durch den Agenten (`docs/adr/0003-wit-component-and-spin-http-provider.md` ist schreibgeschützt und wird vom Architekten/Menschen aktualisiert).

## Akzeptanzkriterien

- **AC-1** Ein HTTP-Request mit `container_path` (inkl. `..`, absoluten Pfaden und anderen Dateien) wird mit HTTP 400 abgelehnt; der Server nutzt ausschließlich den konfigurierten Pfad (`WASM_CONFIG_CONTAINER_PATH` oder Default `Example/db_config.wcfg`).
- **AC-2** Tests decken Pfad-Traversal, nicht vorhandene Datei und fehlende Pfadberechtigung ab; Fehlerantworten enthalten keine internen Pfade oder Existenzinformationen.
- **AC-3** `docs/design/config-provider.md`, READMEs und Beispiele sind an den neuen Pfad-Vertrag angepasst; ADR-Update wird durch Architekt/Mensch nachgezogen.
- **AC-4** WIT-Signatur und HTTP-Parser erlauben keine clientseitige Pfadangabe; `cargo test`, Clippy und SDD-Gates laufen grün.
