---
feature: ed25519-sealing-hardening
status: archived
archive-after:
touches:
  - src/auth/**
  - src/crypto/**
  - tests/**
  - README.md
  - README_de.md
release: 0.2.0
---

# PRD — Ed25519-Response-Sealing und kanonische Kontexte härten (`ed25519-sealing-hardening`)

## Problem

Ed25519-Response-Sealing akzeptierte Punkte kleiner Ordnung bzw. die Identität als Client-Pubkey oder ephemeres `R`; die Signaturprüfung nutzte nicht `verify_strict`. Auth-Messages, Seal-AAD und Key-Info wurden per `:`-Konkatenation gebildet, wodurch Tupel mit `:` in Section/Key kollidieren konnten.

## Ziel

Small-Order-/Identity-Punkte werden abgelehnt, Ed25519-Tokenprüfung nutzt `verify_strict`, und kanonische Kontexte sind injektiv kodiert, ohne das bestehende `wcfg-sealed:v1`-Format für normale Identifikatoren zu brechen.

## Nutzer

- **Alle Clients / Betreiber:** Schutz vor Small-Order-Angriffen und Kontextkollisionen bei unverändertem Wire-Format.

## Nicht-Ziele

- Umstellung auf X25519/HPKE (langfristige Folgeentscheidung/ADR durch Architekten).
- Einführung eines neuen `wcfg-sealed:v2`-Formats; v1 bleibt für Standard-Identifikatoren identisch.

## Akzeptanzkriterien

- **AC-1** Small-Order-/Identity-Punkte als Client-Pubkey oder ephemeres `R` werden abgelehnt.
- **AC-2** Ed25519-Tokenprüfung nutzt `verify_strict`; bestehende Auth-Tests bleiben grün.
- **AC-3** Mehrdeutige `section`/`key`-Kombinationen mit `:` kollidieren nicht in Auth-Message, AAD oder Key-Info.
- **AC-4** HMAC- und Ed25519-Roundtrip bleibt mit `wcfg-sealed:v1` funktional und kompatibel getestet.
