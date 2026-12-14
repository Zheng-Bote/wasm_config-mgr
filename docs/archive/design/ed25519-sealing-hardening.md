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

# Tech Spec — Ed25519-Response-Sealing und kanonische Kontexte härten (`ed25519-sealing-hardening`)

Setzt das PRD `docs/prd/ed25519-sealing-hardening.md` um.

## Architektur

1. **Punktvalidierung (`src/crypto/mod.rs`):**
   - Neuer Helper `decompress_non_small_order_point` lehnt undekodierbare sowie kleinordnungige/Identity-Punkte ab (`EdwardsPoint::is_small_order`).
   - `seal_value_ed25519` prüft den Client-Pubkey und den abgeleiteten Shared Point.
   - `unseal_value_ed25519` prüft das ephemere `R` und den abgeleiteten Shared Point.
2. **Strikte Signaturprüfung (`src/auth/mod.rs`):**
   - Ed25519-Verifikation nutzt `VerifyingKey::verify_strict`.
3. **Injektive Kontextkodierung:**
   - `encode_context_component` escaped `%` -> `%25` und `:` -> `%3A` (andere Zeichen bleiben unverändert).
   - Angewendet auf `canonical_request_message`, `build_seal_aad`, HMAC-Seal-Key-Info und Ed25519-Seal-Key-Info.
   - Für normale Identifikatoren ohne `:`/`%` bleiben alle Zeichenketten byte-identisch zu v1 (Token-/Sealed-Kompatibilität erhalten); Tupel wie `("sec:one","key")` und `("sec","one:key")` erzeugen unterschiedliche Signaturen/AADs/Keys.
4. **Format-/Domain-Versionierung:** `wcfg-sealed:v1:hmac:`/`wcfg-sealed:v1:ed25519:` und `wasm-config-mgr:v1:` bleiben erhalten, da die Kodierung für Standardwerte rückwärtskompatibel ist.

## Sicherheit

- Small-Order-/Identity-Angriffe auf Edwards-ECDH werden abgelehnt.
- `verify_strict` verhindert schwache/nicht-kanonische Ed25519-Publikums- und Signaturformen.
- Kontextkollisionen durch `:` oder `%` in Section/Key/Client-ID/ENV-Namen sind ausgeschlossen.

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | Small-Order-Checks für Pubkey, R und Shared Point | `tests/integration_test.rs::test_ed25519_sealing_rejects_small_order_and_identity_points` |
| AC-2 | `verify_strict` in `authorize_entry` | `tests/integration_test.rs::test_ed25519_authorization_rejects_invalid_signature_strictly` |
| AC-3 | injektives Escaping in Auth/Crypto-Kontexten | `tests/integration_test.rs::test_canonical_contexts_are_unambiguous_for_colon_identifiers` |
| AC-4 | v1-Format und Roundtrip HMAC/Ed25519 | `tests/integration_test.rs::test_sealing_v1_format_roundtrip_compatibility` |

## Offene Punkte

- `docs/adr/0002-response-sealing-no-plaintext-stdout.md` ist gemäß Repo-Governance (`opencode.json`) für Agenten schreibgeschützt; die ADR-Ergänzung zu Small-Order-/verify_strict-/Kontext-Hardening muss durch Architekt/Human erfolgen.
- Langfristige Ablösung des Edwards-ECDH durch X25519/HPKE bleibt als ADR-Folgeentscheidung offen.
