---
feature: ed25519-sealing-hardening
status: archived
archive-after:
release: 0.2.0
---

# Plan — Ed25519-Response-Sealing und kanonische Kontexte härten (`ed25519-sealing-hardening`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 Small-Order-/Identity-Prüfung für Client-Pubkey, ephemeres R und Shared Point in `src/crypto/mod.rs` implementieren und testen.
- [x] AC-2 `verify_strict` in der Ed25519-Tokenprüfung in `src/auth/mod.rs` einsetzen und Auth-Tests ausführen.
- [x] AC-3 Injektive `%`/`:`-Kodierung für Auth-Message, Seal-AAD und Key-Info einführen und Kollisionstests ergänzen.
- [x] AC-4 v1-Formatkompatibilität und HMAC-/Ed25519-Roundtrip testen; READMEs dokumentieren die Härtung.
