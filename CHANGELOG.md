# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-14

### Security
- Hardened Ed25519 response sealing by rejecting small-order/identity points and using strict signature verification; canonical auth/seal contexts injectively escape `:` and `%` while preserving `wcfg-sealed:v1` compatibility (#9).
- Redacted secret-bearing `Debug` output and zeroized sensitive in-memory buffers (#6).
- Enforced restrictive file permissions on Unix (`0600` or stricter for key files) and atomic writes with `0600` permissions for generated files (#11).
- Removed bundled plaintext configuration and hardcoded keys from the Spin package; only the encrypted container is mounted and secrets are injected at runtime (#8).
- Removed client-controlled `container_path` from the HTTP and WIT provider contracts; the path is server-configured via `WASM_CONFIG_CONTAINER_PATH` (default `Example/db_config.wcfg`), request-supplied `container_path` is rejected with HTTP 400, and container read errors no longer leak paths or file existence (#14).
- Updated `curve25519-dalek`/`ed25519-dalek` and `serde_json` dependencies (#19).

### Added
- Rust/WASI CI pipeline (`.github/workflows/ci.yml`) running format, Clippy, native/WASI build checks, `cargo audit` and `cargo deny check` with `deny.toml`; removed the legacy disabled C++ workflow (#7).
- Versioned Argon2id KDF profile via KDF ID `0x01` while keeping existing `WCFG` v1 containers readable; unknown KDF IDs are rejected (#13).

### Changed
- Spin HTTP service is now a real WASI Preview 2 component exporting `wasi:http/incoming-handler@0.2.12` via lightweight `wasip2` bindings (no `spin-sdk` dependency) (#12).
- Release profile uses `lto = true`, `codegen-units = 1` and `strip = true`, reducing total WASM artifact size by ~16.7% (#13).
- Provider intentionally keeps no container cache so container rotation takes effect immediately (#13).
- WIT `get-sealed` and HTTP `POST /v1/config/get` no longer accept `container_path`; requests/clients and examples were updated to the server-configured path contract (#14).

### Fixed
- INI serialization escapes control characters/line breaks and parsing rejects duplicate sections and keys (#3).
- Eliminated Clippy and WASI build warnings and upgraded `wit-bindgen` (#4).
- HTTP handler now uses `serde_json`, strict JSON parsing, typed error-to-status mapping, `derive_env_name` defaulting and a 16 KiB request body limit (#5).
- Isolated tests with per-test temp directories, added edge-case coverage and removed dead example code (#10).
- Linearized the INI inline-comment scan to a single pass (O(n) instead of O(n²)) (#13).

## [0.1.0] - 2026-11-24

### Added
- **Core WASI AES-256-GCM INI Manager:**
  - Robust INI parser supporting sections, key-value pairs, inline comments (`#`, `;`), and quoting in `src/ini/`.
  - Binary container format (`WCFG` v1) with 34-byte authenticated header (AAD) and AES-256-GCM encryption in `src/crypto/`.
  - Master key support via 256-bit raw key (hex, base64, raw bytes) or Argon2id passphrase key derivation.
  - Policy manifest parser for embedded `[__policy__]` sections defining client access allowlists.
  - Cryptographic token authorization using HMAC-SHA256 and Ed25519 signatures.
  - End-to-end **Response Sealing** (`wcfg-sealed:v1:...`): configuration values are never exposed in plaintext on stdout, shell environments, or logs.
  - In-memory unsealing APIs (`unseal_env_value`) with memory zeroing (`zeroize`).
- **WASI Preview 2 Component Model (`wit`):**
  - Exported WIT interface `wasm-config:provider/reader@0.1.0` in `wit/config-provider.wit` for typed in-process composition.
  - Provider module implementation (`src/provider/mod.rs`) via `wit-bindgen`.
- **Fermyon Spin HTTP Micro-Vault Service:**
  - Spin manifest `spin/spin.toml` configuring route `/v1/config/...`.
  - HTTP request handler in `src/provider/http.rs` serving `POST /v1/config/get` with Bearer token authentication and JSON response.
  - WASI binary `wasm_config_provider_spin.wasm`.
- **Examples & Tooling:**
  - Complete Python practical example (`Example/db_config.ini`, `Example/query_db_config.py`).
  - German and English guides for Spin HTTP micro-vault (`Example/SPIN_HTTP_EXAMPLE_de.md`, `Example/SPIN_HTTP_EXAMPLE.md`).
  - Comprehensive documentation in `README.md` and `README_de.md`.
  - Issue templates and GitHub workflows in `.github/`.
  - Apache-2.0 `NOTICE` file.
  - Full Spec-Driven Development (`sdd`) specification suite (ADRs 0001–0003, PRDs, designs, plans).

## [0.0.1] - 2026-11-24

### Added
- Initial project structure (`init`).
