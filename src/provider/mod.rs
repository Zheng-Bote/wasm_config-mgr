pub mod http;

use crate::{
    cli::{CliError, TokenKeySpec, query_sealed_env, unseal_env_value},
    crypto::KeyMaterial,
};
use std::fs;
use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(feature = "wit-bindgen")]
wit_bindgen::generate!({
    world: "config-provider",
    path: "wit/config-provider.wit",
    generate_all
});

/// Typed errors from the provider layer, mapped to HTTP status codes by the HTTP adapter.
#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("Failed to read container `{path}`: {reason}")]
    ContainerRead { path: String, reason: String },
    #[error("Environment variable `{0}` not set")]
    MissingMasterKey(String),
    #[error("Invalid master key: {0}")]
    InvalidMasterKey(String),
    #[error("Authorization or query failed: {0}")]
    Query(#[from] CliError),
    #[error("Invalid secret hex: {0}")]
    InvalidSecretHex(String),
    #[error("Failed to unseal value: {0}")]
    Unseal(CliError),
}

pub struct ConfigProvider;

impl ConfigProvider {
    /// In-memory or component-level retrieval of a sealed configuration value.
    pub fn get_sealed(
        container_path: &str,
        section: &str,
        key: &str,
        token: &str,
        env_name: &str,
        master_key_env: Option<&str>,
    ) -> Result<String, ProviderError> {
        let key_env = master_key_env.unwrap_or(crate::cli::DEFAULT_MASTER_KEY_ENV);
        let master_key_str = Zeroizing::new(
            std::env::var(key_env)
                .map_err(|_| ProviderError::MissingMasterKey(key_env.to_string()))?,
        );
        let key_material = KeyMaterial::from_raw_str(&master_key_str)
            .map_err(|e| ProviderError::InvalidMasterKey(e.to_string()))?;
        Self::get_sealed_with_key_material(
            container_path,
            section,
            key,
            token,
            env_name,
            &key_material,
        )
    }

    /// Retrieves a sealed configuration value using an explicitly provided master key.
    ///
    /// No container/key cache is kept by design: every call re-reads and
    /// re-authenticates the container so rotation takes effect immediately and
    /// no decrypted configuration or derived key material lingers in memory.
    pub fn get_sealed_with_key_material(
        container_path: &str,
        section: &str,
        key: &str,
        token: &str,
        env_name: &str,
        key_material: &KeyMaterial,
    ) -> Result<String, ProviderError> {
        let container_bytes =
            fs::read(container_path).map_err(|e| ProviderError::ContainerRead {
                path: container_path.to_string(),
                reason: e.to_string(),
            })?;

        let assignment = query_sealed_env(
            &container_bytes,
            key_material,
            token,
            section,
            key,
            Some(env_name),
            false,
        )?;

        // Extract value part from `ENV_NAME=VALUE`
        let val = assignment
            .split_once('=')
            .map(|(_, rhs)| rhs.to_string())
            .unwrap_or(assignment);
        Ok(val)
    }

    /// In-memory unsealing of an HMAC-sealed value using the client's secret hex.
    pub fn unseal_hmac(
        sealed_value: &str,
        client_id: &str,
        section: &str,
        key: &str,
        env_name: &str,
        secret_hex: &str,
    ) -> Result<Zeroizing<String>, ProviderError> {
        let secret_hex = Zeroizing::new(secret_hex.to_string());
        let secret_bytes = Zeroizing::new(
            hex::decode(secret_hex.as_str())
                .map_err(|e| ProviderError::InvalidSecretHex(e.to_string()))?,
        );
        unseal_env_value(
            sealed_value,
            client_id,
            section,
            key,
            Some(env_name),
            &TokenKeySpec::HmacSecret(secret_bytes),
        )
        .map_err(ProviderError::Unseal)
    }
}

#[cfg(feature = "wit-bindgen")]
impl exports::wasm_config::provider::reader::Guest for ConfigProvider {
    fn get_sealed(
        container_path: String,
        section: String,
        key: String,
        token: String,
        env_name: String,
    ) -> Result<String, String> {
        let token = Zeroizing::new(token);
        Self::get_sealed(
            &container_path,
            &section,
            &key,
            token.as_str(),
            &env_name,
            None,
        )
        .map_err(|e| e.to_string())
    }

    fn unseal_hmac(
        sealed_value: String,
        client_id: String,
        section: String,
        key: String,
        env_name: String,
        secret_hex: String,
    ) -> Result<String, String> {
        let secret_hex = Zeroizing::new(secret_hex);
        Self::unseal_hmac(
            &sealed_value,
            &client_id,
            &section,
            &key,
            &env_name,
            secret_hex.as_str(),
        )
        .map(|value| value.as_str().to_string())
        .map_err(|e| e.to_string())
    }
}

#[cfg(feature = "wit-bindgen")]
export!(ConfigProvider);
