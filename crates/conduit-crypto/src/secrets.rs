use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use conduit_core::{ConduitError, ForwardingConfig, ForwardingMode, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::{distributions::Alphanumeric, rngs::OsRng, Rng};
use std::fmt;
use std::fs;
use std::path::Path;
use tracing::{info, warn};

/// Holds the active cryptographic keys or secrets for the configured forwarding mode.
#[derive(Clone)]
pub enum ForwardingSecrets {
    Conduit {
        signing_key: SigningKey,
        verifying_key: VerifyingKey,
        signature_ttl: u64,
    },
    Velocity {
        secret: Vec<u8>,
    },
    BungeeGuard {
        token: String,
    },
    Native,
}

impl fmt::Debug for ForwardingSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conduit {
                verifying_key,
                signature_ttl,
                ..
            } => f
                .debug_struct("ForwardingSecrets::Conduit")
                .field("signing_key", &"[REDACTED]")
                .field("public_key", &BASE64.encode(verifying_key.as_bytes()))
                .field("signature_ttl", signature_ttl)
                .finish(),
            Self::Velocity { .. } => f
                .debug_struct("ForwardingSecrets::Velocity")
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::BungeeGuard { .. } => f
                .debug_struct("ForwardingSecrets::BungeeGuard")
                .field("token", &"[REDACTED]")
                .finish(),
            Self::Native => write!(f, "ForwardingSecrets::Native"),
        }
    }
}

impl ForwardingSecrets {
    /// Loads existing keys/secrets or generates new ones ONLY for the active forwarding mode.
    pub fn load_or_generate(config: &ForwardingConfig) -> Result<Self> {
        match config.mode {
            ForwardingMode::Conduit => Self::load_or_generate_conduit(config),
            ForwardingMode::Velocity => Self::load_or_generate_velocity(config),
            ForwardingMode::Bungeeguard => Self::load_or_generate_bungeeguard(config),
            ForwardingMode::Native => {
                warn!(
                    "Forwarding mode is set to 'native' (unauthenticated IP forwarding). \
                     Ensure all backend server ports are strictly firewalled."
                );
                Ok(Self::Native)
            }
        }
    }

    fn load_or_generate_conduit(config: &ForwardingConfig) -> Result<Self> {
        let priv_path = Path::new(&config.conduit.private_key);
        let pub_path = Path::new(&config.conduit.public_key);

        if !priv_path.exists() {
            if pub_path.exists() {
                return Err(ConduitError::Crypto(format!(
                    "Public key '{}' exists, but private key '{}' is missing. \
                     Restore the private key or remove the public key to generate a new pair.",
                    pub_path.display(),
                    priv_path.display()
                )));
            }

            ensure_parent_dir(priv_path)?;
            ensure_parent_dir(pub_path)?;

            let signing_key = SigningKey::generate(&mut OsRng);
            let verifying_key = signing_key.verifying_key();

            let priv_b64 = BASE64.encode(signing_key.to_bytes());
            let pub_b64 = BASE64.encode(verifying_key.to_bytes());

            write_secret_file(priv_path, &priv_b64)?;
            fs::write(pub_path, format!("{}\n", pub_b64))?;

            info!(
                "Generated new Ed25519 keypair ('{}' & '{}'). Copy the public key to your backend servers.",
                priv_path.display(),
                pub_path.display()
            );

            return Ok(Self::Conduit {
                signing_key,
                verifying_key,
                signature_ttl: config.conduit.signature_ttl,
            });
        }

        let raw_priv = fs::read_to_string(priv_path)?;
        let priv_bytes = BASE64
            .decode(raw_priv.trim())
            .map_err(|e| ConduitError::Crypto(format!("Invalid Base64 in private key: {}", e)))?;

        let key_array: [u8; 32] = priv_bytes.try_into().map_err(|_| {
            ConduitError::Crypto("Invalid Ed25519 private key length (expected 32 bytes)".into())
        })?;

        let signing_key = SigningKey::from_bytes(&key_array);
        let verifying_key = signing_key.verifying_key();

        // Automatically re-export the public key if it was accidentally deleted
        if !pub_path.exists() {
            ensure_parent_dir(pub_path)?;
            let pub_b64 = BASE64.encode(verifying_key.to_bytes());
            fs::write(pub_path, format!("{}\n", pub_b64))?;
            info!("Re-exported missing public key to '{}'", pub_path.display());
        }

        info!(
            "Loaded Ed25519 forwarding keypair from '{}'",
            priv_path.display()
        );

        Ok(Self::Conduit {
            signing_key,
            verifying_key,
            signature_ttl: config.conduit.signature_ttl,
        })
    }

    fn load_or_generate_velocity(config: &ForwardingConfig) -> Result<Self> {
        let secret_path = Path::new(&config.velocity.secret_file);

        if !secret_path.exists() {
            ensure_parent_dir(secret_path)?;
            let generated = generate_random_token(32);
            write_secret_file(secret_path, &generated)?;
            info!(
                "Generated Velocity forwarding secret at '{}'",
                secret_path.display()
            );
            return Ok(Self::Velocity {
                secret: generated.into_bytes(),
            });
        }

        let content = fs::read_to_string(secret_path)?.trim().to_string();
        if content.is_empty() {
            return Err(ConduitError::Crypto(format!(
                "Velocity forwarding secret file '{}' is empty",
                secret_path.display()
            )));
        }

        info!(
            "Loaded Velocity forwarding secret from '{}'",
            secret_path.display()
        );

        Ok(Self::Velocity {
            secret: content.into_bytes(),
        })
    }

    fn load_or_generate_bungeeguard(config: &ForwardingConfig) -> Result<Self> {
        let token_path = Path::new(&config.bungeeguard.token_file);

        if !token_path.exists() {
            ensure_parent_dir(token_path)?;
            let generated = generate_random_token(48);
            write_secret_file(token_path, &generated)?;
            info!(
                "Generated BungeeGuard forwarding token at '{}'",
                token_path.display()
            );
            return Ok(Self::BungeeGuard { token: generated });
        }

        let content = fs::read_to_string(token_path)?.trim().to_string();
        if content.is_empty() {
            return Err(ConduitError::Crypto(format!(
                "BungeeGuard token file '{}' is empty",
                token_path.display()
            )));
        }

        info!(
            "Loaded BungeeGuard forwarding token from '{}'",
            token_path.display()
        );

        Ok(Self::BungeeGuard { token: content })
    }
}

fn generate_random_token(len: usize) -> String {
    OsRng
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

fn write_secret_file(path: &Path, content: &str) -> Result<()> {
    fs::write(path, format!("{}\n", content))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms)?;
    }

    Ok(())
}
