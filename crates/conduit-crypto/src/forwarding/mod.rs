pub mod bungeeguard;
pub mod conduit;
pub mod native;
pub mod velocity;

use crate::secrets::ForwardingSecrets;
use bungeeguard::BungeeGuardForwarding;
use conduit::ConduitForwarding;
use conduit_core::{GameProfile, Result};
use native::NativeForwarding;
use std::net::IpAddr;
use velocity::VelocityForwarding;

/// Contextual player and connection details supplied to a forwarding engine.
#[derive(Debug, Clone)]
pub struct ForwardingContext<'a> {
    pub original_host: &'a str,
    pub client_ip: IpAddr,
    pub protocol_version: i32,
    pub profile: &'a GameProfile,
}

/// Action taken by the proxy when a backend server sends a Login Plugin Request (0x04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendHandshakeAction {
    /// Channel does not belong to the active forwarding engine; forward or answer empty.
    Ignore,
    /// Respond to the backend server's Login Plugin Request with this signed payload.
    Respond(Vec<u8>),
}

/// Unified interface implemented by all player forwarding modes.
pub trait ForwardingEngine: Send + Sync {
    /// Returns the lowercase identifier of the active forwarding mode.
    fn mode_name(&self) -> &'static str;

    /// Builds the `server_address` string sent inside the backend Handshake (0x00) packet.
    ///
    /// By default, strips any spoofed null-byte suffixes from the client's hostname.
    /// Legacy-compatible modes override this to inject forwarded player metadata.
    fn build_handshake_address(&self, ctx: &ForwardingContext<'_>) -> Result<String> {
        let clean_host = ctx
            .original_host
            .split('\0')
            .next()
            .unwrap_or(ctx.original_host);
        Ok(clean_host.to_string())
    }

    /// Processes an incoming backend `LoginPluginRequest` packet during the Login phase.
    fn handle_login_plugin_request(
        &self,
        _channel: &str,
        _data: &[u8],
        _ctx: &ForwardingContext<'_>,
    ) -> Result<BackendHandshakeAction> {
        Ok(BackendHandshakeAction::Ignore)
    }
}

/// Instantiates the active forwarding engine from loaded cryptographic secrets.
pub fn create_forwarding_engine(secrets: &ForwardingSecrets) -> Box<dyn ForwardingEngine> {
    match secrets {
        ForwardingSecrets::Conduit {
            signing_key,
            signature_ttl,
            ..
        } => Box::new(ConduitForwarding::new(signing_key.clone(), *signature_ttl)),
        ForwardingSecrets::Velocity { secret } => {
            Box::new(VelocityForwarding::new(secret.clone()))
        }
        ForwardingSecrets::BungeeGuard { token } => {
            Box::new(BungeeGuardForwarding::new(token.clone()))
        }
        ForwardingSecrets::Native => Box::new(NativeForwarding::new()),
    }
}