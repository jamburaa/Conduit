use conduit_core::{ConduitError, GameProfile, ProfileProperty, Result};
use reqwest::Client;
use serde::Deserialize;
use std::net::IpAddr;
use std::time::Duration;
use tracing::debug;
use uuid::Uuid;

/// Official Mojang session server endpoint for verifying premium logins.
pub const MOJANG_HAS_JOINED_URL: &str = "https://sessionserver.mojang.com/session/minecraft/hasJoined";

/// Asynchronous Mojang Yggdrasil session authenticator with connection pooling.
#[derive(Clone)]
pub struct MojangAuthenticator {
    http: Client,
    session_url: String,
}

#[derive(Debug, Deserialize)]
struct HasJoinedResponse {
    id: String,
    name: String,
    #[serde(default)]
    properties: Vec<ProfileProperty>,
}

impl MojangAuthenticator {
    /// Creates a new authenticator backed by a pooled HTTPS client.
    pub fn new() -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(16)
            .user_agent("Conduit-Minecraft-Proxy/0.1")
            .build()
            .map_err(|e| ConduitError::Auth(format!("Failed to initialize HTTP client: {}", e)))?;

        Ok(Self {
            http,
            session_url: MOJANG_HAS_JOINED_URL.to_string(),
        })
    }

    /// Creates an authenticator targeting a custom session server URL (useful for testing or custom auth).
    pub fn with_session_url(session_url: impl Into<String>) -> Result<Self> {
        let mut auth = Self::new()?;
        auth.session_url = session_url.into();
        Ok(auth)
    }

    /// Verifies a player's login session against Mojang using the computed server hash.
    ///
    /// Optionally includes `prevent_proxy_ip` if strict IP matching is desired.
    pub async fn verify_session(
        &self,
        username: &str,
        server_hash: &str,
        prevent_proxy_ip: Option<IpAddr>,
    ) -> Result<GameProfile> {
        let mut req = self
            .http
            .get(&self.session_url)
            .query(&[("username", username), ("serverId", server_hash)]);

        if let Some(ip) = prevent_proxy_ip {
            req = req.query(&[("ip", ip.to_string())]);
        }

        let response = req
            .send()
            .await
            .map_err(|e| ConduitError::Auth(format!("Mojang session request failed: {}", e)))?;

        let status = response.status();
        if status.as_u16() == 204 {
            return Err(ConduitError::Auth(format!(
                "Mojang rejected session for '{}' (unauthenticated client or invalid server hash)",
                username
            )));
        }

        if !status.is_success() {
            return Err(ConduitError::Auth(format!(
                "Mojang session server returned unexpected HTTP status {}",
                status
            )));
        }

        let body: HasJoinedResponse = response
            .json()
            .await
            .map_err(|e| ConduitError::Auth(format!("Failed to parse Mojang response: {}", e)))?;

        let uuid = Uuid::parse_str(&body.id)
            .map_err(|e| ConduitError::Auth(format!("Invalid UUID returned by Mojang: {}", e)))?;

        debug!(
            "Authenticated premium player '{}' ({}) via Mojang session server",
            body.name, uuid
        );

        Ok(GameProfile::new(uuid, body.name, body.properties))
    }

    /// Generates a deterministic offline-mode `GameProfile` for cracked networks.
    #[inline]
    pub fn offline_profile(username: &str) -> GameProfile {
        GameProfile::offline(username)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mojang_has_joined_json_payload() {
        let sample_json = r#"{
            "id": "853c80ef3c3749fdaa49938b674adae6",
            "name": "jeb_",
            "properties": [
                {
                    "name": "textures",
                    "value": "ewogICJ0aW1lc3RhbXAiIDogMTY5MDAwMDAwMDAwMAp9",
                    "signature": "mock_base64_signature"
                }
            ]
        }"#;

        let parsed: HasJoinedResponse = serde_json::from_str(sample_json).unwrap();
        let uuid = Uuid::parse_str(&parsed.id).unwrap();

        assert_eq!(parsed.name, "jeb_");
        assert_eq!(
            uuid,
            Uuid::parse_str("853c80ef-3c37-49fd-aa49-938b674adae6").unwrap()
        );
        assert_eq!(parsed.properties.len(), 1);
        assert_eq!(parsed.properties[0].name, "textures");
    }
}