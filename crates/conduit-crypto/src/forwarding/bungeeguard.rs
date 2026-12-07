use super::native::format_legacy_handshake;
use super::{ForwardingContext, ForwardingEngine};
use conduit_core::{ProfileProperty, Result};

/// Token-authenticated legacy IP forwarding compatible with BungeeGuard.
///
/// Injects a `bungeeguard-token` property into the null-delimited handshake payload
/// so backend servers can reject unauthorized connections.
#[derive(Debug, Clone)]
pub struct BungeeGuardForwarding {
    token: String,
}

impl BungeeGuardForwarding {
    pub fn new(token: String) -> Self {
        Self { token }
    }
}

impl ForwardingEngine for BungeeGuardForwarding {
    fn mode_name(&self) -> &'static str {
        "bungeeguard"
    }

    fn build_handshake_address(&self, ctx: &ForwardingContext<'_>) -> Result<String> {
        let mut properties = Vec::with_capacity(ctx.profile.properties.len() + 1);
        properties.extend(ctx.profile.properties.iter().cloned());
        properties.push(ProfileProperty {
            name: "bungeeguard-token".to_string(),
            value: self.token.clone(),
            signature: None,
        });

        format_legacy_handshake(
            ctx.original_host,
            &ctx.client_ip.to_string(),
            &ctx.profile.id.simple().to_string(),
            &properties,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use conduit_core::GameProfile;
    use std::net::{IpAddr, Ipv4Addr};
    use uuid::Uuid;

    #[test]
    fn injects_bungeeguard_token_property() {
        let profile = GameProfile::new(
            Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
            "Alex",
            vec![ProfileProperty {
                name: "textures".to_string(),
                value: "base64texture".to_string(),
                signature: Some("base64sig".to_string()),
            }],
        );

        let ctx = ForwardingContext {
            original_host: "mc.example.com",
            client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            protocol_version: 47,
            profile: &profile,
        };

        let engine = BungeeGuardForwarding::new("secret-token-123".to_string());
        let formatted = engine.build_handshake_address(&ctx).unwrap();
        let parts: Vec<&str> = formatted.split('\0').collect();

        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0], "mc.example.com");
        assert_eq!(parts[1], "198.51.100.10");
        assert_eq!(parts[2], "550e8400e29b41d4a716446655440000");
        assert!(parts[3].contains("\"name\":\"bungeeguard-token\""));
        assert!(parts[3].contains("\"value\":\"secret-token-123\""));
    }
}