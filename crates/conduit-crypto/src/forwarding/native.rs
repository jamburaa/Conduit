use super::{ForwardingContext, ForwardingEngine};
use conduit_core::{ProfileProperty, Result};

/// Standard legacy BungeeCord IP forwarding (`<host>\0<ip>\0<uuid>\0<properties>`).
///
/// Note: This format carries no cryptographic signature. Backend servers must be
/// strictly firewalled so only the proxy can reach them.
#[derive(Debug, Default, Clone)]
pub struct NativeForwarding;

impl NativeForwarding {
    pub fn new() -> Self {
        Self
    }
}

impl ForwardingEngine for NativeForwarding {
    fn mode_name(&self) -> &'static str {
        "native"
    }

    fn build_handshake_address(&self, ctx: &ForwardingContext<'_>) -> Result<String> {
        format_legacy_handshake(
            ctx.original_host,
            &ctx.client_ip.to_string(),
            &ctx.profile.id.simple().to_string(),
            &ctx.profile.properties,
        )
    }
}

/// Formats a null-delimited legacy forwarding address string while stripping any
/// client-injected null suffixes from the original hostname.
pub(crate) fn format_legacy_handshake(
    original_host: &str,
    client_ip: &str,
    undashed_uuid: &str,
    properties: &[ProfileProperty],
) -> Result<String> {
    let clean_host = original_host.split('\0').next().unwrap_or(original_host);
    let properties_json = serde_json::to_string(properties)?;

    Ok(format!(
        "{}\0{}\0{}\0{}",
        clean_host, client_ip, undashed_uuid, properties_json
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use conduit_core::GameProfile;
    use std::net::{IpAddr, Ipv4Addr};
    use uuid::Uuid;

    #[test]
    fn formats_standard_bungeecord_handshake_and_strips_spoofed_nulls() {
        let profile = GameProfile::new(
            Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
            "Notch",
            vec![],
        );

        let ctx = ForwardingContext {
            original_host: "play.example.com\01.1.1.1\0spoofed-uuid",
            client_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
            protocol_version: 767,
            profile: &profile,
        };

        let engine = NativeForwarding::new();
        let formatted = engine.build_handshake_address(&ctx).unwrap();

        assert_eq!(
            formatted,
            "play.example.com\0203.0.113.42\0550e8400e29b41d4a716446655440000\0[]"
        );
    }
}