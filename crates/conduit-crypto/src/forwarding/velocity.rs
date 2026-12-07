use super::{BackendHandshakeAction, ForwardingContext, ForwardingEngine};
use conduit_core::{ConduitError, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Plugin messaging channel used by Paper/Purpur for Velocity modern forwarding.
pub const VELOCITY_FORWARDING_CHANNEL: &str = "velocity:player_info";

/// Minecraft 1.13 protocol version (first version supporting Login Plugin Messages).
const MIN_MODERN_PROTOCOL: i32 = 393;

/// Modern forwarding binary protocol version 1 (universally supported by Paper 1.13 - Latest).
const FORWARDING_VERSION_1: i32 = 1;

/// Paper/Purpur modern HMAC-SHA256 player info forwarding (1.13+).
#[derive(Debug, Clone)]
pub struct VelocityForwarding {
    secret: Vec<u8>,
}

impl VelocityForwarding {
    pub fn new(secret: Vec<u8>) -> Self {
        Self { secret }
    }

    /// Encodes and signs the Velocity forwarding binary payload:
    /// `[32-byte HMAC-SHA256][version: VarInt][ip: String][uuid: 16B][name: String][properties]`
    pub fn encode_signed_payload(&self, ctx: &ForwardingContext<'_>) -> Result<Vec<u8>> {
        if ctx.protocol_version < MIN_MODERN_PROTOCOL {
            return Err(ConduitError::Crypto(format!(
                "Velocity forwarding requires Minecraft 1.13+ (protocol >= {}), but client connected with protocol {}. \
                 Use 'conduit' or 'bungeeguard' mode for 1.8 - 1.12.2 support.",
                MIN_MODERN_PROTOCOL, ctx.protocol_version
            )));
        }

        let mut payload = Vec::with_capacity(256);

        // 1. Forwarding protocol version
        write_varint(&mut payload, FORWARDING_VERSION_1);

        // 2. Client IP address
        write_mc_string(&mut payload, &ctx.client_ip.to_string())?;

        // 3. Player UUID (16 bytes big-endian)
        payload.extend_from_slice(ctx.profile.id.as_bytes());

        // 4. Player username
        write_mc_string(&mut payload, &ctx.profile.name)?;

        // 5. GameProfile properties (textures, etc.)
        write_varint(&mut payload, ctx.profile.properties.len() as i32);
        for prop in &ctx.profile.properties {
            write_mc_string(&mut payload, &prop.name)?;
            write_mc_string(&mut payload, &prop.value)?;
            match &prop.signature {
                Some(sig) => {
                    payload.push(0x01);
                    write_mc_string(&mut payload, sig)?;
                }
                None => {
                    payload.push(0x00);
                }
            }
        }

        // 6. Compute HMAC-SHA256 over the payload and prepend the 32-byte signature
        let mut mac = HmacSha256::new_from_slice(&self.secret)
            .map_err(|e| ConduitError::Crypto(format!("Invalid Velocity HMAC key: {}", e)))?;
        mac.update(&payload);
        let signature = mac.finalize().into_bytes();

        let mut signed = Vec::with_capacity(signature.len() + payload.len());
        signed.extend_from_slice(&signature);
        signed.extend_from_slice(&payload);

        Ok(signed)
    }
}

impl ForwardingEngine for VelocityForwarding {
    fn mode_name(&self) -> &'static str {
        "velocity"
    }

    fn handle_login_plugin_request(
        &self,
        channel: &str,
        _data: &[u8],
        ctx: &ForwardingContext<'_>,
    ) -> Result<BackendHandshakeAction> {
        if channel != VELOCITY_FORWARDING_CHANNEL {
            return Ok(BackendHandshakeAction::Ignore);
        }

        let signed_payload = self.encode_signed_payload(ctx)?;
        Ok(BackendHandshakeAction::Respond(signed_payload))
    }
}

fn write_varint(buf: &mut Vec<u8>, mut value: i32) {
    loop {
        let mut temp = (value & 0b0111_1111) as u8;
        value = ((value as u32) >> 7) as i32;
        if value != 0 {
            temp |= 0b1000_0000;
        }
        buf.push(temp);
        if value == 0 {
            break;
        }
    }
}

fn write_mc_string(buf: &mut Vec<u8>, s: &str) -> Result<()> {
    let len = i32::try_from(s.len())
        .map_err(|_| ConduitError::Crypto("String exceeds maximum VarInt length".into()))?;
    write_varint(buf, len);
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use conduit_core::{GameProfile, ProfileProperty};
    use std::net::{IpAddr, Ipv4Addr};
    use uuid::Uuid;

    #[test]
    fn signs_and_verifies_velocity_payload() {
        let secret = b"super-secret-velocity-key".to_vec();
        let engine = VelocityForwarding::new(secret.clone());

        let profile = GameProfile::new(
            Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
            "Steve",
            vec![ProfileProperty {
                name: "textures".to_string(),
                value: "ewogICJ0aW1lc3RhbXAiIDogMTIzNDUKfQ==".to_string(),
                signature: Some("mock-signature".to_string()),
            }],
        );

        let ctx = ForwardingContext {
            original_host: "play.example.com",
            client_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            protocol_version: 767,
            profile: &profile,
        };

        let response = engine
            .handle_login_plugin_request(VELOCITY_FORWARDING_CHANNEL, &[1], &ctx)
            .unwrap();

        match response {
            BackendHandshakeAction::Respond(bytes) => {
                assert!(bytes.len() > 32);
                let (sig, body) = bytes.split_at(32);

                let mut mac = HmacSha256::new_from_slice(&secret).unwrap();
                mac.update(body);
                assert!(mac.verify_slice(sig).is_ok());
            }
            BackendHandshakeAction::Ignore => panic!("Expected Respond action"),
        }
    }

    #[test]
    fn rejects_legacy_protocol_versions() {
        let engine = VelocityForwarding::new(b"secret".to_vec());
        let profile = GameProfile::offline("Player18");

        let ctx = ForwardingContext {
            original_host: "play.example.com",
            client_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            protocol_version: 47, // 1.8.8
            profile: &profile,
        };

        assert!(engine.encode_signed_payload(&ctx).is_err());
    }
}