use super::{BackendHandshakeAction, ForwardingContext, ForwardingEngine};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use conduit_core::{ConduitError, ProfileProperty, Result};
use ed25519_dalek::{Signature, Signer, SigningKey};
use rand::{rngs::OsRng, RngCore};
use std::time::{SystemTime, UNIX_EPOCH};

/// Plugin messaging channel used by ConduitBridge on Minecraft 1.13+ backends.
pub const CONDUIT_FORWARDING_CHANNEL: &str = "conduit:player_info";

/// Magic bytes identifying a Conduit modern forwarding payload.
const CONDUIT_MAGIC: &[u8; 4] = b"CNDT";

/// Binary forwarding wire format version.
const CONDUIT_WIRE_VERSION: u8 = 1;

/// Minecraft 1.13 protocol version (first version supporting Login Plugin Messages).
const MIN_MODERN_PROTOCOL: i32 = 393;

/// Property name used to carry the Ed25519 signature token on legacy (1.8 - 1.12.2) servers.
pub const CONDUIT_LEGACY_PROPERTY: &str = "conduit-sig";

/// Hybrid asymmetric Ed25519 player forwarding supporting Minecraft 1.8 through Latest.
///
/// - **1.13 – Latest:** Signs a binary payload (`timestamp`, `nonce`, `ttl`, `ip`, `uuid`,
///   `username`, and `properties`) using the proxy's Ed25519 private key and transmits it
///   over the `conduit:player_info` Login Plugin channel.
/// - **1.8 – 1.12.2:** Signs the player's handshake tuple (`host`, `ip`, `uuid`, `properties`,
///   `timestamp`, and `nonce`) and embeds the compact Ed25519 token into the null-delimited
///   handshake address so legacy backends can verify authenticity with the public key.
#[derive(Debug, Clone)]
pub struct ConduitForwarding {
    signing_key: SigningKey,
    signature_ttl: u64,
}

impl ConduitForwarding {
    pub fn new(signing_key: SigningKey, signature_ttl: u64) -> Self {
        Self {
            signing_key,
            signature_ttl,
        }
    }

    #[inline]
    pub fn signature_ttl(&self) -> u64 {
        self.signature_ttl
    }

    /// Encodes and signs the modern binary forwarding payload for Minecraft 1.13+ backends:
    /// `[64B Ed25519 Signature][4B "CNDT"][1B Version][8B Timestamp][16B Nonce][8B TTL][IP][16B UUID][Username][Properties]`
    pub fn encode_modern_payload(&self, ctx: &ForwardingContext<'_>) -> Result<Vec<u8>> {
        let timestamp = current_unix_seconds()?;
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);

        let mut body = Vec::with_capacity(256);

        // 1. Header: Magic + Wire Version + Replay Protection Metadata
        body.extend_from_slice(CONDUIT_MAGIC);
        body.push(CONDUIT_WIRE_VERSION);
        body.extend_from_slice(&timestamp.to_be_bytes());
        body.extend_from_slice(&nonce);
        body.extend_from_slice(&self.signature_ttl.to_be_bytes());

        // 2. Player Network & Identity Fields
        write_mc_string(&mut body, &ctx.client_ip.to_string())?;
        body.extend_from_slice(ctx.profile.id.as_bytes());
        write_mc_string(&mut body, &ctx.profile.name)?;

        // 3. GameProfile Properties (e.g., Mojang Skin Textures)
        let prop_count = i32::try_from(ctx.profile.properties.len())
            .map_err(|_| ConduitError::Crypto("Too many profile properties".into()))?;
        write_varint(&mut body, prop_count);

        for prop in &ctx.profile.properties {
            write_mc_string(&mut body, &prop.name)?;
            write_mc_string(&mut body, &prop.value)?;
            match &prop.signature {
                Some(sig) => {
                    body.push(0x01);
                    write_mc_string(&mut body, sig)?;
                }
                None => {
                    body.push(0x00);
                }
            }
        }

        // 4. Sign the entire body with the Ed25519 private key and prepend the 64-byte signature
        let signature: Signature = self.signing_key.sign(&body);
        let sig_bytes = signature.to_bytes();

        let mut packet = Vec::with_capacity(sig_bytes.len() + body.len());
        packet.extend_from_slice(&sig_bytes);
        packet.extend_from_slice(&body);

        Ok(packet)
    }

    /// Builds a signed null-delimited handshake address for legacy (1.8 - 1.12.2) backends.
    fn encode_legacy_handshake(&self, ctx: &ForwardingContext<'_>) -> Result<String> {
        let clean_host = ctx
            .original_host
            .split('\0')
            .next()
            .unwrap_or(ctx.original_host);
        let client_ip_str = ctx.client_ip.to_string();
        let undashed_uuid = ctx.profile.id.simple().to_string();
        let timestamp = current_unix_seconds()?;

        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);

        let canonical_props = serde_json::to_string(&ctx.profile.properties)?;

        // Construct canonical message to sign
        let mut signed_data = Vec::with_capacity(128 + canonical_props.len());
        signed_data.extend_from_slice(b"CNDT-LEGACY-V1\0");
        signed_data.extend_from_slice(&timestamp.to_be_bytes());
        signed_data.extend_from_slice(&nonce);
        signed_data.extend_from_slice(clean_host.as_bytes());
        signed_data.push(0);
        signed_data.extend_from_slice(client_ip_str.as_bytes());
        signed_data.push(0);
        signed_data.extend_from_slice(ctx.profile.id.as_bytes());
        signed_data.extend_from_slice(canonical_props.as_bytes());

        let signature: Signature = self.signing_key.sign(&signed_data);

        // Pack [8B timestamp][8B nonce][64B signature] = 80 bytes -> 107 chars URL-safe Base64
        let mut token_raw = Vec::with_capacity(80);
        token_raw.extend_from_slice(&timestamp.to_be_bytes());
        token_raw.extend_from_slice(&nonce);
        token_raw.extend_from_slice(&signature.to_bytes());
        let token_b64 = URL_SAFE_NO_PAD.encode(&token_raw);

        let mut forwarded_props = Vec::with_capacity(ctx.profile.properties.len() + 1);
        forwarded_props.extend(ctx.profile.properties.iter().cloned());
        forwarded_props.push(ProfileProperty {
            name: CONDUIT_LEGACY_PROPERTY.to_string(),
            value: token_b64,
            signature: None,
        });

        let props_json = serde_json::to_string(&forwarded_props)?;

        Ok(format!(
            "{}\0{}\0{}\0{}",
            clean_host, client_ip_str, undashed_uuid, props_json
        ))
    }
}

impl ForwardingEngine for ConduitForwarding {
    fn mode_name(&self) -> &'static str {
        "conduit"
    }

    fn build_handshake_address(&self, ctx: &ForwardingContext<'_>) -> Result<String> {
        if ctx.protocol_version < MIN_MODERN_PROTOCOL {
            // Minecraft 1.8 - 1.12.2: inject signed Ed25519 token into Handshake address
            self.encode_legacy_handshake(ctx)
        } else {
            // Minecraft 1.13 - Latest: strip spoofed null-bytes and wait for LoginPluginRequest
            let clean_host = ctx
                .original_host
                .split('\0')
                .next()
                .unwrap_or(ctx.original_host);
            Ok(clean_host.to_string())
        }
    }

    fn handle_login_plugin_request(
        &self,
        channel: &str,
        _data: &[u8],
        ctx: &ForwardingContext<'_>,
    ) -> Result<BackendHandshakeAction> {
        if channel != CONDUIT_FORWARDING_CHANNEL {
            return Ok(BackendHandshakeAction::Ignore);
        }

        let payload = self.encode_modern_payload(ctx)?;
        Ok(BackendHandshakeAction::Respond(payload))
    }
}

fn current_unix_seconds() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| ConduitError::Crypto("System clock is set before UNIX_EPOCH".into()))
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
    use conduit_core::GameProfile;
    use ed25519_dalek::Verifier;
    use std::net::{IpAddr, Ipv4Addr};
    use uuid::Uuid;

    #[test]
    fn modern_payload_verifies_with_ed25519_public_key() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let engine = ConduitForwarding::new(signing_key, 5);

        let profile = GameProfile::new(
            Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
            "Abdullah",
            vec![ProfileProperty {
                name: "textures".to_string(),
                value: "mock_texture_data".to_string(),
                signature: Some("mock_mojang_sig".to_string()),
            }],
        );

        let ctx = ForwardingContext {
            original_host: "play.example.com\0spoofed",
            client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 24)),
            protocol_version: 767, // 1.21
            profile: &profile,
        };

        // Modern handshake strips spoofed null suffixes
        assert_eq!(
            engine.build_handshake_address(&ctx).unwrap(),
            "play.example.com"
        );

        // Plugin message responds with signed Ed25519 payload
        let action = engine
            .handle_login_plugin_request(CONDUIT_FORWARDING_CHANNEL, &[], &ctx)
            .unwrap();

        match action {
            BackendHandshakeAction::Respond(packet) => {
                assert!(packet.len() > 64 + 37);
                let (sig_bytes, body) = packet.split_at(64);
                let sig = Signature::from_slice(sig_bytes).unwrap();
                assert!(verifying_key.verify(body, &sig).is_ok());
                assert_eq!(&body[0..4], CONDUIT_MAGIC);
                assert_eq!(body[4], CONDUIT_WIRE_VERSION);
            }
            BackendHandshakeAction::Ignore => panic!("Expected Respond action"),
        }
    }

    #[test]
    fn legacy_handshake_embeds_verifiable_ed25519_token() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let engine = ConduitForwarding::new(signing_key, 5);

        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let profile = GameProfile::new(uuid, "LegacyPlayer", vec![]);

        let ctx = ForwardingContext {
            original_host: "mc.example.com",
            client_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            protocol_version: 47, // 1.8.8
            profile: &profile,
        };

        let handshake_addr = engine.build_handshake_address(&ctx).unwrap();
        let parts: Vec<&str> = handshake_addr.split('\0').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0], "mc.example.com");
        assert_eq!(parts[1], "203.0.113.9");
        assert_eq!(parts[2], uuid.simple().to_string());

        let props: Vec<ProfileProperty> = serde_json::from_str(parts[3]).unwrap();
        let sig_prop = props
            .iter()
            .find(|p| p.name == CONDUIT_LEGACY_PROPERTY)
            .expect("Missing conduit-sig property");

        let token_raw = URL_SAFE_NO_PAD.decode(&sig_prop.value).unwrap();
        assert_eq!(token_raw.len(), 80);

        let ts_bytes = &token_raw[0..8];
        let nonce = &token_raw[8..16];
        let sig = Signature::from_slice(&token_raw[16..80]).unwrap();

        let mut reconstructed = Vec::new();
        reconstructed.extend_from_slice(b"CNDT-LEGACY-V1\0");
        reconstructed.extend_from_slice(ts_bytes);
        reconstructed.extend_from_slice(nonce);
        reconstructed.extend_from_slice(b"mc.example.com\0203.0.113.9\0");
        reconstructed.extend_from_slice(uuid.as_bytes());
        reconstructed.extend_from_slice(b"[]");

        assert!(verifying_key.verify(&reconstructed, &sig).is_ok());
    }
}