use crate::varint::{
    read_string_slice, read_uuid_slice, read_varint_slice, write_string, write_uuid, write_varint,
    DEFAULT_MAX_STRING_BYTES,
};
use conduit_core::{ConduitConfig, ConduitError, GameProfile, ProfileProperty, Result};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{OnceLock, RwLock};
use uuid::Uuid;

const PROTOCOL_CACHE_PATH: &str = "data/protocol_wire_cache.json";

static LEARNED_LOGIN_SUFFIXES: OnceLock<RwLock<HashMap<i32, Vec<u8>>>> = OnceLock::new();

fn suffix_cache() -> &'static RwLock<HashMap<i32, Vec<u8>>> {
    LEARNED_LOGIN_SUFFIXES.get_or_init(|| {
        let initial = load_persisted_suffixes().unwrap_or_default();
        RwLock::new(initial)
    })
}

fn load_persisted_suffixes() -> Option<HashMap<i32, Vec<u8>>> {
    let raw = fs::read_to_string(PROTOCOL_CACHE_PATH).ok()?;
    let parsed: HashMap<String, Vec<u8>> = serde_json::from_str(&raw).ok()?;
    let mut map = HashMap::with_capacity(parsed.len());
    for (k, v) in parsed {
        if let Ok(proto) = k.parse::<i32>() {
            map.insert(proto, v);
        }
    }
    Some(map)
}

fn persist_suffixes(map: &HashMap<i32, Vec<u8>>) {
    if !Path::new("data").exists() {
        return;
    }
    let serializable: HashMap<String, &Vec<u8>> =
        map.iter().map(|(k, v)| (k.to_string(), v)).collect();
    if let Ok(json) = serde_json::to_string_pretty(&serializable) {
        let _ = fs::write(PROTOCOL_CACHE_PATH, json);
    }
}

/// Records exact trailing wire bytes seen on `LoginSuccess` (`0x02`) from a backend server
/// so synthetic `LoginSuccess` packets (such as Micro-Limbo) match any Minecraft version.
pub fn record_login_success_suffix(protocol_version: i32, trailing_bytes: &[u8]) {
    if trailing_bytes.len() > 64 {
        return;
    }
    let cache = suffix_cache();
    if let Ok(read_guard) = cache.read() {
        if read_guard.get(&protocol_version).map(Vec::as_slice) == Some(trailing_bytes) {
            return;
        }
    }
    if let Ok(mut write_guard) = cache.write() {
        write_guard.insert(protocol_version, trailing_bytes.to_vec());
        persist_suffixes(&write_guard);
    }
}

fn resolve_login_success_suffix(protocol_version: i32) -> Vec<u8> {
    if let Ok(read_guard) = suffix_cache().read() {
        if let Some(learned) = read_guard.get(&protocol_version) {
            return learned.clone();
        }
    }

    match protocol_version {
        // 1.8 - 1.20.4: no trailing field after properties
        ..=765 => Vec::new(),
        // 1.20.5 - 1.21.1: `strictErrorHandling` boolean = true
        766..=767 => vec![1],
        // 1.21.2 - 1.21.11: `strictErrorHandling` removed
        768..=774 => Vec::new(),
        // 26.x+ and newer: trailing boolean flag expected by modern `login_finished` codec
        _ => vec![1],
    }
}

/// Client -> Server Login Start packet (`0x00` in Login state).
#[derive(Debug, Clone)]
pub struct LoginStartPacket {
    pub username: String,
    pub player_uuid: Option<Uuid>,
}

impl LoginStartPacket {
    pub const PACKET_ID: i32 = 0x00;

    pub fn decode(raw: &[u8], protocol_version: i32) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(raw, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected LoginStart (0x00), got {:#x}",
                packet_id
            )));
        }

        let username = read_string_slice(raw, &mut cursor, 16 * 4)?;
        let mut player_uuid = None;

        if protocol_version >= 764 {
            // 1.20.2+: UUID is always sent directly after username
            if cursor + 16 <= raw.len() {
                player_uuid = Some(read_uuid_slice(raw, &mut cursor)?);
            }
        } else if protocol_version >= 759 {
            // 1.19 - 1.20.1: Optional signature data followed by optional UUID (1.19.3+)
            if cursor < raw.len() {
                let has_sig_data = raw[cursor] != 0;
                cursor += 1;
                if has_sig_data {
                    if cursor + 8 > raw.len() {
                        return Err(ConduitError::Protocol(
                            "Truncated LoginStart timestamp".into(),
                        ));
                    }
                    cursor += 8; // timestamp i64
                    let pub_key_len = read_varint_slice(raw, &mut cursor)? as usize;
                    if cursor + pub_key_len > raw.len() {
                        return Err(ConduitError::Protocol(
                            "Truncated LoginStart public key".into(),
                        ));
                    }
                    cursor += pub_key_len;
                    let sig_len = read_varint_slice(raw, &mut cursor)? as usize;
                    if cursor + sig_len > raw.len() {
                        return Err(ConduitError::Protocol(
                            "Truncated LoginStart signature".into(),
                        ));
                    }
                    cursor += sig_len;
                }
            }

            if protocol_version >= 761 && cursor < raw.len() {
                let has_uuid = raw[cursor] != 0;
                cursor += 1;
                if has_uuid && cursor + 16 <= raw.len() {
                    player_uuid = Some(read_uuid_slice(raw, &mut cursor)?);
                }
            }
        }

        Ok(Self {
            username,
            player_uuid,
        })
    }

    pub fn encode(&self, protocol_version: i32) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(48);
        write_varint(&mut buf, Self::PACKET_ID);
        write_string(&mut buf, &self.username)?;

        if protocol_version >= 764 {
            let uuid = self
                .player_uuid
                .unwrap_or_else(|| GameProfile::offline_uuid(&self.username));
            write_uuid(&mut buf, &uuid);
        } else if protocol_version >= 759 {
            // has_sig_data = false
            buf.push(0);
            if protocol_version >= 761 {
                if let Some(uuid) = &self.player_uuid {
                    buf.push(1);
                    write_uuid(&mut buf, uuid);
                } else {
                    buf.push(0);
                }
            }
        }

        Ok(buf)
    }
}

/// Server -> Client Encryption Request packet (`0x01` in Login state).
#[derive(Debug, Clone)]
pub struct EncryptionRequestPacket {
    pub server_id: String,
    pub public_key: Vec<u8>,
    pub verify_token: Vec<u8>,
    /// Present in 1.20.5+ (protocol >= 766); tells the client whether to contact Mojang session servers.
    pub should_authenticate: bool,
}

impl EncryptionRequestPacket {
    pub const PACKET_ID: i32 = 0x01;

    pub fn new(public_key: Vec<u8>, verify_token: Vec<u8>, should_authenticate: bool) -> Self {
        Self {
            server_id: String::new(),
            public_key,
            verify_token,
            should_authenticate,
        }
    }

    pub fn encode(&self, protocol_version: i32) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(
            self.server_id.len() + self.public_key.len() + self.verify_token.len() + 16,
        );
        write_varint(&mut buf, Self::PACKET_ID);
        write_string(&mut buf, &self.server_id)?;

        let pub_len = i32::try_from(self.public_key.len())
            .map_err(|_| ConduitError::Protocol("Public key exceeds VarInt length".into()))?;
        write_varint(&mut buf, pub_len);
        buf.extend_from_slice(&self.public_key);

        let token_len = i32::try_from(self.verify_token.len())
            .map_err(|_| ConduitError::Protocol("Verify token exceeds VarInt length".into()))?;
        write_varint(&mut buf, token_len);
        buf.extend_from_slice(&self.verify_token);

        if protocol_version >= 766 {
            buf.push(u8::from(self.should_authenticate));
        }

        Ok(buf)
    }

    pub fn decode(raw: &[u8], protocol_version: i32) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(raw, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected EncryptionRequest (0x01), got {:#x}",
                packet_id
            )));
        }

        let server_id = read_string_slice(raw, &mut cursor, 20 * 4)?;

        let pub_len = read_varint_slice(raw, &mut cursor)?;
        if pub_len < 0 || cursor + (pub_len as usize) > raw.len() {
            return Err(ConduitError::Protocol(
                "Invalid public key length in EncryptionRequest".into(),
            ));
        }
        let public_key = raw[cursor..cursor + (pub_len as usize)].to_vec();
        cursor += pub_len as usize;

        let token_len = read_varint_slice(raw, &mut cursor)?;
        if token_len < 0 || cursor + (token_len as usize) > raw.len() {
            return Err(ConduitError::Protocol(
                "Invalid verify token length in EncryptionRequest".into(),
            ));
        }
        let verify_token = raw[cursor..cursor + (token_len as usize)].to_vec();
        cursor += token_len as usize;

        let should_authenticate = if protocol_version >= 766 && cursor < raw.len() {
            raw[cursor] != 0
        } else {
            true
        };

        Ok(Self {
            server_id,
            public_key,
            verify_token,
            should_authenticate,
        })
    }
}

/// Client -> Server Encryption Response packet (`0x01` in Login state).
#[derive(Debug, Clone)]
pub struct EncryptionResponsePacket {
    pub shared_secret: Vec<u8>,
    pub verify_token: Vec<u8>,
}

impl EncryptionResponsePacket {
    pub const PACKET_ID: i32 = 0x01;

    pub fn decode(raw: &[u8], protocol_version: i32) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(raw, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected EncryptionResponse (0x01), got {:#x}",
                packet_id
            )));
        }

        let secret_len = read_varint_slice(raw, &mut cursor)?;
        if secret_len <= 0 || cursor + (secret_len as usize) > raw.len() {
            return Err(ConduitError::Protocol(
                "Invalid shared secret length in EncryptionResponse".into(),
            ));
        }
        let shared_secret = raw[cursor..cursor + (secret_len as usize)].to_vec();
        cursor += secret_len as usize;

        // In 1.19 - 1.19.2 (759..=760), a `has_verify_token` boolean precedes the token
        if (759..=760).contains(&protocol_version) {
            if cursor >= raw.len() {
                return Err(ConduitError::Protocol(
                    "Truncated EncryptionResponse verify token flag".into(),
                ));
            }
            let has_verify_token = raw[cursor] != 0;
            cursor += 1;
            if !has_verify_token {
                return Err(ConduitError::Protocol(
                    "Signed EncryptionResponse without verify token is unsupported".into(),
                ));
            }
        }

        let token_len = read_varint_slice(raw, &mut cursor)?;
        if token_len <= 0 || cursor + (token_len as usize) > raw.len() {
            return Err(ConduitError::Protocol(
                "Invalid verify token length in EncryptionResponse".into(),
            ));
        }
        let verify_token = raw[cursor..cursor + (token_len as usize)].to_vec();

        Ok(Self {
            shared_secret,
            verify_token,
        })
    }

    pub fn encode(&self, protocol_version: i32) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(self.shared_secret.len() + self.verify_token.len() + 12);
        write_varint(&mut buf, Self::PACKET_ID);

        let secret_len = i32::try_from(self.shared_secret.len())
            .map_err(|_| ConduitError::Protocol("Shared secret exceeds VarInt length".into()))?;
        write_varint(&mut buf, secret_len);
        buf.extend_from_slice(&self.shared_secret);

        if (759..=760).contains(&protocol_version) {
            buf.push(1); // has_verify_token = true
        }

        let token_len = i32::try_from(self.verify_token.len())
            .map_err(|_| ConduitError::Protocol("Verify token exceeds VarInt length".into()))?;
        write_varint(&mut buf, token_len);
        buf.extend_from_slice(&self.verify_token);

        Ok(buf)
    }
}

/// Server -> Client Set Compression packet (`0x03` in Login state).
#[derive(Debug, Clone, Copy)]
pub struct SetCompressionPacket {
    pub threshold: i32,
}

impl SetCompressionPacket {
    pub const PACKET_ID: i32 = 0x03;

    pub fn new(threshold: i32) -> Self {
        Self { threshold }
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(raw, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected SetCompression (0x03), got {:#x}",
                packet_id
            )));
        }
        let threshold = read_varint_slice(raw, &mut cursor)?;
        Ok(Self { threshold })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(6);
        write_varint(&mut buf, Self::PACKET_ID);
        write_varint(&mut buf, self.threshold);
        buf
    }
}

/// Server -> Client Login Plugin Request (`0x04` in Login state, 1.13+).
#[derive(Debug, Clone)]
pub struct LoginPluginRequestPacket {
    pub message_id: i32,
    pub channel: String,
    pub data: Vec<u8>,
}

impl LoginPluginRequestPacket {
    pub const PACKET_ID: i32 = 0x04;

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(raw, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected LoginPluginRequest (0x04), got {:#x}",
                packet_id
            )));
        }
        let message_id = read_varint_slice(raw, &mut cursor)?;
        let channel = read_string_slice(raw, &mut cursor, DEFAULT_MAX_STRING_BYTES)?;
        let data = raw[cursor..].to_vec();

        Ok(Self {
            message_id,
            channel,
            data,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(self.channel.len() + self.data.len() + 10);
        write_varint(&mut buf, Self::PACKET_ID);
        write_varint(&mut buf, self.message_id);
        write_string(&mut buf, &self.channel)?;
        buf.extend_from_slice(&self.data);
        Ok(buf)
    }
}

/// Client -> Server Login Plugin Response (`0x02` in Login state, 1.13+).
#[derive(Debug, Clone)]
pub struct LoginPluginResponsePacket {
    pub message_id: i32,
    pub successful: bool,
    pub data: Vec<u8>,
}

impl LoginPluginResponsePacket {
    pub const PACKET_ID: i32 = 0x02;

    pub fn understood(message_id: i32, data: Vec<u8>) -> Self {
        Self {
            message_id,
            successful: true,
            data,
        }
    }

    pub fn not_understood(message_id: i32) -> Self {
        Self {
            message_id,
            successful: false,
            data: Vec::new(),
        }
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(raw, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected LoginPluginResponse (0x02), got {:#x}",
                packet_id
            )));
        }
        let message_id = read_varint_slice(raw, &mut cursor)?;
        if cursor >= raw.len() {
            return Err(ConduitError::Protocol(
                "Truncated LoginPluginResponse status flag".into(),
            ));
        }
        let successful = raw[cursor] != 0;
        cursor += 1;
        let data = if successful {
            raw[cursor..].to_vec()
        } else {
            Vec::new()
        };

        Ok(Self {
            message_id,
            successful,
            data,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.data.len() + 8);
        write_varint(&mut buf, Self::PACKET_ID);
        write_varint(&mut buf, self.message_id);
        buf.push(u8::from(self.successful));
        if self.successful {
            buf.extend_from_slice(&self.data);
        }
        buf
    }
}

/// Server -> Client Login Success / Login Finished packet (`0x02` in Login state).
#[derive(Debug, Clone)]
pub struct LoginSuccessPacket {
    pub profile: GameProfile,
}

impl LoginSuccessPacket {
    pub const PACKET_ID: i32 = 0x02;

    pub fn new(profile: GameProfile) -> Self {
        Self { profile }
    }

    pub fn decode(raw: &[u8], protocol_version: i32) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(raw, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected LoginSuccess (0x02), got {:#x}",
                packet_id
            )));
        }

        let id = if protocol_version >= 735 {
            read_uuid_slice(raw, &mut cursor)?
        } else {
            let uuid_str = read_string_slice(raw, &mut cursor, 64)?;
            Uuid::parse_str(&uuid_str).map_err(|e| {
                ConduitError::Protocol(format!("Invalid UUID in LoginSuccess: {}", e))
            })?
        };

        let name = read_string_slice(raw, &mut cursor, 16 * 4)?;
        let mut properties = Vec::new();

        if protocol_version >= 759 && cursor < raw.len() {
            let prop_count = read_varint_slice(raw, &mut cursor)? as usize;
            if prop_count > 64 {
                return Err(ConduitError::Protocol("Too many profile properties".into()));
            }
            properties.reserve(prop_count);

            for _ in 0..prop_count {
                let prop_name = read_string_slice(raw, &mut cursor, DEFAULT_MAX_STRING_BYTES)?;
                let prop_value = read_string_slice(raw, &mut cursor, DEFAULT_MAX_STRING_BYTES)?;
                if cursor >= raw.len() {
                    return Err(ConduitError::Protocol(
                        "Truncated property signature flag".into(),
                    ));
                }
                let is_signed = raw[cursor] != 0;
                cursor += 1;
                let signature = if is_signed {
                    Some(read_string_slice(
                        raw,
                        &mut cursor,
                        DEFAULT_MAX_STRING_BYTES,
                    )?)
                } else {
                    None
                };

                properties.push(ProfileProperty {
                    name: prop_name,
                    value: prop_value,
                    signature,
                });
            }
        }

        // Automatically learn any version-specific trailing wire bytes from backend servers
        record_login_success_suffix(protocol_version, &raw[cursor..]);

        Ok(Self {
            profile: GameProfile {
                id,
                name,
                properties,
            },
        })
    }

    pub fn encode(&self, protocol_version: i32) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(64);
        write_varint(&mut buf, Self::PACKET_ID);

        if protocol_version >= 735 {
            write_uuid(&mut buf, &self.profile.id);
        } else {
            write_string(&mut buf, &self.profile.id.hyphenated().to_string())?;
        }

        write_string(&mut buf, &self.profile.name)?;

        if protocol_version >= 759 {
            write_varint(&mut buf, self.profile.properties.len() as i32);
            for prop in &self.profile.properties {
                write_string(&mut buf, &prop.name)?;
                write_string(&mut buf, &prop.value)?;
                if let Some(sig) = &prop.signature {
                    buf.push(1);
                    write_string(&mut buf, sig)?;
                } else {
                    buf.push(0);
                }
            }
        }

        buf.extend_from_slice(&resolve_login_success_suffix(protocol_version));

        Ok(buf)
    }
}

/// Client -> Server Login Acknowledged packet (`0x03` in Login state, 1.20.2+ / protocol >= 764).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoginAcknowledgedPacket;

impl LoginAcknowledgedPacket {
    pub const PACKET_ID: i32 = 0x03;

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(raw, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected LoginAcknowledged (0x03), got {:#x}",
                packet_id
            )));
        }
        Ok(Self)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(2);
        write_varint(&mut buf, Self::PACKET_ID);
        buf
    }
}

/// Server -> Client Login Disconnect packet (`0x00` in Login state).
#[derive(Debug, Clone)]
pub struct LoginDisconnectPacket {
    pub reason_json: String,
}

impl LoginDisconnectPacket {
    pub const PACKET_ID: i32 = 0x00;

    pub fn new(plain_or_legacy_text: &str) -> Self {
        let translated = ConduitConfig::translate_colors(plain_or_legacy_text);
        let escaped = translated
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r");
        Self {
            reason_json: format!(r#"{{"text":"{}"}}"#, escaped),
        }
    }

    /// Convenience constructor that translates `&` color codes into a `LoginDisconnectPacket`.
    pub fn from_legacy_text(text: &str) -> Result<Self> {
        Ok(Self::new(text))
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(raw, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected LoginDisconnect (0x00), got {:#x}",
                packet_id
            )));
        }
        let reason_json = read_string_slice(raw, &mut cursor, DEFAULT_MAX_STRING_BYTES)?;
        Ok(Self { reason_json })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(self.reason_json.len() + 8);
        write_varint(&mut buf, Self::PACKET_ID);
        write_string(&mut buf, &self.reason_json)?;
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_start_and_success_across_versions() {
        let uuid = Uuid::new_v4();
        let start = LoginStartPacket {
            username: "Notch".into(),
            player_uuid: Some(uuid),
        };

        let raw_modern = start.encode(767).unwrap();
        let decoded_modern = LoginStartPacket::decode(&raw_modern, 767).unwrap();
        assert_eq!(decoded_modern.username, "Notch");
        assert_eq!(decoded_modern.player_uuid, Some(uuid));

        let success = LoginSuccessPacket::new(GameProfile::offline("Notch"));

        // 1.20.5 - 1.21.1 (766..=767) includes trailing strictErrorHandling byte
        let raw_767 = success.encode(767).unwrap();
        // 1.21.2+ (768..=774) omits strictErrorHandling byte
        let raw_768 = success.encode(768).unwrap();
        assert_eq!(raw_767.len(), raw_768.len() + 1);

        // 26.x+ (775+) includes trailing flag byte
        let raw_775 = success.encode(775).unwrap();
        assert_eq!(raw_775.len(), raw_768.len() + 1);

        let decoded_768 = LoginSuccessPacket::decode(&raw_768, 768).unwrap();
        assert_eq!(decoded_768.profile.name, "Notch");
    }

    #[test]
    fn encryption_request_and_response_roundtrip() {
        let req = EncryptionRequestPacket::new(
            vec![0x30, 0x82, 0x01],
            vec![0xAA, 0xBB, 0xCC, 0xDD],
            true,
        );
        let encoded_req = req.encode(768).unwrap();
        let decoded_req = EncryptionRequestPacket::decode(&encoded_req, 768).unwrap();
        assert_eq!(decoded_req.public_key, vec![0x30, 0x82, 0x01]);
        assert_eq!(decoded_req.verify_token, vec![0xAA, 0xBB, 0xCC, 0xDD]);
        assert!(decoded_req.should_authenticate);

        let resp = EncryptionResponsePacket {
            shared_secret: vec![0x11; 128],
            verify_token: vec![0x22; 128],
        };
        for proto in [47, 760, 768] {
            let encoded_resp = resp.encode(proto).unwrap();
            let decoded_resp = EncryptionResponsePacket::decode(&encoded_resp, proto).unwrap();
            assert_eq!(decoded_resp.shared_secret, vec![0x11; 128]);
            assert_eq!(decoded_resp.verify_token, vec![0x22; 128]);
        }
    }

    #[test]
    fn set_compression_and_disconnect_roundtrip() {
        let comp = SetCompressionPacket::new(256);
        let decoded_comp = SetCompressionPacket::decode(&comp.encode()).unwrap();
        assert_eq!(decoded_comp.threshold, 256);

        let ack_raw = LoginAcknowledgedPacket.encode();
        assert!(LoginAcknowledgedPacket::decode(&ack_raw).is_ok());

        let disc_raw = LoginDisconnectPacket::from_legacy_text("&cDisconnected by Conduit")
            .unwrap()
            .encode()
            .unwrap();
        let disc_decoded = LoginDisconnectPacket::decode(&disc_raw).unwrap();
        assert!(disc_decoded.reason_json.contains("Disconnected by Conduit"));
    }
}