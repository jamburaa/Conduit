use crate::varint::{read_string_slice, read_varint_slice, write_string, write_varint, DEFAULT_MAX_STRING_BYTES};
use conduit_core::{ConduitError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use tracing::warn;

/// Serverbound Status Request packet (`0x00` in Status state).
#[derive(Debug, Clone, Default)]
pub struct StatusRequestPacket;

impl StatusRequestPacket {
    pub const PACKET_ID: i32 = 0x00;

    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(payload, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected StatusRequest (0x00), got {:#x}",
                packet_id
            )));
        }
        Ok(Self)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(1);
        write_varint(&mut buf, Self::PACKET_ID);
        buf
    }
}

/// JSON payload returned inside a `StatusResponsePacket` for the multiplayer server list.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerStatus {
    pub version: VersionInfo,
    pub players: PlayersInfo,
    pub description: DescriptionInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub favicon: Option<String>,
    #[serde(rename = "enforcesSecureChat", skip_serializing_if = "Option::is_none")]
    pub enforces_secure_chat: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionInfo {
    pub name: String,
    pub protocol: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlayersInfo {
    pub max: i32,
    pub online: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample: Vec<PlayerSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlayerSample {
    pub name: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DescriptionInfo {
    pub text: String,
}

impl ServerStatus {
    pub fn new(
        version_name: impl Into<String>,
        protocol: i32,
        max_players: i32,
        online_players: i32,
        motd: impl Into<String>,
        favicon: Option<String>,
    ) -> Self {
        Self {
            version: VersionInfo {
                name: version_name.into(),
                protocol,
            },
            players: PlayersInfo {
                max: max_players,
                online: online_players,
                sample: Vec::new(),
            },
            description: DescriptionInfo { text: motd.into() },
            favicon,
            enforces_secure_chat: Some(false),
        }
    }
}

/// Clientbound Status Response packet (`0x00` in Status state).
#[derive(Debug, Clone)]
pub struct StatusResponsePacket {
    pub json_response: String,
}

impl StatusResponsePacket {
    pub const PACKET_ID: i32 = 0x00;

    pub fn from_status(status: &ServerStatus) -> Result<Self> {
        let json_response = serde_json::to_string(status)?;
        Ok(Self { json_response })
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(payload, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected StatusResponse (0x00), got {:#x}",
                packet_id
            )));
        }
        let json_response = read_string_slice(payload, &mut cursor, DEFAULT_MAX_STRING_BYTES)?;
        Ok(Self { json_response })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(self.json_response.len() + 6);
        write_varint(&mut buf, Self::PACKET_ID);
        write_string(&mut buf, &self.json_response)?;
        Ok(buf)
    }
}

/// Serverbound Ping Request packet (`0x01` in Status state).
#[derive(Debug, Clone, Copy)]
pub struct PingRequestPacket {
    pub timestamp: i64,
}

impl PingRequestPacket {
    pub const PACKET_ID: i32 = 0x01;

    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(payload, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected PingRequest (0x01), got {:#x}",
                packet_id
            )));
        }

        if cursor + 8 > payload.len() {
            return Err(ConduitError::Protocol(
                "PingRequest packet missing 8-byte timestamp".into(),
            ));
        }

        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&payload[cursor..cursor + 8]);
        Ok(Self {
            timestamp: i64::from_be_bytes(bytes),
        })
    }
}

/// Clientbound Pong Response packet (`0x01` in Status state).
#[derive(Debug, Clone, Copy)]
pub struct PongResponsePacket {
    pub timestamp: i64,
}

impl PongResponsePacket {
    pub const PACKET_ID: i32 = 0x01;

    pub fn new(timestamp: i64) -> Self {
        Self { timestamp }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(9);
        write_varint(&mut buf, Self::PACKET_ID);
        buf.extend_from_slice(&self.timestamp.to_be_bytes());
        buf
    }
}

/// Loads a PNG icon file from `path` and encodes it as a Minecraft-compatible
/// `data:image/png;base64,<data>` URI. Returns `None` if empty, missing, or invalid.
pub fn load_favicon_data_uri<P: AsRef<Path>>(path: P) -> Option<String> {
    let path = path.as_ref();
    if path.as_os_str().is_empty() || !path.exists() {
        return None;
    }

    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            warn!("Failed to read server favicon '{}': {}", path.display(), e);
            return None;
        }
    };

    // Validate standard 8-byte PNG signature
    const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 8 || &bytes[0..8] != PNG_MAGIC {
        warn!(
            "Favicon '{}' is not a valid PNG image; skipping",
            path.display()
        );
        return None;
    }

    Some(format!("data:image/png;base64,{}", encode_base64(&bytes)))
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);

    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 { chunk[1] as usize } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as usize } else { 0 };

        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);

        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        } else {
            out.push('=');
        }

        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3f] as char);
        } else {
            out.push('=');
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_response_and_pong_roundtrip() {
        let status = ServerStatus::new("Conduit", 767, 500, 12, "§aA Proxy Server", None);
        let packet = StatusResponsePacket::from_status(&status).unwrap();
        let encoded = packet.encode().unwrap();
        let decoded = StatusResponsePacket::decode(&encoded).unwrap();

        assert!(decoded.json_response.contains("A Proxy Server"));
        assert!(decoded.json_response.contains("\"max\":500"));

        let pong = PongResponsePacket::new(123456789).encode();
        assert_eq!(pong.len(), 9);
        assert_eq!(pong[0], 0x01);
    }
}