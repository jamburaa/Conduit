use crate::varint::{read_string_slice, read_varint_slice, write_string, write_varint};
use conduit_core::{ConduitError, Result};

/// Bidirectional KeepAlive packet used both during active play and Micro-Limbo verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepAlivePacket {
    pub id: i64,
}

impl KeepAlivePacket {
    pub fn new(id: i64) -> Self {
        Self { id }
    }

    /// Returns the clientbound KeepAlive packet ID for the given protocol version.
    pub fn clientbound_id(protocol_version: i32) -> i32 {
        match protocol_version {
            ..=106 => 0x00,        // 1.8.x
            107..=334 => 0x1F,     // 1.9 - 1.11.2
            335..=389 => 0x1F,     // 1.12 - 1.12.2
            390..=471 => 0x21,     // 1.13 - 1.13.2
            472..=572 => 0x20,     // 1.14 - 1.14.4
            573..=734 => 0x21,     // 1.15 - 1.15.2
            735..=754 => 0x20,     // 1.16 - 1.16.5
            755..=758 => 0x21,     // 1.17 - 1.18.2
            759..=760 => 0x1E,     // 1.19 - 1.19.2
            761 => 0x20,           // 1.19.3
            762..=763 => 0x23,     // 1.19.4 - 1.20.1
            764..=765 => 0x24,     // 1.20.2 - 1.20.4
            766..=767 => 0x26,     // 1.20.5 - 1.21.1
            _ => 0x27,             // 1.21.2+
        }
    }

    /// Encodes a clientbound KeepAlive packet matching the client's protocol version.
    pub fn encode_clientbound(&self, protocol_version: i32) -> Vec<u8> {
        let mut buf = Vec::with_capacity(10);
        write_varint(&mut buf, Self::clientbound_id(protocol_version));

        if protocol_version >= 340 {
            // Minecraft 1.12.2+ uses an 8-byte big-endian i64
            buf.extend_from_slice(&self.id.to_be_bytes());
        } else {
            // Minecraft 1.8 - 1.12.1 uses a VarInt i32
            write_varint(&mut buf, self.id as i32);
        }

        buf
    }

    /// Attempts to decode a serverbound KeepAlive payload (excluding the packet ID).
    pub fn decode_payload(payload_after_id: &[u8], protocol_version: i32) -> Result<Self> {
        if protocol_version >= 340 {
            if payload_after_id.len() < 8 {
                return Err(ConduitError::Protocol(
                    "KeepAlive payload shorter than 8 bytes".into(),
                ));
            }
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&payload_after_id[..8]);
            Ok(Self {
                id: i64::from_be_bytes(bytes),
            })
        } else {
            let mut cursor = 0;
            let id = read_varint_slice(payload_after_id, &mut cursor)? as i64;
            Ok(Self { id })
        }
    }
}

/// Client brand identification extracted from `minecraft:brand` / `MC|Brand` plugin messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientBrandPacket {
    pub brand: String,
}

impl ClientBrandPacket {
    /// Decodes a brand string from a serverbound Plugin Message payload (after channel name).
    pub fn decode_brand_data(data: &[u8]) -> Result<Self> {
        let mut cursor = 0;
        let brand = read_string_slice(data, &mut cursor, 256)?;
        if brand.trim().is_empty() {
            return Err(ConduitError::Protocol("Empty client brand string".into()));
        }
        Ok(Self { brand })
    }

    /// Checks whether the channel name corresponds to Minecraft's client brand channel.
    #[inline]
    pub fn is_brand_channel(channel: &str) -> bool {
        channel == "minecraft:brand" || channel == "MC|Brand"
    }
}

/// Player position update decoded during Micro-Limbo gravity verification.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PlayerPositionPacket {
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub on_ground: bool,
}

impl PlayerPositionPacket {
    /// Decodes the 25-byte position block (`[x: f64][y: f64][z: f64][on_ground/flags: u8]`)
    /// from a `SetPlayerPosition` or `SetPlayerPositionAndRotation` payload after the packet ID.
    pub fn decode_xyz_flags(payload_after_id: &[u8]) -> Result<Self> {
        if payload_after_id.len() < 25 {
            return Err(ConduitError::Protocol(
                "PlayerPosition payload shorter than 25 bytes".into(),
            ));
        }

        let x = f64::from_be_bytes(payload_after_id[0..8].try_into().unwrap());
        let y = f64::from_be_bytes(payload_after_id[8..16].try_into().unwrap());
        let z = f64::from_be_bytes(payload_after_id[16..24].try_into().unwrap());

        if !x.is_finite() || !y.is_finite() || !z.is_finite() {
            return Err(ConduitError::Protocol(
                "Non-finite coordinates in PlayerPosition packet".into(),
            ));
        }

        // In 1.8 - 1.21.1 this byte is a boolean (0 or 1); in 1.21.2+ bit 0x01 is `on_ground`.
        let on_ground = (payload_after_id[24] & 0x01) != 0;

        Ok(Self { x, y, z, on_ground })
    }
}

/// Clientbound system chat message packet used to display clean status messages in Micro-Limbo.
#[derive(Debug, Clone)]
pub struct ServerChatMessagePacket {
    pub text: String,
    pub overlay: bool,
}

impl ServerChatMessagePacket {
    pub fn new(text: impl Into<String>, overlay: bool) -> Self {
        Self {
            text: text.into(),
            overlay,
        }
    }

    /// Encodes a JSON-based system chat message packet for `protocol_version`.
    pub fn encode(&self, protocol_version: i32) -> Result<Vec<u8>> {
        let json = serde_json::json!({ "text": self.text }).to_string();
        let mut buf = Vec::with_capacity(json.len() + 24);

        if protocol_version < 759 {
            // Minecraft 1.8 - 1.18.2: Chat Message (JSON + position byte)
            let packet_id = match protocol_version {
                ..=106 => 0x02,
                107..=389 => 0x0F,
                390..=572 => 0x0E,
                573..=734 => 0x0F,
                735..=754 => 0x0E,
                _ => 0x0F,
            };
            write_varint(&mut buf, packet_id);
            write_string(&mut buf, &json)?;
            // Position: 1 = system chat message, 2 = action bar (overlay)
            buf.push(if self.overlay { 2 } else { 1 });

            // Minecraft 1.16 - 1.18.2 requires a 16-byte sender UUID (all zeroes for system)
            if protocol_version >= 735 {
                buf.extend_from_slice(&[0u8; 16]);
            }
        } else if protocol_version < 765 {
            // Minecraft 1.19 - 1.20.3: System Chat Message (JSON string + overlay bool)
            let packet_id = match protocol_version {
                759..=760 => 0x5F,
                761 => 0x60,
                762..=763 => 0x64,
                _ => 0x67,
            };
            write_varint(&mut buf, packet_id);
            write_string(&mut buf, &json)?;
            buf.push(u8::from(self.overlay));
        } else {
            // Minecraft 1.20.4+: System Chat Message (NBT Text Component + overlay bool)
            let packet_id = match protocol_version {
                765 => 0x69,
                766..=767 => 0x6C,
                _ => 0x73,
            };
            write_varint(&mut buf, packet_id);
            encode_nbt_string_component(&mut buf, &self.text, protocol_version >= 764)?;
            buf.push(u8::from(self.overlay));
        }

        Ok(buf)
    }
}

/// Clientbound Disconnect packet sent when kicking a player during Play or Micro-Limbo state.
#[derive(Debug, Clone)]
pub struct PlayDisconnectPacket {
    pub reason_text: String,
}

impl PlayDisconnectPacket {
    pub fn new(reason_text: impl Into<String>) -> Self {
        Self {
            reason_text: reason_text.into(),
        }
    }

    pub fn encode(&self, protocol_version: i32) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(self.reason_text.len() + 32);

        let packet_id = match protocol_version {
            ..=106 => 0x40,
            107..=389 => 0x1A,
            390..=471 => 0x1B,
            472..=572 => 0x1A,
            573..=734 => 0x1B,
            735..=754 => 0x19,
            755..=758 => 0x1A,
            759..=760 => 0x17,
            761 => 0x19,
            762..=763 => 0x1A,
            764..=765 => 0x1B,
            766..=767 => 0x1D,
            _ => 0x1D,
        };

        write_varint(&mut buf, packet_id);

        if protocol_version >= 765 {
            encode_nbt_string_component(&mut buf, &self.reason_text, true)?;
        } else {
            let json = serde_json::json!({ "text": self.reason_text }).to_string();
            write_string(&mut buf, &json)?;
        }

        Ok(buf)
    }
}

/// Encodes a minimal NBT String tag (`TAG_String = 0x08`) for modern Minecraft text components.
///
/// Starting in 1.20.2 (protocol 764), network NBT omits the root tag name.
fn encode_nbt_string_component(buf: &mut Vec<u8>, text: &str, nameless_root: bool) -> Result<()> {
    let bytes = text.as_bytes();
    let len = u16::try_from(bytes.len())
        .map_err(|_| ConduitError::Protocol("NBT text component exceeds 65535 bytes".into()))?;

    buf.push(0x08); // TAG_String
    if !nameless_root {
        buf.extend_from_slice(&0u16.to_be_bytes());
    }
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_alive_encodes_for_legacy_and_modern() {
        let ka = KeepAlivePacket::new(42);
        let legacy = ka.encode_clientbound(47);
        assert_eq!(legacy, vec![0x00, 42]);

        let modern = ka.encode_clientbound(767);
        assert_eq!(modern.len(), 9);
        assert_eq!(modern[0], 0x26);
    }

    #[test]
    fn decodes_player_position_xyz_flags() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&10.5f64.to_be_bytes());
        raw.extend_from_slice(&63.92f64.to_be_bytes());
        raw.extend_from_slice(&(-4.0f64).to_be_bytes());
        raw.push(0x00); // falling (not on ground)

        let pos = PlayerPositionPacket::decode_xyz_flags(&raw).unwrap();
        assert!((pos.x - 10.5).abs() < f64::EPSILON);
        assert!((pos.y - 63.92).abs() < f64::EPSILON);
        assert!((pos.z - (-4.0)).abs() < f64::EPSILON);
        assert!(!pos.on_ground);
    }
}