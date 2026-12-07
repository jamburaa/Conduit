use crate::varint::{read_string_slice, read_varint_slice, write_string, write_varint};
use conduit_core::{ConduitError, Result};

/// Target connection state requested by the client in the Handshake packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextState {
    /// Server list ping / MOTD request (`1`).
    Status,
    /// Player login sequence (`2`).
    Login,
    /// Minecraft 1.20.5+ cookie-based server transfer (`3`).
    Transfer,
}

impl NextState {
    pub fn from_i32(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::Status),
            2 => Ok(Self::Login),
            3 => Ok(Self::Transfer),
            other => Err(ConduitError::Protocol(format!(
                "Invalid handshake next_state: {}",
                other
            ))),
        }
    }

    #[inline]
    pub fn as_i32(self) -> i32 {
        match self {
            Self::Status => 1,
            Self::Login => 2,
            Self::Transfer => 3,
        }
    }
}

/// Serverbound Handshake packet (`0x00` in Handshaking state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakePacket {
    pub protocol_version: i32,
    pub server_address: String,
    pub server_port: u16,
    pub next_state: NextState,
}

impl HandshakePacket {
    pub const PACKET_ID: i32 = 0x00;

    /// Maximum string length allowed for `server_address` (accommodates Forge markers & forwarding).
    pub const MAX_ADDRESS_LEN: usize = 255;

    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut cursor = 0;
        let packet_id = read_varint_slice(payload, &mut cursor)?;
        if packet_id != Self::PACKET_ID {
            return Err(ConduitError::Protocol(format!(
                "Expected Handshake packet (0x00), got {:#x}",
                packet_id
            )));
        }

        let protocol_version = read_varint_slice(payload, &mut cursor)?;
        if protocol_version < 0 {
            return Err(ConduitError::Protocol(format!(
                "Negative protocol version in handshake: {}",
                protocol_version
            )));
        }

        let server_address = read_string_slice(payload, &mut cursor, Self::MAX_ADDRESS_LEN)?;

        if cursor + 2 > payload.len() {
            return Err(ConduitError::Protocol(
                "Handshake packet truncated before server_port".into(),
            ));
        }
        let server_port = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]);
        cursor += 2;

        let next_state_raw = read_varint_slice(payload, &mut cursor)?;
        let next_state = NextState::from_i32(next_state_raw)?;

        Ok(Self {
            protocol_version,
            server_address,
            server_port,
            next_state,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(self.server_address.len() + 16);
        write_varint(&mut buf, Self::PACKET_ID);
        write_varint(&mut buf, self.protocol_version);
        write_string(&mut buf, &self.server_address)?;
        buf.extend_from_slice(&self.server_port.to_be_bytes());
        write_varint(&mut buf, self.next_state.as_i32());
        Ok(buf)
    }

    /// Extracts the normalized hostname used by the client for forced-host routing.
    ///
    /// Strips any null-delimited suffixes (such as `\0FML\0` or spoofed forwarding data)
    /// and trailing DNS root dots (`.`).
    pub fn clean_virtual_host(&self) -> String {
        let base = self
            .server_address
            .split('\0')
            .next()
            .unwrap_or(&self.server_address);
        base.trim_end_matches('.').to_ascii_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_encode_decode_roundtrip() {
        let original = HandshakePacket {
            protocol_version: 767,
            server_address: "Survival.Example.COM.".to_string(),
            server_port: 25565,
            next_state: NextState::Login,
        };

        let encoded = original.encode().unwrap();
        let decoded = HandshakePacket::decode(&encoded).unwrap();

        assert_eq!(decoded, original);
        assert_eq!(decoded.clean_virtual_host(), "survival.example.com");
    }

    #[test]
    fn strips_forge_marker_from_virtual_host() {
        let pkt = HandshakePacket {
            protocol_version: 340,
            server_address: "play.example.com\0FML\0".to_string(),
            server_port: 25565,
            next_state: NextState::Login,
        };

        assert_eq!(pkt.clean_virtual_host(), "play.example.com");
    }
}