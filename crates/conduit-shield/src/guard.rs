use conduit_core::{ConduitError, Result};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Maximum valid byte size for an initial Minecraft Handshake wire frame.
///
/// A valid Handshake packet contains:
/// - Packet ID `0x00` (1 byte)
/// - Protocol Version VarInt (up to 5 bytes)
/// - Server Address String (up to 2-byte VarInt length + 255 UTF-8 bytes)
/// - Server Port `u16` (2 bytes)
/// - Next State VarInt (1 byte)
/// Even with Forge/FML or legacy forwarding markers, a legitimate first frame never exceeds 512 bytes.
const MAX_INITIAL_HANDSHAKE_FRAME: usize = 512;

/// Minimum valid byte size for a Minecraft Handshake frame (`id` + `proto` + `len` + `1-char host` + `port` + `state`).
const MIN_INITIAL_HANDSHAKE_FRAME: usize = 6;

/// Maximum time allowed for a newly accepted TCP socket to transmit its initial handshake bytes.
const INITIAL_PEEK_TIMEOUT: Duration = Duration::from_secs(3);

/// Classification of the first bytes arriving on a newly accepted TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialProbe {
    /// Standard modern Minecraft Handshake (`0x00`) with `next_state = 1` (Status / MOTD ping).
    StatusPing { protocol_version: i32 },
    /// Standard modern Minecraft Handshake (`0x00`) with `next_state = 2` (Login) or `3` (Transfer).
    LoginOrTransfer { protocol_version: i32 },
    /// Legacy pre-1.7 Minecraft server list ping (`0xFE`).
    LegacyPing,
}

/// Zero-allocation raw TCP pre-handshake filter.
///
/// Inspects incoming socket buffers on the stack via `peek()` before allocating any
/// packet buffers or protocol state, dropping HTTP scanners, TLS probes, Slowloris bots,
/// and malformed handshake floods in nanoseconds.
#[derive(Debug, Clone)]
pub struct RawTcpGuard {
    enabled: bool,
}

impl RawTcpGuard {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    /// Peeks at the initial bytes of `stream` without consuming them from the kernel buffer.
    pub async fn inspect_initial_stream(&self, stream: &TcpStream) -> Result<InitialProbe> {
        let mut stack_buf = [0u8; 64];

        let n = timeout(INITIAL_PEEK_TIMEOUT, stream.peek(&mut stack_buf))
            .await
            .map_err(|_| ConduitError::Timeout)?
            .map_err(ConduitError::Io)?;

        if n == 0 {
            return Err(ConduitError::ConnectionClosed);
        }

        let sample = &stack_buf[..n];

        // Legacy Minecraft 1.4 - 1.6 Server List Ping starts with 0xFE
        if sample[0] == 0xFE {
            return Ok(InitialProbe::LegacyPing);
        }

        if self.enabled {
            Self::reject_non_minecraft_signatures(sample)?;
        }

        Self::validate_handshake_header(sample, self.enabled)
    }

    /// Immediately rejects common non-Minecraft protocol probes (HTTP, TLS, SSH, PROXY v2 junk).
    #[inline]
    fn reject_non_minecraft_signatures(buf: &[u8]) -> Result<()> {
        if buf.starts_with(b"GET ")
            || buf.starts_with(b"POST ")
            || buf.starts_with(b"HEAD ")
            || buf.starts_with(b"PUT ")
            || buf.starts_with(b"OPTIONS ")
            || buf.starts_with(b"SSH-")
        {
            return Err(ConduitError::Shield(
                "Rejected non-Minecraft plaintext protocol probe".into(),
            ));
        }

        // TLS ClientHello (`0x16 0x03 0x01..0x04`)
        if buf.len() >= 3 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
            return Err(ConduitError::Shield(
                "Rejected TLS handshake on raw Minecraft port".into(),
            ));
        }

        Ok(())
    }

    /// Validates the outer VarInt frame length, packet ID, and protocol version on the stack.
    fn validate_handshake_header(buf: &[u8], strict: bool) -> Result<InitialProbe> {
        let mut cursor = 0usize;

        // 1. Decode outer packet length VarInt
        let (frame_len, len_bytes) = match read_stack_varint(buf, &mut cursor) {
            Ok(v) => v,
            Err(StackVarIntError::Incomplete) => {
                // Socket only delivered partial VarInt bytes so far; let full PacketReader handle it.
                return Ok(InitialProbe::LoginOrTransfer {
                    protocol_version: 0,
                });
            }
            Err(StackVarIntError::Invalid) => {
                return Err(ConduitError::Shield(
                    "Malformed outer VarInt length in initial packet".into(),
                ));
            }
        };

        if strict {
            if frame_len < MIN_INITIAL_HANDSHAKE_FRAME as i32
                || frame_len > MAX_INITIAL_HANDSHAKE_FRAME as i32
            {
                return Err(ConduitError::Shield(format!(
                    "Rejected abnormal initial frame length: {} bytes",
                    frame_len
                )));
            }
        } else if frame_len <= 0 || frame_len > 2_097_151 {
            return Err(ConduitError::Protocol(format!(
                "Invalid initial frame length: {}",
                frame_len
            )));
        }

        // If fewer bytes were peeked than the full frame, validate what we already have
        if cursor >= buf.len() {
            return Ok(InitialProbe::LoginOrTransfer {
                protocol_version: 0,
            });
        }

        // 2. Packet ID must be 0x00 (Handshake)
        let (packet_id, _) = match read_stack_varint(buf, &mut cursor) {
            Ok(v) => v,
            Err(StackVarIntError::Incomplete) => {
                return Ok(InitialProbe::LoginOrTransfer {
                    protocol_version: 0,
                });
            }
            Err(StackVarIntError::Invalid) => {
                return Err(ConduitError::Shield(
                    "Malformed packet ID VarInt in initial packet".into(),
                ));
            }
        };

        if packet_id != 0x00 {
            return Err(ConduitError::Shield(format!(
                "Expected initial Handshake packet (0x00), received {:#x}",
                packet_id
            )));
        }

        // 3. Protocol version VarInt must be non-negative
        let (protocol_version, _) = match read_stack_varint(buf, &mut cursor) {
            Ok(v) => v,
            Err(StackVarIntError::Incomplete) => {
                return Ok(InitialProbe::LoginOrTransfer {
                    protocol_version: 0,
                });
            }
            Err(StackVarIntError::Invalid) => {
                return Err(ConduitError::Shield(
                    "Malformed protocol version VarInt in Handshake".into(),
                ));
            }
        };

        if protocol_version < 0 {
            return Err(ConduitError::Shield(format!(
                "Negative protocol version in Handshake: {}",
                protocol_version
            )));
        }

        // 4. Validate server_address string length prefix
        let (host_len, _) = match read_stack_varint(buf, &mut cursor) {
            Ok(v) => v,
            Err(StackVarIntError::Incomplete) => {
                return Ok(InitialProbe::LoginOrTransfer { protocol_version });
            }
            Err(StackVarIntError::Invalid) => {
                return Err(ConduitError::Shield(
                    "Malformed server_address length in Handshake".into(),
                ));
            }
        };

        if host_len <= 0 || host_len > 255 {
            return Err(ConduitError::Shield(format!(
                "Invalid Handshake server_address length: {}",
                host_len
            )));
        }

        // 5. If the full frame fit inside our 64-byte stack peek, inspect `next_state` directly
        let total_wire_len = len_bytes + frame_len as usize;
        let host_end = cursor + host_len as usize;
        if total_wire_len <= buf.len() && host_end + 3 <= buf.len() {
            let mut state_cursor = host_end + 2; // Skip 2-byte server_port
            if let Ok((next_state, _)) = read_stack_varint(buf, &mut state_cursor) {
                return match next_state {
                    1 => Ok(InitialProbe::StatusPing { protocol_version }),
                    2 | 3 => Ok(InitialProbe::LoginOrTransfer { protocol_version }),
                    other => Err(ConduitError::Shield(format!(
                        "Rejected invalid Handshake next_state: {}",
                        other
                    ))),
                };
            }
        }

        Ok(InitialProbe::LoginOrTransfer { protocol_version })
    }

    /// Drains and discards a legacy 0xFE ping request cleanly before closing the socket.
    pub async fn drain_legacy_ping(stream: &mut TcpStream) {
        let mut discard = [0u8; 64];
        let _ = timeout(Duration::from_millis(200), stream.read(&mut discard)).await;
    }
}

enum StackVarIntError {
    Incomplete,
    Invalid,
}

#[inline]
fn read_stack_varint(
    buf: &[u8],
    cursor: &mut usize,
) -> std::result::Result<(i32, usize), StackVarIntError> {
    let mut num_read = 0usize;
    let mut result = 0i32;

    loop {
        if *cursor >= buf.len() {
            return Err(StackVarIntError::Incomplete);
        }

        if num_read >= 5 {
            return Err(StackVarIntError::Invalid);
        }

        let byte = buf[*cursor];
        *cursor += 1;

        let value = (byte & 0b0111_1111) as i32;
        result |= value << (7 * num_read);
        num_read += 1;

        if (byte & 0b1000_0000) == 0 {
            break;
        }
    }

    Ok((result, num_read))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_status_and_login_handshakes() {
        // Frame: len=16, id=0x00, proto=767 (0xFF 0x05), host="localhost" (9), port=25565, state=1
        let mut status_frame = vec![16, 0x00, 0xFF, 0x05, 9];
        status_frame.extend_from_slice(b"localhost");
        status_frame.extend_from_slice(&25565u16.to_be_bytes());
        status_frame.push(1);

        let probe = RawTcpGuard::validate_handshake_header(&status_frame, true).unwrap();
        assert_eq!(
            probe,
            InitialProbe::StatusPing {
                protocol_version: 767
            }
        );

        // Change next_state to 2 (Login)
        *status_frame.last_mut().unwrap() = 2;
        let login_probe = RawTcpGuard::validate_handshake_header(&status_frame, true).unwrap();
        assert_eq!(
            login_probe,
            InitialProbe::LoginOrTransfer {
                protocol_version: 767
            }
        );
    }

    #[test]
    fn rejects_http_tls_and_oversized_frames() {
        assert!(RawTcpGuard::reject_non_minecraft_signatures(b"GET / HTTP/1.1\r\n").is_err());
        assert!(RawTcpGuard::reject_non_minecraft_signatures(&[0x16, 0x03, 0x01, 0x00]).is_err());

        // Oversized frame length (VarInt = 50000)
        let oversized = [0xD0, 0x86, 0x03, 0x00];
        assert!(RawTcpGuard::validate_handshake_header(&oversized, true).is_err());
    }
}
