use crate::varint::{read_varint_slice, write_varint};
use conduit_core::{ConduitError, Result};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::io::{Read, Write};

/// Hard cap on decompressed packet size (8 MiB) to prevent decompression bomb attacks.
pub const MAX_DECOMPRESSED_PACKET_SIZE: usize = 8 * 1024 * 1024;

/// Encodes a raw `[PacketID][Payload]` buffer into a Minecraft compressed inner frame
/// (`[DataLength: VarInt][CompressedOrRawPayload]`).
pub fn compress_packet(raw_payload: &[u8], threshold: i32, level: u32) -> Result<Vec<u8>> {
    if threshold < 0 {
        return Ok(raw_payload.to_vec());
    }

    let threshold_usize = threshold as usize;
    let mut framed = Vec::with_capacity(raw_payload.len() + 5);

    if raw_payload.len() < threshold_usize {
        // Below threshold: Data Length = 0 followed by raw uncompressed bytes
        write_varint(&mut framed, 0);
        framed.extend_from_slice(raw_payload);
    } else {
        let uncompressed_len = i32::try_from(raw_payload.len())
            .map_err(|_| ConduitError::Protocol("Packet exceeds maximum VarInt size".into()))?;
        write_varint(&mut framed, uncompressed_len);

        let clamped_level = level.min(9);
        let mut encoder = ZlibEncoder::new(&mut framed, Compression::new(clamped_level));
        encoder
            .write_all(raw_payload)
            .map_err(|e| ConduitError::Protocol(format!("Zlib compression failed: {}", e)))?;
        encoder
            .finish()
            .map_err(|e| ConduitError::Protocol(format!("Zlib finish failed: {}", e)))?;
    }

    Ok(framed)
}

/// Decodes a Minecraft compressed inner frame (`[DataLength: VarInt][Payload]`) back into
/// the raw `[PacketID][Payload]` bytes.
pub fn decompress_packet(frame_body: &[u8], threshold: i32) -> Result<Vec<u8>> {
    if threshold < 0 {
        return Ok(frame_body.to_vec());
    }

    let mut cursor = 0;
    let data_length = read_varint_slice(frame_body, &mut cursor)?;

    if data_length < 0 {
        return Err(ConduitError::Protocol(
            "Negative uncompressed data length in compressed packet".into(),
        ));
    }

    let remaining = &frame_body[cursor..];

    if data_length == 0 {
        return Ok(remaining.to_vec());
    }

    let expected_len = data_length as usize;
    if expected_len > MAX_DECOMPRESSED_PACKET_SIZE {
        return Err(ConduitError::Protocol(format!(
            "Decompressed packet size {} exceeds maximum allowed {} bytes",
            expected_len, MAX_DECOMPRESSED_PACKET_SIZE
        )));
    }

    let mut decoder = ZlibDecoder::new(remaining);
    let mut decompressed = Vec::with_capacity(expected_len);
    decoder
        .read_to_end(&mut decompressed)
        .map_err(|e| ConduitError::Protocol(format!("Zlib decompression failed: {}", e)))?;

    if decompressed.len() != expected_len {
        return Err(ConduitError::Protocol(format!(
            "Decompressed length mismatch: expected {}, got {}",
            expected_len,
            decompressed.len()
        )));
    }

    Ok(decompressed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_packet_below_threshold_is_sent_uncompressed() {
        let raw = vec![0x00, 0x01, 0x02, 0x03];
        let encoded = compress_packet(&raw, 256, 4).unwrap();
        assert_eq!(encoded[0], 0x00); // Data length = 0
        assert_eq!(&encoded[1..], &raw);

        let decoded = decompress_packet(&encoded, 256).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn large_packet_above_threshold_compresses_and_decompresses() {
        let raw = vec![0xABu8; 1024];
        let encoded = compress_packet(&raw, 256, 6).unwrap();
        assert!(encoded.len() < raw.len());

        let decoded = decompress_packet(&encoded, 256).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn disabled_compression_passes_through_unchanged() {
        let raw = vec![0x10, 0x20, 0x30];
        let encoded = compress_packet(&raw, -1, 4).unwrap();
        assert_eq!(encoded, raw);

        let decoded = decompress_packet(&encoded, -1).unwrap();
        assert_eq!(decoded, raw);
    }
}