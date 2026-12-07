use crate::cipher::PacketCipher;
use crate::compression::{compress_packet, decompress_packet};
use crate::varint::{write_varint, MAX_VARINT_BYTES};
use conduit_core::{ConduitError, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Hard protocol limit for a single Minecraft wire packet frame (2 MiB - 1).
pub const MAX_WIRE_PACKET_SIZE: usize = 2_097_151;

/// Default chunk size for buffered socket reads.
const READ_CHUNK_SIZE: usize = 8192;

/// Asynchronous, cancel-safe Minecraft packet reader supporting transparent
/// AES-128/CFB-8 decryption and Zlib decompression.
pub struct PacketReader<R> {
    inner: R,
    cipher: Option<PacketCipher>,
    compression_threshold: i32,
    max_packet_size: usize,
    buf: Vec<u8>,
}

impl<R: AsyncReadExt + Unpin> PacketReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            cipher: None,
            compression_threshold: -1,
            max_packet_size: MAX_WIRE_PACKET_SIZE,
            buf: Vec::with_capacity(READ_CHUNK_SIZE),
        }
    }

    /// Enables AES-128/CFB-8 stream decryption for all subsequent bytes read.
    pub fn enable_encryption(&mut self, shared_secret: &[u8; 16]) {
        self.cipher = Some(PacketCipher::new(shared_secret));
    }

    /// Enables Zlib packet decompression for subsequent frames (`threshold < 0` disables).
    pub fn set_compression(&mut self, threshold: i32) {
        self.compression_threshold = threshold;
    }

    /// Overrides the maximum permitted incoming wire frame length.
    pub fn set_max_packet_size(&mut self, max_size: usize) {
        self.max_packet_size = max_size;
    }

    /// Consumes the reader and returns the underlying stream and active cipher state.
    pub fn into_inner(self) -> (R, Option<PacketCipher>) {
        (self.inner, self.cipher)
    }

    /// Reads and decodes one complete Minecraft packet (`[PacketID][Payload]`).
    ///
    /// This method is cancel-safe: partial bytes read from the socket remain stored
    /// in `self.buf` even if the future is dropped inside a `tokio::select!`.
    pub async fn read_packet(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some((frame_len, header_len)) = self.try_parse_frame_len()? {
                if frame_len == 0 {
                    return Err(ConduitError::Protocol("Received zero-length packet".into()));
                }
                if frame_len > self.max_packet_size {
                    return Err(ConduitError::Protocol(format!(
                        "Incoming packet length {} exceeds maximum allowed {} bytes",
                        frame_len, self.max_packet_size
                    )));
                }

                let total_len = header_len + frame_len;
                if self.buf.len() >= total_len {
                    let result = decompress_packet(
                        &self.buf[header_len..total_len],
                        self.compression_threshold,
                    );
                    self.buf.drain(..total_len);
                    return result;
                }
            }

            let mut tmp = [0u8; READ_CHUNK_SIZE];
            let n = self.inner.read(&mut tmp).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Err(ConduitError::ConnectionClosed);
                }
                return Err(ConduitError::Protocol(
                    "Unexpected EOF while reading packet".into(),
                ));
            }

            if let Some(cipher) = &mut self.cipher {
                cipher.decrypt(&mut tmp[..n]);
            }

            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn try_parse_frame_len(&self) -> Result<Option<(usize, usize)>> {
        let mut result = 0i32;

        for (i, &byte) in self.buf.iter().enumerate() {
            let value = (byte & 0b0111_1111) as i32;
            result |= value << (7 * i);

            if (byte & 0b1000_0000) == 0 {
                if result < 0 {
                    return Err(ConduitError::Protocol("Negative packet length".into()));
                }
                return Ok(Some((result as usize, i + 1)));
            }

            if i + 1 >= MAX_VARINT_BYTES {
                return Err(ConduitError::Protocol(
                    "Packet length VarInt exceeds 5 bytes".into(),
                ));
            }
        }

        Ok(None)
    }
}

/// Asynchronous Minecraft packet writer supporting transparent Zlib compression
/// and AES-128/CFB-8 stream encryption.
pub struct PacketWriter<W> {
    inner: W,
    cipher: Option<PacketCipher>,
    compression_threshold: i32,
    compression_level: u32,
}

impl<W: AsyncWriteExt + Unpin> PacketWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            cipher: None,
            compression_threshold: -1,
            compression_level: 4,
        }
    }

    /// Enables AES-128/CFB-8 stream encryption for all subsequent bytes written.
    pub fn enable_encryption(&mut self, shared_secret: &[u8; 16]) {
        self.cipher = Some(PacketCipher::new(shared_secret));
    }

    /// Configures Zlib compression threshold and level (`threshold < 0` disables).
    pub fn set_compression(&mut self, threshold: i32, level: u32) {
        self.compression_threshold = threshold;
        self.compression_level = level;
    }

    /// Consumes the writer and returns the underlying stream and active cipher state.
    pub fn into_inner(self) -> (W, Option<PacketCipher>) {
        (self.inner, self.cipher)
    }

    /// Encodes, optionally compresses/encrypts, and flushes a complete packet (`[PacketID][Payload]`).
    pub async fn write_packet(&mut self, raw_payload: &[u8]) -> Result<()> {
        let inner_body = compress_packet(
            raw_payload,
            self.compression_threshold,
            self.compression_level,
        )?;

        let frame_len = i32::try_from(inner_body.len())
            .map_err(|_| ConduitError::Protocol("Outgoing packet exceeds VarInt range".into()))?;

        let mut wire_frame = Vec::with_capacity(inner_body.len() + MAX_VARINT_BYTES);
        write_varint(&mut wire_frame, frame_len);
        wire_frame.extend_from_slice(&inner_body);

        if let Some(cipher) = &mut self.cipher {
            cipher.encrypt(&mut wire_frame);
        }

        self.inner.write_all(&wire_frame).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn encrypted_and_compressed_packet_framing_roundtrip() {
        let (client_io, server_io) = duplex(8192);
        let secret = [0x7Fu8; 16];

        let mut writer = PacketWriter::new(client_io);
        writer.set_compression(64, 4);
        writer.enable_encryption(&secret);

        let mut reader = PacketReader::new(server_io);
        reader.set_compression(64);
        reader.enable_encryption(&secret);

        let small_pkt = vec![0x01, 0xAA, 0xBB];
        let large_pkt = vec![0x02; 512];

        writer.write_packet(&small_pkt).await.unwrap();
        writer.write_packet(&large_pkt).await.unwrap();

        assert_eq!(reader.read_packet().await.unwrap(), small_pkt);
        assert_eq!(reader.read_packet().await.unwrap(), large_pkt);
    }
}
