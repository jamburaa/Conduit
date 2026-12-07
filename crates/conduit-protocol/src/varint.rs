use conduit_core::{ConduitError, Result};
use tokio::io::AsyncReadExt;
use uuid::Uuid;

/// Maximum encoded byte length of a 32-bit Minecraft VarInt.
pub const MAX_VARINT_BYTES: usize = 5;

/// Maximum encoded byte length of a 64-bit Minecraft VarLong.
pub const MAX_VARLONG_BYTES: usize = 10;

/// Default upper limit for protocol strings (in bytes) to guard against oversized allocations.
pub const DEFAULT_MAX_STRING_BYTES: usize = 32_767 * 4;

/// Computes the exact number of bytes required to encode `value` as a VarInt.
#[inline]
pub fn varint_len(value: i32) -> usize {
    let mut v = value as u32;
    let mut len = 1;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

/// Encodes a 32-bit integer into `buf` using Minecraft's VarInt format.
#[inline]
pub fn write_varint(buf: &mut Vec<u8>, mut value: i32) {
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

/// Decodes a VarInt from `buf` starting at `*cursor`, advancing `*cursor` on success.
#[inline]
pub fn read_varint_slice(buf: &[u8], cursor: &mut usize) -> Result<i32> {
    let mut num_read = 0usize;
    let mut result = 0i32;

    loop {
        if *cursor >= buf.len() {
            return Err(ConduitError::Protocol(
                "Unexpected end of buffer while reading VarInt".into(),
            ));
        }

        if num_read >= MAX_VARINT_BYTES {
            return Err(ConduitError::Protocol(
                "VarInt exceeds maximum 5-byte length".into(),
            ));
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

    Ok(result)
}

/// Asynchronously reads a VarInt from `reader`, returning both the value and its encoded byte length.
///
/// Returns `ConduitError::ConnectionClosed` if the stream reaches a clean EOF on the very first byte.
pub async fn read_varint_async_with_len<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<(i32, usize)> {
    let mut num_read = 0usize;
    let mut result = 0i32;
    let mut single_byte = [0u8; 1];

    loop {
        let n = reader.read(&mut single_byte).await?;
        if n == 0 {
            if num_read == 0 {
                return Err(ConduitError::ConnectionClosed);
            }
            return Err(ConduitError::Protocol(
                "Unexpected EOF while reading VarInt".into(),
            ));
        }

        if num_read >= MAX_VARINT_BYTES {
            return Err(ConduitError::Protocol(
                "VarInt exceeds maximum 5-byte length".into(),
            ));
        }

        let byte = single_byte[0];
        let value = (byte & 0b0111_1111) as i32;
        result |= value << (7 * num_read);
        num_read += 1;

        if (byte & 0b1000_0000) == 0 {
            break;
        }
    }

    Ok((result, num_read))
}

/// Asynchronously reads a VarInt from `reader`.
#[inline]
pub async fn read_varint_async<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<i32> {
    let (value, _) = read_varint_async_with_len(reader).await?;
    Ok(value)
}

/// Encodes a 64-bit integer into `buf` using Minecraft's VarLong format.
#[inline]
pub fn write_varlong(buf: &mut Vec<u8>, mut value: i64) {
    loop {
        let mut temp = (value & 0b0111_1111) as u8;
        value = ((value as u64) >> 7) as i64;
        if value != 0 {
            temp |= 0b1000_0000;
        }
        buf.push(temp);
        if value == 0 {
            break;
        }
    }
}

/// Decodes a VarLong from `buf` starting at `*cursor`, advancing `*cursor` on success.
#[inline]
pub fn read_varlong_slice(buf: &[u8], cursor: &mut usize) -> Result<i64> {
    let mut num_read = 0usize;
    let mut result = 0i64;

    loop {
        if *cursor >= buf.len() {
            return Err(ConduitError::Protocol(
                "Unexpected end of buffer while reading VarLong".into(),
            ));
        }

        if num_read >= MAX_VARLONG_BYTES {
            return Err(ConduitError::Protocol(
                "VarLong exceeds maximum 10-byte length".into(),
            ));
        }

        let byte = buf[*cursor];
        *cursor += 1;

        let value = (byte & 0b0111_1111) as i64;
        result |= value << (7 * num_read);
        num_read += 1;

        if (byte & 0b1000_0000) == 0 {
            break;
        }
    }

    Ok(result)
}

/// Encodes a UTF-8 string prefixed by its VarInt byte length.
pub fn write_string(buf: &mut Vec<u8>, s: &str) -> Result<()> {
    let len = i32::try_from(s.len())
        .map_err(|_| ConduitError::Protocol("String exceeds maximum VarInt length".into()))?;
    write_varint(buf, len);
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

/// Decodes a VarInt-prefixed UTF-8 string from `buf`, enforcing `max_bytes` to prevent memory abuse.
pub fn read_string_slice(buf: &[u8], cursor: &mut usize, max_bytes: usize) -> Result<String> {
    let raw_len = read_varint_slice(buf, cursor)?;
    if raw_len < 0 {
        return Err(ConduitError::Protocol("Negative string length".into()));
    }

    let len = raw_len as usize;
    if len > max_bytes {
        return Err(ConduitError::Protocol(format!(
            "String length {} exceeds maximum allowed {} bytes",
            len, max_bytes
        )));
    }

    if *cursor + len > buf.len() {
        return Err(ConduitError::Protocol(
            "String length extends past packet boundary".into(),
        ));
    }

    let s = std::str::from_utf8(&buf[*cursor..*cursor + len])
        .map_err(|e| ConduitError::Protocol(format!("Invalid UTF-8 string: {}", e)))?
        .to_string();
    *cursor += len;

    Ok(s)
}

/// Writes a 128-bit UUID in big-endian byte order.
#[inline]
pub fn write_uuid(buf: &mut Vec<u8>, uuid: &Uuid) {
    buf.extend_from_slice(uuid.as_bytes());
}

/// Reads a 128-bit big-endian UUID from `buf`.
pub fn read_uuid_slice(buf: &[u8], cursor: &mut usize) -> Result<Uuid> {
    if *cursor + 16 > buf.len() {
        return Err(ConduitError::Protocol(
            "Unexpected end of buffer while reading UUID".into(),
        ));
    }

    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&buf[*cursor..*cursor + 16]);
    *cursor += 16;

    Ok(Uuid::from_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_edge_cases() {
        let cases = [
            0,
            1,
            2,
            127,
            128,
            255,
            25565,
            2_097_151,
            i32::MAX,
            -1,
            i32::MIN,
        ];

        for value in cases {
            let mut buf = Vec::new();
            write_varint(&mut buf, value);
            assert_eq!(buf.len(), varint_len(value));

            let mut cursor = 0;
            let decoded = read_varint_slice(&buf, &mut cursor).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(cursor, buf.len());
        }
    }

    #[test]
    fn varlong_roundtrip() {
        let cases = [0i64, 1, 127, 128, 2_147_483_647, i64::MAX, -1, i64::MIN];

        for value in cases {
            let mut buf = Vec::new();
            write_varlong(&mut buf, value);

            let mut cursor = 0;
            let decoded = read_varlong_slice(&buf, &mut cursor).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(cursor, buf.len());
        }
    }

    #[test]
    fn rejects_overlong_varint() {
        let bad = [0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
        let mut cursor = 0;
        assert!(read_varint_slice(&bad, &mut cursor).is_err());
    }

    #[test]
    fn string_and_uuid_roundtrip() {
        let uuid = Uuid::new_v4();
        let mut buf = Vec::new();
        write_string(&mut buf, "play.conduit.net").unwrap();
        write_uuid(&mut buf, &uuid);

        let mut cursor = 0;
        let decoded_str = read_string_slice(&buf, &mut cursor, DEFAULT_MAX_STRING_BYTES).unwrap();
        let decoded_uuid = read_uuid_slice(&buf, &mut cursor).unwrap();

        assert_eq!(decoded_str, "play.conduit.net");
        assert_eq!(decoded_uuid, uuid);
    }
}
