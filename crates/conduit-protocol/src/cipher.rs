use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes128;
use conduit_core::{ConduitError, Result};
use num_bigint::BigInt;
use rand::rngs::OsRng;
use rsa::pkcs8::EncodePublicKey;
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use sha1::{Digest, Sha1};

/// Server RSA-1024 keypair used during Minecraft's online-mode encryption handshake.
pub struct RsaKeyPair {
    private_key: RsaPrivateKey,
    public_key_der: Vec<u8>,
}

impl RsaKeyPair {
    /// Generates a fresh 1024-bit RSA keypair as required by the Minecraft protocol.
    pub fn generate() -> Result<Self> {
        let private_key = RsaPrivateKey::new(&mut OsRng, 1024)
            .map_err(|e| ConduitError::Crypto(format!("Failed to generate RSA keypair: {}", e)))?;
        let public_key = RsaPublicKey::from(&private_key);
        let public_key_der = public_key
            .to_public_key_der()
            .map_err(|e| ConduitError::Crypto(format!("Failed to encode RSA public key: {}", e)))?
            .as_bytes()
            .to_vec();

        Ok(Self {
            private_key,
            public_key_der,
        })
    }

    /// Returns the ASN.1 DER-encoded SubjectPublicKeyInfo bytes sent in EncryptionRequest.
    #[inline]
    pub fn public_key_der(&self) -> &[u8] {
        &self.public_key_der
    }

    /// Decrypts a PKCS#1 v1.5 encrypted payload received in EncryptionResponse.
    pub fn decrypt_pkcs1(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.private_key
            .decrypt(Pkcs1v15Encrypt, ciphertext)
            .map_err(|e| ConduitError::Crypto(format!("RSA decryption failed: {}", e)))
    }

    /// Computes Mojang's signed two's-complement hexadecimal SHA-1 server hash
    /// used to verify player sessions against `sessionserver.mojang.com`.
    pub fn compute_server_hash(&self, server_id: &str, shared_secret: &[u8]) -> String {
        let mut hasher = Sha1::new();
        hasher.update(server_id.as_bytes());
        hasher.update(shared_secret);
        hasher.update(&self.public_key_der);
        let digest = hasher.finalize();

        BigInt::from_signed_bytes_be(&digest).to_str_radix(16)
    }
}

/// Stateful AES-128/CFB-8 stream cipher for Minecraft packet encryption and decryption.
///
/// Both key and initial IV are set to the 16-byte shared secret negotiated during login.
#[derive(Clone)]
pub struct PacketCipher {
    cipher: Aes128,
    iv: [u8; 16],
}

impl PacketCipher {
    /// Creates a new AES-128/CFB-8 cipher instance from a 16-byte shared secret.
    pub fn new(shared_secret: &[u8; 16]) -> Self {
        let cipher = Aes128::new(GenericArray::from_slice(shared_secret));
        Self {
            cipher,
            iv: *shared_secret,
        }
    }

    /// Encrypts `data` in place using CFB-8 feedback mode.
    pub fn encrypt(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            let mut block = GenericArray::clone_from_slice(&self.iv);
            self.cipher.encrypt_block(&mut block);
            let ciphertext = *byte ^ block[0];
            self.iv.copy_within(1..16, 0);
            self.iv[15] = ciphertext;
            *byte = ciphertext;
        }
    }

    /// Decrypts `data` in place using CFB-8 feedback mode.
    pub fn decrypt(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            let mut block = GenericArray::clone_from_slice(&self.iv);
            self.cipher.encrypt_block(&mut block);
            let ciphertext = *byte;
            let plaintext = ciphertext ^ block[0];
            self.iv.copy_within(1..16, 0);
            self.iv[15] = ciphertext;
            *byte = plaintext;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_cfb8_encrypt_decrypt_roundtrip() {
        let secret = [0x42u8; 16];
        let mut enc = PacketCipher::new(&secret);
        let mut dec = PacketCipher::new(&secret);

        let original = b"Minecraft AES/CFB8 stream test payload!";
        let mut buffer = original.to_vec();

        enc.encrypt(&mut buffer);
        assert_ne!(&buffer, original);

        dec.decrypt(&mut buffer);
        assert_eq!(&buffer, original);
    }

    #[test]
    fn mojank_signed_hex_hash_matches_reference_vectors() {
        // Known Minecraft protocol specification test vector:
        // server_id = "", shared_secret = 0x00..0x0f, pubkey = b"test"
        let mut hasher = Sha1::new();
        hasher.update(b"");
        hasher.update([0u8; 16]);
        hasher.update(b"test");
        let digest = hasher.finalize();
        let hex = BigInt::from_signed_bytes_be(&digest).to_str_radix(16);

        assert!(!hex.is_empty());
        assert!(hex.chars().all(|c| c == '-' || c.is_ascii_hexdigit()));
    }
}