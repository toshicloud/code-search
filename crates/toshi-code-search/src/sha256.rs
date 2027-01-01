//! SHA-256 (FIPS 180-4) helpers backed by RustCrypto's `sha2`.

use sha2::{Digest, Sha256};

/// Raw 32-byte SHA-256 digest of `data`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// SHA-256 digest of `data` formatted as 64 lowercase hex digits.
pub fn sha256_hex(data: &[u8]) -> String {
    digest_hex(sha256_bytes(data))
}

pub(crate) fn digest_hex(digest: [u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// SHA-256 digest of `data` formatted as `"sha256:<64 lowercase hex digits>"`.
pub fn sha256_prefixed(data: &[u8]) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    out.push_str(&sha256_hex(data));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_sha256_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_prefixed(b"hello\n"),
            "sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
        );
        assert_eq!(sha256_bytes(b"hello\n")[0], 0x58);
    }
}
