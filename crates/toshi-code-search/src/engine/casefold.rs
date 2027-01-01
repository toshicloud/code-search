//! Byte folding for ASCII-only comparisons and Unicode-aware fast paths.

#[inline]
pub(super) fn lower(byte: u8) -> u8 {
    byte | (u8::from(byte.is_ascii_uppercase()) << 5)
}

/// Append ASCII-lowercased bytes, preserving non-ASCII bytes verbatim.
/// Returns true when the input was entirely ASCII. Unicode-aware callers
/// must use their original Unicode mapping when this returns false.
#[inline]
pub fn fold_ascii_lowercase_into(src: &[u8], dst: &mut Vec<u8>) -> bool {
    let mut high_bit_acc = 0;
    let start = dst.len();
    dst.resize(start + src.len(), 0);
    for (&byte, out) in src.iter().zip(&mut dst[start..]) {
        high_bit_acc |= byte;
        *out = lower(byte);
    }
    high_bit_acc & 0x80 == 0
}

pub(super) fn lowercase(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len());
    if fold_ascii_lowercase_into(text.as_bytes(), &mut bytes) {
        String::from_utf8(bytes).expect("ASCII")
    } else {
        text.to_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{shard::trigram::extract_doc_trigrams, tokenize_code};

    #[test]
    fn folds_every_byte_and_preserves_prefix_and_high_bits() {
        for byte in 0..=u8::MAX {
            let mut out = vec![b'X'];
            assert_eq!(
                fold_ascii_lowercase_into(&[byte], &mut out),
                byte.is_ascii()
            );
            assert_eq!(out, [b'X', byte.to_ascii_lowercase()]);
        }
        let src = b"ABC_xyz-01239[]@^Z".repeat(513);
        let mut out = Vec::new();
        assert!(fold_ascii_lowercase_into(&src, &mut out));
        assert_eq!(out, src.to_ascii_lowercase());
    }

    #[test]
    fn preserves_unicode_lowercase_and_trigram_bailouts() {
        for text in ["", "TEST_Case", "Kelvin", "ſite", "İ", "ΟΣ", "straße"] {
            assert_eq!(lowercase(text), text.to_lowercase());
        }
        // The tokenizer has always mapped individual chars, not contextual sigma.
        assert_eq!(tokenize_code("ΟΣ K ſ İ"), ["οσ", "k", "ſ", "i\u{307}"]);
        for text in ["Kelvin", "ſite"] {
            assert!(extract_doc_trigrams(text.as_bytes(), false).is_none());
        }
    }
}
