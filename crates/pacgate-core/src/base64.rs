// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency RFC 4648 standard Base64 encoder/decoder for SPNEGO tokens.

use pacgate_secret::{SecretBytes, SecretString};

use crate::error::ParseError;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `input` into standard Base64 wrapped in a volatile-zeroizing [`SecretString`].
#[must_use]
pub fn encode_secret(input: &[u8]) -> SecretString {
    SecretString::new(encode(input))
}

/// Encodes `input` into standard RFC 4648 Base64 with `=` padding.
#[must_use]
pub fn encode(input: &[u8]) -> String {
    let cap = input.len().div_ceil(3).saturating_mul(4);
    let mut out = String::with_capacity(cap);

    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let (Some(&b0), Some(&b1), Some(&b2)) = (chunk.first(), chunk.get(1), chunk.get(2)) else {
            continue;
        };
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        push_b64_char(&mut out, ((n >> 18) & 0x3f) as usize);
        push_b64_char(&mut out, ((n >> 12) & 0x3f) as usize);
        push_b64_char(&mut out, ((n >> 6) & 0x3f) as usize);
        push_b64_char(&mut out, (n & 0x3f) as usize);
    }

    let rem = chunks.remainder();
    match rem {
        [b0] => {
            let n = u32::from(*b0) << 16;
            push_b64_char(&mut out, ((n >> 18) & 0x3f) as usize);
            push_b64_char(&mut out, ((n >> 12) & 0x3f) as usize);
            out.push('=');
            out.push('=');
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            push_b64_char(&mut out, ((n >> 18) & 0x3f) as usize);
            push_b64_char(&mut out, ((n >> 12) & 0x3f) as usize);
            push_b64_char(&mut out, ((n >> 6) & 0x3f) as usize);
            out.push('=');
        }
        _ => {}
    }

    out
}

fn push_b64_char(out: &mut String, idx: usize) {
    if let Some(&ch) = ALPHABET.get(idx) {
        out.push(char::from(ch));
    }
}

/// Decodes standard RFC 4648 Base64 into a [`SecretBytes`] buffer.
pub fn decode_secret(input: &str) -> Result<SecretBytes, ParseError> {
    decode(input).map(SecretBytes::new)
}

/// Decodes standard RFC 4648 Base64, rejecting malformed lengths, invalid bytes, or bad padding.
pub fn decode(input: &str) -> Result<Vec<u8>, ParseError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(ParseError::InvalidBase64);
    }

    let mut out = Vec::with_capacity((bytes.len() / 4).saturating_mul(3));
    let total_chunks = bytes.len() / 4;

    for (chunk_idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let (Some(&c0), Some(&c1), Some(&c2), Some(&c3)) =
            (chunk.first(), chunk.get(1), chunk.get(2), chunk.get(3))
        else {
            return Err(ParseError::InvalidBase64);
        };
        let is_last = chunk_idx.saturating_add(1) == total_chunks;
        let v0 = decode_val(c0)?;
        let v1 = decode_val(c1)?;

        if c2 == b'=' {
            if !is_last || c3 != b'=' || (v1 & 0x0f) != 0 {
                return Err(ParseError::InvalidBase64);
            }
            out.push((v0 << 2) | (v1 >> 4));
            continue;
        }
        let v2 = decode_val(c2)?;
        if c3 == b'=' {
            if !is_last || (v2 & 0x03) != 0 {
                return Err(ParseError::InvalidBase64);
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            continue;
        }
        let v3 = decode_val(c3)?;
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }

    Ok(out)
}

fn decode_val(byte: u8) -> Result<u8, ParseError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(ParseError::InvalidBase64),
    }
}

#[cfg(test)]
mod tests {
    use super::{decode, decode_secret, encode, encode_secret};

    #[test]
    fn rfc4648_test_vectors_round_trip() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, expected) in vectors {
            assert_eq!(encode(plain.as_bytes()), expected);
            assert_eq!(decode(expected).expect("valid b64"), plain.as_bytes());
        }
    }

    #[test]
    fn secret_helpers_round_trip_binary_data() {
        let raw = vec![0x60, 0x82, 0x01, 0x00, 0xff, 0x00, 0xab];
        let encoded = encode_secret(&raw);
        let decoded = decode_secret(encoded.as_str()).expect("valid b64");
        assert_eq!(decoded.as_slice(), raw.as_slice());
    }

    #[test]
    fn rejects_malformed_base64_and_non_canonical_padding() {
        assert!(decode("abc").is_err());
        assert!(decode("ab==").is_err()); // non-zero trailing bits in 'b' (0x1b)
        assert!(decode("Zg==Zg==").is_err()); // mid-stream padding
        assert!(decode("Zm9$").is_err());
        assert!(decode("Zg=a").is_err());
    }
}
