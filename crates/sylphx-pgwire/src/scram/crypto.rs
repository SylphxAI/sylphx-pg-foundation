//! SCRAM-specific cryptographic and encoding primitives backed by audited RustCrypto crates.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::ScramError;

type HmacSha256 = Hmac<Sha256>;

pub(super) fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub(super) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(super) fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(B64_STD[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(B64_STD[((n >> 12) & 0x3f) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(B64_STD[((n >> 6) & 0x3f) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(B64_STD[(n & 0x3f) as usize])
        } else {
            '='
        });
    }
    out
}

fn b64_val(b: u8) -> Result<u8, ScramError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(ScramError::InvalidMessage),
    }
}

pub(super) fn base64_decode(input: &str) -> Result<Vec<u8>, ScramError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(ScramError::InvalidMessage);
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let last_idx = bytes.len() / 4 - 1;
    let (chunks, _) = bytes.as_chunks::<4>();
    for (ci, chunk) in chunks.iter().enumerate() {
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') if ci == last_idx => {
                if (v1 & 0x0f) != 0 {
                    return Err(ScramError::InvalidMessage);
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            (b'=', _) => return Err(ScramError::InvalidMessage),
            (c2, b'=') if ci == last_idx => {
                let v2 = b64_val(c2)?;
                if (v2 & 0x03) != 0 {
                    return Err(ScramError::InvalidMessage);
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            (c2, c3) => {
                let v2 = b64_val(c2)?;
                let v3 = b64_val(c3)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

pub(super) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

pub(super) fn xor(mut left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    for (left, right) in left.iter_mut().zip(right) {
        *left ^= right;
    }
    left
}

pub(super) fn derive_keys(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut salted = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut salted);
    let client = hmac_sha256(&salted, b"Client Key");
    (client, sha256(&client), hmac_sha256(&salted, b"Server Key"))
}
