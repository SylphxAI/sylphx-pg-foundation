//! Stage C white-box AWS Kani symbolic verification harnesses for `data-wire`'s
//! untrusted PostgreSQL v3 framing, SWAR NUL scanning, startup negotiation, and
//! SCRAM attribute-key invariants.
//!
//! Compiled strictly under `#[cfg(kani)]`; zero runtime or dependency impact.

use crate::frame::{FormatCode, FrameLen, Reader, exact_len, find_nul};
use crate::frontend::{DescribeTarget, validate_formats};
use crate::scram::{ScramError, attr_key_bit};
use crate::startup::ProtocolVersion;
use crate::{DecodeError, Header, WireError};

#[kani::proof]
fn prove_header_decode_roundtrip_and_error_precedence() {
    let buf: [u8; 6] = kani::any();
    let max_len: u32 = kani::any();

    assert!(Header::decode(&buf[..0], max_len) == Err(DecodeError::Incomplete));
    assert!(Header::decode(&buf[..1], max_len) == Err(DecodeError::Incomplete));
    assert!(Header::decode(&buf[..2], max_len) == Err(DecodeError::Incomplete));
    assert!(Header::decode(&buf[..3], max_len) == Err(DecodeError::Incomplete));
    assert!(Header::decode(&buf[..4], max_len) == Err(DecodeError::Incomplete));

    let raw_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let r5 = Header::decode(&buf[..5], max_len);
    let r6 = Header::decode(&buf[..6], max_len);
    assert!(r5 == r6);

    match r5 {
        Ok(hdr) => {
            assert!(raw_len >= 4 && raw_len <= i32::MAX as u32);
            assert!(raw_len <= max_len);
            assert!(hdr.tag() == buf[0]);
            assert!(hdr.body_len() == raw_len - 4);
            assert!(hdr.body_len() <= i32::MAX as u32 - 4);
        }
        Err(DecodeError::InvalidLength) => {
            assert!(raw_len < 4 || raw_len > i32::MAX as u32);
        }
        Err(DecodeError::TooLarge) => {
            assert!(raw_len >= 4 && raw_len <= i32::MAX as u32);
            assert!(raw_len > max_len);
        }
        Err(DecodeError::Incomplete) => unreachable!("5+ bytes cannot be Incomplete"),
    }
}

#[kani::proof]
fn prove_frame_exact_len_format_describe_and_validate_formats() {
    let actual: usize = kani::any();
    let expected: usize = kani::any();
    match exact_len(actual, expected) {
        Ok(()) => assert!(actual == expected),
        Err(WireError::Incomplete) => assert!(actual < expected),
        Err(WireError::TrailingBytes) => assert!(actual > expected),
        Err(_) => unreachable!("unexpected exact_len error"),
    }

    let fmt_raw: u16 = kani::any();
    match FormatCode::decode(fmt_raw) {
        Ok(fc) => {
            assert!(fmt_raw <= 1);
            assert!(fc.code() == fmt_raw);
        }
        Err(WireError::InvalidField) => assert!(fmt_raw > 1),
        Err(_) => unreachable!("unexpected FormatCode error"),
    }

    let target_raw: u8 = kani::any();
    match DescribeTarget::decode(target_raw) {
        Ok(DescribeTarget::Statement) => assert!(target_raw == b'S'),
        Ok(DescribeTarget::Portal) => assert!(target_raw == b'P'),
        Err(WireError::InvalidField) => assert!(target_raw != b'S' && target_raw != b'P'),
        Err(_) => unreachable!("unexpected DescribeTarget error"),
    }

    let formats: usize = kani::any();
    let count: usize = kani::any();
    match validate_formats(formats, count) {
        Ok(()) => assert!(formats <= 1 || formats == count),
        Err(WireError::InvalidField) => assert!(formats > 1 && formats != count),
        Err(_) => unreachable!("unexpected validate_formats error"),
    }
}

fn naive_find_nul(bytes: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[kani::proof]
fn prove_find_nul_swar_matches_linear_scan() {
    let buf: [u8; 17] = kani::any();
    assert!(find_nul(&buf[..0]) == None);
    assert!(find_nul(&buf[..1]) == naive_find_nul(&buf[..1]));
    assert!(find_nul(&buf[..7]) == naive_find_nul(&buf[..7]));
    assert!(find_nul(&buf[..8]) == naive_find_nul(&buf[..8]));
    assert!(find_nul(&buf[..9]) == naive_find_nul(&buf[..9]));
    assert!(find_nul(&buf[..15]) == naive_find_nul(&buf[..15]));
    assert!(find_nul(&buf[..16]) == naive_find_nul(&buf[..16]));
    assert!(find_nul(&buf[..17]) == naive_find_nul(&buf[..17]));
}

fn check_reader_value_slice(slice: &[u8]) {
    let orig_len = slice.len();
    let mut r = Reader(slice);
    let res = r.value();
    if orig_len < 4 {
        assert!(res == Err(WireError::InvalidField));
        assert!(r.0.len() == orig_len);
        return;
    }
    let raw_n = i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    let avail = orig_len - 4;
    match res {
        Ok(None) => {
            assert!(raw_n == -1);
            assert!(r.0.len() == avail);
        }
        Ok(Some(val)) => {
            assert!(raw_n >= 0);
            let n = raw_n as usize;
            assert!(n <= avail);
            assert!(val.len() == n);
            assert!(r.0.len() == avail - n);
        }
        Err(WireError::InvalidLength) => {
            assert!(raw_n < -1 || (raw_n as usize) > avail);
        }
        Err(_) => unreachable!("unexpected Reader::value error"),
    }
}

#[kani::proof]
fn prove_reader_value_null_truncation_and_bounds() {
    let buf: [u8; 10] = kani::any();
    check_reader_value_slice(&buf[..0]);
    check_reader_value_slice(&buf[..3]);
    check_reader_value_slice(&buf[..4]);
    check_reader_value_slice(&buf[..5]);
    check_reader_value_slice(&buf[..8]);
    check_reader_value_slice(&buf[..10]);
}

fn check_reader_words4(slice: &[u8]) {
    let orig_len = slice.len();
    let mut r = Reader(slice);
    let res = r.words::<4>();
    if orig_len < 2 {
        assert!(res == Err(WireError::InvalidField));
        assert!(r.0.len() == orig_len);
        return;
    }
    let count = usize::from(u16::from_be_bytes([slice[0], slice[1]]));
    let avail = orig_len - 2;
    let byte_len = count * 4;
    match res {
        Ok(words) => {
            assert!(byte_len <= avail);
            assert!(words.len() == count);
            assert!(r.0.len() == avail - byte_len);
        }
        Err(WireError::InvalidLength) => {
            assert!(byte_len > avail);
        }
        Err(_) => unreachable!("unexpected Reader::words error"),
    }
}

#[kani::proof]
fn prove_reader_words_bounds_and_no_overflow() {
    let buf: [u8; 10] = kani::any();
    check_reader_words4(&buf[..0]);
    check_reader_words4(&buf[..1]);
    check_reader_words4(&buf[..2]);
    check_reader_words4(&buf[..6]);
    check_reader_words4(&buf[..10]);
}

#[kani::proof]
fn prove_frame_len_bounds_and_no_overflow() {
    let limit: u32 = kani::any();
    let n1: usize = kani::any();
    let n2: usize = kani::any();

    let mut fl = match FrameLen::new(limit) {
        Ok(fl) => {
            assert!(limit >= 4);
            let want_lim = if limit < i32::MAX as u32 {
                limit
            } else {
                i32::MAX as u32
            };
            assert!(fl.effective_limit() == want_lim);
            assert!(fl.current_len() == 4);
            fl
        }
        Err(WireError::TooLarge) => {
            assert!(limit < 4);
            return;
        }
        Err(_) => unreachable!("unexpected FrameLen::new error"),
    };

    let eff = fl.effective_limit() as usize;
    match fl.add(n1) {
        Ok(()) => {
            assert!(4usize.checked_add(n1) == Some(fl.current_len()));
            assert!(fl.current_len() <= eff);
        }
        Err(WireError::TooLarge) => {
            assert!(4usize.checked_add(n1).is_none_or(|sum| sum > eff));
            return;
        }
        Err(_) => unreachable!("unexpected FrameLen::add error"),
    }

    let prev = fl.current_len();
    match fl.add(n2) {
        Ok(()) => {
            assert!(prev.checked_add(n2) == Some(fl.current_len()));
            assert!(fl.current_len() <= eff);
        }
        Err(WireError::TooLarge) => {
            assert!(prev.checked_add(n2).is_none_or(|sum| sum > eff));
        }
        Err(_) => unreachable!("unexpected FrameLen::add error"),
    }
}

#[kani::proof]
fn prove_protocol_version_and_cancel_key_bounds() {
    assert!(ProtocolVersion::V30.code() == 0x0003_0000);
    assert!(ProtocolVersion::V32.code() == 0x0003_0002);
    assert!(ProtocolVersion::V30.code() != ProtocolVersion::V32.code());

    let len: usize = kani::any();
    assert!(ProtocolVersion::V30.accepts_cancel_key_len(len) == (len == 4));
    assert!(ProtocolVersion::V32.accepts_cancel_key_len(len) == (len >= 4 && len <= 256));
}

#[kani::proof]
fn prove_scram_attr_key_bitmask_bijection() {
    let k1: u8 = kani::any();
    let k2: u8 = kani::any();
    match attr_key_bit(k1) {
        Ok(b1) => {
            assert!(k1.is_ascii_alphabetic() && k1 != b'm');
            assert!(b1 < 52);
            assert!(1u64.checked_shl(u32::from(b1)).is_some());
            if let Ok(b2) = attr_key_bit(k2) {
                assert!((b1 == b2) == (k1 == k2));
            }
        }
        Err(ScramError::InvalidMessage) => {
            assert!(!k1.is_ascii_alphabetic() || k1 == b'm');
        }
        Err(_) => unreachable!("unexpected attr_key_bit error"),
    }
}
