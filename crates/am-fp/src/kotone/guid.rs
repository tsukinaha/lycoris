//! GUID generation and parsing, ported from the reference `kotone/guid.py`.
//!
//! A GUID is a 111-character identifier made of six dot-separated segments:
//!
//! ```text
//! F1 . F2 . F3 . F4 . F5 . F6
//!
//! F1  36 hex chars (18 B)  G(android_id): the device-derived digest
//! F2  14 hex chars ( 7 B)  derived from an explicitly supplied MAC, or zeros
//! F3  14 chars            a config string, normally all zeros
//! F4  14 hex chars        sha1(android_id as ASCII)[-14:]
//! F5  14 hex chars        all zeros
//! F6  14 hex chars        all zeros
//! ```

use sha1::{Digest, Sha1};

use super::guid_f1;
use super::guid_f2;

pub use super::guid_f1::{f1, f1_digest20};

/// F2 segment used by `build_guid` when the caller does not override it.
pub const DEFAULT_F2: &str = "00000000000000";

/// F2 observed on the verified device/library, kept for reference.
pub const OBSERVED_F2: &str = "97cccc9966e22c";

/// Character length of each segment, in order.
pub const SEGMENT_LENGTHS: [usize; 6] = [36, 14, 14, 14, 14, 14];

const Z14: &str = "00000000000000";

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn decode_hex_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = (bytes[2 * i] as char).to_digit(16)? as u8;
        let lo = (bytes[2 * i + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Validate an android_id: exactly 16 ASCII hex characters. Case is significant
/// and the value is returned unchanged.
pub fn normalize_android_id(android_id: &str) -> Result<String, String> {
    if android_id.len() != 16 || !android_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "android_id must be exactly 16 hex characters, got: {android_id:?}"
        ));
    }
    Ok(android_id.to_string())
}

/// Validate a free-form 14-character segment (printable ASCII, no dot).
pub fn check_segment14(value: &str, name: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    let valid = bytes.len() == 14
        && bytes
            .iter()
            .all(|&b| (0x21..=0x2D).contains(&b) || (0x2F..=0x7E).contains(&b));
    if !valid {
        return Err(format!(
            "{name} must be exactly 14 printable ASCII characters other than '.', got: {value:?}"
        ));
    }
    Ok(value.to_string())
}

fn parse_mac_str(mac: &str) -> Result<[u8; 6], String> {
    let bytes = mac.as_bytes();
    let bad = || {
        "mac must be six bytes or 12 hex digits with optional colon/hyphen separators".to_string()
    };
    if bytes.len() == 12 {
        if !bytes.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
    } else if bytes.len() == 17 {
        let sep = bytes[2];
        if (sep != b':' && sep != b'-')
            || bytes[5] != sep
            || bytes[8] != sep
            || bytes[11] != sep
            || bytes[14] != sep
        {
            return Err(bad());
        }
        for (i, &b) in bytes.iter().enumerate() {
            if matches!(i, 2 | 5 | 8 | 11 | 14) {
                continue;
            }
            if !b.is_ascii_hexdigit() {
                return Err(bad());
            }
        }
    } else {
        return Err(bad());
    }
    let mut compact = [0u8; 12];
    let mut n = 0;
    for &b in bytes {
        if b == b':' || b == b'-' {
            continue;
        }
        compact[n] = b;
        n += 1;
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        let hi = (compact[2 * i] as char).to_digit(16);
        let lo = (compact[2 * i + 1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out[i] = ((h as u8) << 4) | l as u8,
            _ => return Err(bad()),
        }
    }
    Ok(out)
}

/// Return 14 lowercase hex characters derived from a MAC given in string form.
///
/// Accepts 12 hex digits, optionally separated consistently by colons or
/// hyphens. No host interfaces are queried.
pub fn f2_from_mac(mac: &str) -> Result<String, String> {
    let raw = parse_mac_str(mac)?;
    f2_from_mac_bytes(&raw)
}

/// Return 14 lowercase hex characters derived from six raw MAC bytes.
pub fn f2_from_mac_bytes(mac: &[u8]) -> Result<String, String> {
    if mac.len() != 6 {
        return Err("mac must be exactly six bytes".to_string());
    }
    let out = guid_f2::f2(mac)?;
    Ok(hex_lower(&out))
}

/// Raw seven-byte F2 value for a MAC given in string form.
pub fn f2(mac: &str) -> Result<[u8; 7], String> {
    let raw = parse_mac_str(mac)?;
    guid_f2::f2(&raw)
}

/// Raw seven-byte F2 value for six raw MAC bytes.
pub fn f2_bytes(mac: &[u8]) -> Result<[u8; 7], String> {
    if mac.len() != 6 {
        return Err("mac must be exactly six bytes".to_string());
    }
    guid_f2::f2(mac)
}

/// Validate the 14-character F3 (config) segment. An empty `conf2` selects the
/// all-zero default, matching `build_guid`.
pub fn f3(conf2: &str) -> Result<[u8; 14], String> {
    let segment = if conf2.is_empty() { Z14 } else { conf2 };
    check_segment14(segment, "conf2")?;
    let mut out = [0u8; 14];
    out.copy_from_slice(segment.as_bytes());
    Ok(out)
}

fn f4_bytes_for_valid(aid: &str) -> [u8; 7] {
    let digest = Sha1::digest(aid.as_bytes());
    let mut out = [0u8; 7];
    out.copy_from_slice(&digest[13..]);
    out
}

/// Return segment F4 = `sha1(android_id ASCII)[-14:]` as 14 lowercase hex chars.
pub fn f4(android_id: &str) -> Result<String, String> {
    let aid = normalize_android_id(android_id)?;
    Ok(hex_lower(&f4_bytes_for_valid(&aid)))
}

/// Raw seven bytes of segment F4 (the final seven bytes of its SHA-1 digest).
pub fn f4_bytes(android_id: &str) -> Result<[u8; 7], String> {
    let aid = normalize_android_id(android_id)?;
    Ok(f4_bytes_for_valid(&aid))
}

/// The six segments of a parsed GUID, plus their character lengths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuidSegments {
    pub f1: String,
    pub f2: String,
    pub f3: String,
    pub f4: String,
    pub f5: String,
    pub f6: String,
    pub lengths: [usize; 6],
}

impl GuidSegments {
    /// Segments in layout order F1..F6.
    pub fn as_array(&self) -> [&str; 6] {
        [&self.f1, &self.f2, &self.f3, &self.f4, &self.f5, &self.f6]
    }

    /// Total character length of the GUID including the five dots (111 for
    /// every valid GUID).
    pub fn length(&self) -> usize {
        self.lengths.iter().sum::<usize>() + self.lengths.len() - 1
    }
}

/// Split a GUID into its six segments and record their lengths.
pub fn parse_guid(guid: &str) -> Result<GuidSegments, String> {
    let parts: Vec<&str> = guid.split('.').collect();
    if parts.len() != 6 {
        return Err(format!(
            "a GUID has 6 dot-separated segments, got {}",
            parts.len()
        ));
    }
    let mut lengths = [0usize; 6];
    for (i, part) in parts.iter().enumerate() {
        lengths[i] = part.chars().count();
    }
    if lengths != SEGMENT_LENGTHS {
        return Err(format!(
            "segment lengths must be {:?}, got {:?}",
            SEGMENT_LENGTHS, lengths
        ));
    }
    Ok(GuidSegments {
        f1: parts[0].to_string(),
        f2: parts[1].to_string(),
        f3: parts[2].to_string(),
        f4: parts[3].to_string(),
        f5: parts[4].to_string(),
        f6: parts[5].to_string(),
        lengths,
    })
}

/// Result of verifying a GUID against an android_id (reference `verify_guid`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuidVerification {
    pub valid: bool,
    pub f1_match: bool,
    pub f4_match: bool,
    pub expected_f1: String,
    pub expected_f4: String,
    pub segments: GuidSegments,
}

/// Check that a GUID's F1 and F4 match the given android_id.
pub fn verify_guid(guid: &str, android_id: &str) -> Result<GuidVerification, String> {
    let aid = normalize_android_id(android_id)?;
    let parsed = parse_guid(guid)?;
    let f1_bytes = guid_f1::f1(&aid)?;
    let expected_f1 = hex_lower(&f1_bytes);
    let expected_f4 = hex_lower(&f4_bytes_for_valid(&aid));
    let f1_match = parsed.f1.to_lowercase() == expected_f1;
    let f4_match = parsed.f4.to_lowercase() == expected_f4;
    Ok(GuidVerification {
        valid: f1_match && f4_match,
        f1_match,
        f4_match,
        expected_f1,
        expected_f4,
        segments: parsed,
    })
}

struct BuiltGuid {
    android_id: String,
    f1_digest: [u8; 20],
    f1_hex: String,
    f2: String,
    f3: String,
    f4_hex: String,
    f4_bytes: [u8; 7],
    guid: String,
}

fn build_internal(
    android_id: &str,
    f2_override: Option<&str>,
    conf2: &str,
    mac_str: Option<&str>,
    mac_bytes: Option<&[u8]>,
) -> Result<BuiltGuid, String> {
    let aid = normalize_android_id(android_id)?;
    if mac_str.is_some() && mac_bytes.is_some() {
        return Err("mac must be supplied once".to_string());
    }
    let has_mac = mac_str.is_some() || mac_bytes.is_some();
    if has_mac && f2_override.is_some() {
        return Err("f2 and mac are mutually exclusive".to_string());
    }

    let f2_norm = if let Some(mac) = mac_str {
        f2_from_mac(mac)?
    } else if let Some(mac) = mac_bytes {
        f2_from_mac_bytes(mac)?
    } else {
        let value = match f2_override {
            Some(s) if !s.is_empty() => s,
            _ => DEFAULT_F2,
        };
        check_segment14(value, "f2")?
    };

    let conf = if conf2.is_empty() { Z14 } else { conf2 };
    let f3_norm = check_segment14(conf, "conf2")?;

    let f1_digest = guid_f1::f1_digest20(&aid)?;
    let f1_hex = hex_lower(&f1_digest[..18]);
    let f4_bytes = f4_bytes_for_valid(&aid);
    let f4_hex = hex_lower(&f4_bytes);

    let guid = format!(
        "{}.{}.{}.{}.{}.{}",
        f1_hex, f2_norm, f3_norm, f4_hex, Z14, Z14
    );
    Ok(BuiltGuid {
        android_id: aid,
        f1_digest,
        f1_hex,
        f2: f2_norm,
        f3: f3_norm,
        f4_hex,
        f4_bytes,
        guid,
    })
}

/// Build a 111-character GUID for an android_id using the default F2/F3.
pub fn build_guid(android_id: &str) -> Result<String, String> {
    build_internal(android_id, None, "", None, None).map(|b| b.guid)
}

/// Full form of [`build_guid`] matching the reference signature.
///
/// `f2` overrides the zero-filled default; `conf2` supplies the F3 segment;
/// `mac` derives F2 from a MAC string. Explicit `f2` and `mac` are mutually
/// exclusive (including `Some("")`).
pub fn build_guid_with(
    android_id: &str,
    f2: Option<&str>,
    conf2: &str,
    mac: Option<&str>,
) -> Result<String, String> {
    build_internal(android_id, f2, conf2, mac, None).map(|b| b.guid)
}

/// Build a GUID with F2 derived from six raw MAC bytes.
pub fn build_guid_with_mac_bytes(
    android_id: &str,
    mac: &[u8],
    conf2: &str,
) -> Result<String, String> {
    build_internal(android_id, None, conf2, None, Some(mac)).map(|b| b.guid)
}

/// All generated segments and hex strings for one android_id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuidBundle {
    /// Validated android_id (verbatim, case preserved).
    pub android_id: String,
    /// The assembled 111-character GUID.
    pub guid: String,
    /// F1 as 36 lowercase hex characters.
    pub f1: String,
    /// F2 as the 14-character segment text.
    pub f2: String,
    /// F3 as the 14-character segment text.
    pub f3: String,
    /// F4 as 14 lowercase hex characters.
    pub f4: String,
    /// F5 (always fourteen zeros).
    pub f5: String,
    /// F6 (always fourteen zeros).
    pub f6: String,
    /// Total character length of `guid` (111).
    pub length: usize,
    /// Raw 18-byte F1.
    pub f1_bytes: [u8; 18],
    /// Full 20-byte F1 digest (first 18 bytes are F1).
    pub f1_digest: [u8; 20],
    /// Full digest as 40 lowercase hex characters.
    pub f1_digest_hex: String,
    /// Raw seven F2 bytes when the segment is 14 hex characters; `None` for
    /// free-form non-hex F2 segments (e.g. `zzzzzzzzzzzzzz`).
    pub f2_bytes: Option<[u8; 7]>,
    /// Raw seven bytes of F4.
    pub f4_bytes: [u8; 7],
    /// Parsed segment view identical to `parse_guid(&guid)`.
    pub segments: GuidSegments,
}

/// Build all GUID components for an android_id with default F2/F3.
pub fn build_all(android_id: &str) -> Result<GuidBundle, String> {
    build_all_with(android_id, None, "", None)
}

/// Full form of [`build_all`], matching [`build_guid_with`]'s options.
pub fn build_all_with(
    android_id: &str,
    f2_override: Option<&str>,
    conf2: &str,
    mac: Option<&str>,
) -> Result<GuidBundle, String> {
    let built = build_internal(android_id, f2_override, conf2, mac, None)?;
    Ok(bundle_from_built(built))
}

/// Build all GUID components with F2 derived from six raw MAC bytes.
pub fn build_all_with_mac_bytes(
    android_id: &str,
    mac: &[u8],
    conf2: &str,
) -> Result<GuidBundle, String> {
    let built = build_internal(android_id, None, conf2, None, Some(mac))?;
    Ok(bundle_from_built(built))
}

fn bundle_from_built(built: BuiltGuid) -> GuidBundle {
    let segments = GuidSegments {
        f1: built.f1_hex.clone(),
        f2: built.f2.clone(),
        f3: built.f3.clone(),
        f4: built.f4_hex.clone(),
        f5: Z14.to_string(),
        f6: Z14.to_string(),
        lengths: SEGMENT_LENGTHS,
    };
    let mut f1_bytes = [0u8; 18];
    f1_bytes.copy_from_slice(&built.f1_digest[..18]);
    let f2_bytes = decode_hex_exact::<7>(&built.f2);
    GuidBundle {
        android_id: built.android_id,
        length: built.guid.chars().count(),
        guid: built.guid,
        f1: built.f1_hex,
        f2: built.f2,
        f3: built.f3,
        f4: built.f4_hex,
        f5: Z14.to_string(),
        f6: Z14.to_string(),
        f1_bytes,
        f1_digest: built.f1_digest,
        f1_digest_hex: hex_lower(&built.f1_digest),
        f2_bytes,
        f4_bytes: built.f4_bytes,
        segments,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_GUID: &str = "2c3362d531abd4c8b7ad8024e64f1d0a63ca.00000000000000.00000000000000.56630dc1f5028e.00000000000000.00000000000000";
    const EXPECTED_GUID_OBSERVED_F2: &str = "2c3362d531abd4c8b7ad8024e64f1d0a63ca.97cccc9966e22c.00000000000000.56630dc1f5028e.00000000000000.00000000000000";

    const KNOWN_PAIRS: &[(&str, &str)] = &[
        ("4b83c5e60a33f2d6", "2c3362d531abd4c8b7ad8024e64f1d0a63ca"),
        ("ffffffffffffffff", "d2acbf71a51822f7a3c82a5f91f1089d5ccd"),
        ("0000000000000000", "8b8b4e6a39ef24afd3bd1de82b7c0ccebfd0"),
        ("0123456789abcdef", "7fbe646bcd4d162291e240cfa89313660770"),
        ("deadbeefcafebabe", "1b3ab6cab41bc775742b2b664a973067b530"),
        ("000000000a33f2d6", "320e22e290319bcf31d5a4991b0c3b57a17a"),
        ("4b83c5e600000000", "3e86f19e503a64fe85fe00cbdbc5c1e278c6"),
    ];

    #[test]
    fn known_f1_pairs() {
        for (aid, expected) in KNOWN_PAIRS {
            assert_eq!(hex_lower(&f1(aid).unwrap()), *expected, "F1 mismatch for {aid}");
        }
    }

    #[test]
    fn digest_is_20_bytes() {
        let digest = f1_digest20("4b83c5e60a33f2d6").unwrap();
        assert_eq!(digest.len(), 20);
        assert_eq!(&digest[..18], &f1("4b83c5e60a33f2d6").unwrap());
        assert_eq!(
            hex_lower(&digest),
            "2c3362d531abd4c8b7ad8024e64f1d0a63caf312"
        );
    }

    #[test]
    fn f1_random_cross_checks() {
        let vectors = [
            (
                "e302123b7000bfe4",
                "aeb611a2b367a9230515a69bbd2c9bba429b3c90",
            ),
            (
                "2530f72e221829fb",
                "c865956547904455b9f68db5902f50a3be45419f",
            ),
            (
                "876e020a4fc512f5",
                "86fc47c579651957403baf485fafc9a67bfada36",
            ),
            (
                "2640b349e1d81584",
                "914265631ab463992e530c8fb6246408644cc2c6",
            ),
            (
                "94e1cbfaef1f5ee9",
                "a27f758811d2d2622cbd2131791b0bb3673b8c50",
            ),
        ];
        for (aid, expected) in vectors {
            assert_eq!(hex_lower(&f1_digest20(aid).unwrap()), expected);
            assert_eq!(hex_lower(&f1(aid).unwrap()), expected[..36]);
        }
    }

    #[test]
    fn f1_rejects_empty_or_non_ascii() {
        assert!(f1_digest20("").is_err());
        assert!(f1_digest20("é").is_err());
        assert!(f1("").is_err());
    }

    #[test]
    fn build_guid_full_string() {
        let g = build_guid("4b83c5e60a33f2d6").unwrap();
        assert_eq!(g, EXPECTED_GUID);
        assert_eq!(g.len(), 111);
        assert_eq!(
            build_guid_with("4b83c5e60a33f2d6", Some(OBSERVED_F2), "", None).unwrap(),
            EXPECTED_GUID_OBSERVED_F2
        );
    }

    #[test]
    fn segment_structure() {
        let g = build_guid("0123456789abcdef").unwrap();
        let parsed = parse_guid(&g).unwrap();
        assert_eq!(parsed.lengths, [36, 14, 14, 14, 14, 14]);
        assert_eq!(parsed.f4, "d74bb16dff8e29");
        assert_eq!(parsed.f5, Z14);
        assert_eq!(parsed.f6, Z14);
        assert_eq!(parsed.as_array().len(), 6);
        assert_eq!(parsed.length(), 111);
        assert_eq!(
            f4("0123456789abcdef").unwrap(),
            "d74bb16dff8e29"
        );
        assert_eq!(hex_lower(&f4_bytes("0123456789abcdef").unwrap()), "d74bb16dff8e29");
    }

    #[test]
    fn f4_known_values() {
        let vectors = [
            ("4b83c5e60a33f2d6", "56630dc1f5028e"),
            ("deadbeefcafebabe", "27116ee176270d"),
            ("ffffffffffffffff", "66b06ade021c3f"),
            ("000000000a33f2d6", "b97919aa69d03e"),
            ("504757af35065762", "05ce88f0e515ea"),
        ];
        for (aid, expected) in vectors {
            assert_eq!(f4(aid).unwrap(), expected);
        }
    }

    #[test]
    fn f2_and_conf2_overrides() {
        let g = build_guid_with(
            "0123456789abcdef",
            Some("00112233445566"),
            "aabbccddeeff00",
            None,
        )
        .unwrap();
        let parsed = parse_guid(&g).unwrap();
        assert_eq!(parsed.f2, "00112233445566");
        assert_eq!(parsed.f3, "aabbccddeeff00");
    }

    #[test]
    fn free_form_segments() {
        let g = build_guid_with(
            "0123456789abcdef",
            Some("zzzzzzzzzzzzzz"),
            "ABCDEFGHIJKLMN",
            None,
        )
        .unwrap();
        let parsed = parse_guid(&g).unwrap();
        assert_eq!(parsed.f2, "zzzzzzzzzzzzzz");
        assert_eq!(parsed.f3, "ABCDEFGHIJKLMN");
        for bad in ["abcdefghij.klm", "short", "abcdefghijklmno"] {
            assert!(
                build_guid_with("0123456789abcdef", Some(bad), "", None).is_err(),
                "should reject f2={bad}"
            );
        }
        assert!(check_segment14("0123456789abcd", "x").is_ok());
        assert!(check_segment14("0123456789abc.", "x").is_err());
        assert!(check_segment14("0123456789abc ", "x").is_err());
    }

    #[test]
    fn f3_default_and_explicit() {
        assert_eq!(f3("").unwrap(), *b"00000000000000");
        assert_eq!(f3("aabbccddeeff00").unwrap(), *b"aabbccddeeff00");
        assert!(f3("bad").is_err());
    }

    #[test]
    fn verify_guid_matches() {
        let g = build_guid("deadbeefcafebabe").unwrap();
        let ok = verify_guid(&g, "deadbeefcafebabe").unwrap();
        assert!(ok.valid);
        assert!(ok.f1_match);
        assert!(ok.f4_match);
        assert_eq!(ok.expected_f1, "1b3ab6cab41bc775742b2b664a973067b530");
        assert_eq!(ok.expected_f4, "27116ee176270d");
        assert_eq!(ok.segments.f1, ok.expected_f1);

        let bad = verify_guid(&g, "0123456789abcdef").unwrap();
        assert!(!bad.valid);
        assert!(!bad.f1_match);
        assert!(!bad.f4_match);

        // Only F1 corrupted: F4 still matches.
        let mut parts: Vec<String> = g.split('.').map(str::to_string).collect();
        parts[0] = "0".repeat(36);
        let corrupted = parts.join(".");
        let v = verify_guid(&corrupted, "deadbeefcafebabe").unwrap();
        assert!(!v.valid);
        assert!(!v.f1_match);
        assert!(v.f4_match);

        // Uppercase hex still matches (reference compares lowercased).
        let upper = g.to_uppercase();
        assert!(verify_guid(&upper, "deadbeefcafebabe").unwrap().valid);
    }

    #[test]
    fn invalid_inputs() {
        for bad in [
            "",
            "xyz",
            "12345",
            "0123456789abcdefff",
            "0123456789abcde",
        ] {
            assert!(build_guid(bad).is_err(), "android_id={bad}");
            assert!(normalize_android_id(bad).is_err());
        }
        assert!(build_guid_with("0123456789abcdef", Some("xyz"), "", None).is_err());
        assert!(parse_guid("a.b.c").is_err());
    }

    #[test]
    fn normalize_preserves_case() {
        let mixed = "4B83c5E60a33F2d6";
        assert_eq!(normalize_android_id(mixed).unwrap(), mixed);
    }

    #[test]
    fn native_f2_vectors() {
        let vectors = [
            ("02:11:22:33:44:55", "8a33621cf83e8c"),
            ("02:11:22:33:44:56", "bab10abf06e0b1"),
            ("aabbccddeeff", "ba6bc600e5b58f"),
        ];
        for (mac, expected) in vectors {
            assert_eq!(f2_from_mac(mac).unwrap(), expected, "mac={mac}");
            assert_eq!(
                hex_lower(&f2(mac).unwrap()),
                expected,
                "raw f2 for {mac}"
            );
        }
    }

    #[test]
    fn mac_notations() {
        let expected = f2_from_mac("aabbccddeeff").unwrap();
        for mac in [
            "aA:Bb:cC:Dd:eE:fF",
            "AA-BB-CC-DD-EE-FF",
            "aabbccddeeff",
        ] {
            assert_eq!(f2_from_mac(mac).unwrap(), expected, "mac={mac}");
        }
        assert_eq!(
            f2_from_mac_bytes(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]).unwrap(),
            expected
        );
        assert_eq!(
            f2_bytes(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]).unwrap(),
            [0xba, 0x6b, 0xc6, 0x00, 0xe5, 0xb5, 0x8f]
        );
    }

    #[test]
    fn invalid_mac() {
        for bad in [
            "",
            "0011223344",
            "00112233445566",
            "0:11:22:33:44:55",
            "02:11-22:33:44:55",
            "02:11:22:33:44:gg",
            "02 11 22 33 44 55",
            "02:11:22:33:44:55 ",
        ] {
            assert!(f2_from_mac(bad).is_err(), "mac={bad:?}");
        }
        assert!(f2_from_mac_bytes(b"short").is_err());
        assert!(f2_from_mac_bytes(&[0u8; 7]).is_err());
    }

    #[test]
    fn mac_guid_native_samples() {
        let samples = [
            (
                "504757af35065762",
                "3b28f739c3319708347dde1836c1ab6eb66a",
                "05ce88f0e515ea",
            ),
            (
                "4b83c5e60a33f2d6",
                "2c3362d531abd4c8b7ad8024e64f1d0a63ca",
                "56630dc1f5028e",
            ),
        ];
        for (aid, first, fourth) in samples {
            let actual =
                build_guid_with(aid, None, "", Some("02:11:22:33:44:55")).unwrap();
            let expected = format!(
                "{first}.8a33621cf83e8c.{}.{fourth}.{}.{}",
                Z14, Z14, Z14
            );
            assert_eq!(actual, expected);
            assert!(verify_guid(&actual, aid).unwrap().valid);
            assert_eq!(
                build_guid_with_mac_bytes(aid, &[0x02, 0x11, 0x22, 0x33, 0x44, 0x55], "").unwrap(),
                expected
            );
        }
    }

    #[test]
    fn mac_and_explicit_f2_conflict() {
        for f2 in [Some(DEFAULT_F2), Some(OBSERVED_F2), Some("")] {
            let err = build_guid_with("4b83c5e60a33f2d6", f2, "", Some("021122334455"))
                .unwrap_err();
            assert!(err.contains("mutually exclusive"), "err={err}");
        }
        assert_eq!(
            build_guid_with("4b83c5e60a33f2d6", Some(""), "", None).unwrap(),
            EXPECTED_GUID
        );
    }

    #[test]
    fn build_all_mirrors_segments_and_hex() {
        let bundle = build_all("4b83c5e60a33f2d6").unwrap();
        assert_eq!(bundle.android_id, "4b83c5e60a33f2d6");
        assert_eq!(bundle.guid, EXPECTED_GUID);
        assert_eq!(bundle.f1, "2c3362d531abd4c8b7ad8024e64f1d0a63ca");
        assert_eq!(bundle.f2, DEFAULT_F2);
        assert_eq!(bundle.f3, Z14);
        assert_eq!(bundle.f4, "56630dc1f5028e");
        assert_eq!(bundle.f5, Z14);
        assert_eq!(bundle.f6, Z14);
        assert_eq!(bundle.length, 111);
        assert_eq!(bundle.f1_bytes.len(), 18);
        assert_eq!(bundle.f1_digest.len(), 20);
        assert_eq!(
            bundle.f1_digest_hex,
            "2c3362d531abd4c8b7ad8024e64f1d0a63caf312"
        );
        assert_eq!(bundle.f2_bytes, Some([0u8; 7]));
        assert_eq!(
            hex_lower(&bundle.f4_bytes),
            bundle.f4
        );
        assert_eq!(bundle.segments, parse_guid(&bundle.guid).unwrap());

        let with_mac = build_all_with(
            "4b83c5e60a33f2d6",
            None,
            "",
            Some("02:11:22:33:44:55"),
        )
        .unwrap();
        assert_eq!(with_mac.f2, "8a33621cf83e8c");
        assert_eq!(
            with_mac.f2_bytes,
            Some([0x8a, 0x33, 0x62, 0x1c, 0xf8, 0x3e, 0x8c])
        );

        let by_bytes =
            build_all_with_mac_bytes("4b83c5e60a33f2d6", &[0x02, 0x11, 0x22, 0x33, 0x44, 0x55], "")
                .unwrap();
        assert_eq!(by_bytes, with_mac);

        let free = build_all_with(
            "4b83c5e60a33f2d6",
            Some("zzzzzzzzzzzzzz"),
            "ABCDEFGHIJKLMN",
            None,
        )
        .unwrap();
        assert_eq!(free.f2, "zzzzzzzzzzzzzz");
        assert_eq!(free.f2_bytes, None);
        assert_eq!(free.f3, "ABCDEFGHIJKLMN");
    }
}
