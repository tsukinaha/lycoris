//! Ported from apple-auth `src/sap/certificate.cpp` (MIT), with a minimal
//! DER/X.509 reader and RSA arithmetic instead of Mbed TLS.
//!
//! The container is `u8 version=1, u8 count, count * (u32be length, DER)`.
//! Every certificate is parsed strictly (exactly `length` bytes); each one
//! after the first is verified against the previous certificate's key, the
//! leaf's SAP marker extension must carry a DER NULL, and the leaf RSA key
//! must be 2048-bit with exponent 65537 and an 8-byte serial.

use num_bigint::BigUint;

use super::data::certificate_marker;
use super::{SapError, SapResult};

pub(crate) struct CertificateParameters {
    pub(crate) modulus: [u8; 256],
    pub(crate) identifier: [u8; 8],
}

struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
}

fn invalid(message: &str) -> SapError {
    SapError::new(message)
}

fn tlv(input: &[u8]) -> SapResult<Tlv<'_>> {
    if input.len() < 2 {
        return Err(invalid("Truncated DER element"));
    }
    let tag = input[0];
    if tag & 0x1f == 0x1f {
        return Err(invalid("Unsupported DER tag"));
    }
    let first = input[1] as usize;
    let (length, header) = if first & 0x80 == 0 {
        (first, 2)
    } else {
        let count = first & 0x7f;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(invalid("Unsupported DER length"));
        }
        let mut length = 0usize;
        for byte in 0..count {
            length = (length << 8) | input[2 + byte] as usize;
        }
        (length, 2 + count)
    };
    let end = header
        .checked_add(length)
        .ok_or_else(|| invalid("Truncated DER element"))?;
    if end > input.len() {
        return Err(invalid("Truncated DER element"));
    }
    Ok(Tlv {
        tag,
        value: &input[header..end],
        raw: &input[..end],
    })
}

fn children(input: &[u8]) -> SapResult<Vec<Tlv<'_>>> {
    let mut result = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let element = tlv(rest)?;
        rest = &rest[element.raw.len()..];
        result.push(element);
    }
    Ok(result)
}

fn expect(tag: u8, element: &Tlv<'_>, what: &str) -> SapResult<()> {
    if element.tag != tag {
        return Err(SapError::new(format!("Unexpected DER element for {what}")));
    }
    Ok(())
}

struct ParsedCertificate<'a> {
    tbs: &'a [u8],
    serial: &'a [u8],
    modulus: BigUint,
    exponent: u32,
    signature_oid: &'a [u8],
    signature: &'a [u8],
    sap_marker: bool,
}

/// Pinned Apple System Integration CA public modulus, extracted from the
/// first certificate in the repository's existing CERTIFICATE_HEX fixture.
/// The first response certificate must match this anchor; being self-signed
/// or merely appearing first in an untrusted response is not sufficient.
pub(crate) const TRUSTED_ROOT_MODULUS_HEX: &str = concat!(
    "dae00f9897cb5829862a0bb89e195a31c32d0e6a2c5201ee1d03fb824169cd5026367ab70c6f0e3903b8d41856a3",
    "08b23cc3fb3641e4d7c86760320b4e327d87f7fdcd53b01abafc1f6cc94507ad8238f3a87cc44ec2b156d93eb26d6d04",
    "411ac19a47c0ac157c2d7891ab07a265b17a83dd984b7740d8ee50ebc76b5808069757557d27f80ae6b515e7a793f9f1",
    "80e642793f16d3329d117641290a3109ef0f5bf8f3a7a9f7520dbbf82d74aca6491f1fce7b05a7853dbecfa2a7aa2385",
    "66fec516127e5be23177910209df7e7ee48ae0ec41ac172c04e0bc79a4897844068b3b4ba0bc84e2b082b532be041c03",
    "ed823e753714cf759f82316dcf091486d127",
);

fn trusted_root_modulus() -> &'static BigUint {
    static ROOT: std::sync::LazyLock<BigUint> = std::sync::LazyLock::new(|| {
        BigUint::parse_bytes(TRUSTED_ROOT_MODULUS_HEX.as_bytes(), 16)
            .expect("valid pinned SAP root modulus")
    });
    &ROOT
}

const OID_SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];

fn parse_integer_u32(value: &[u8]) -> SapResult<u32> {
    if value.is_empty() || value.len() > 4 {
        return Err(invalid("Unsupported RSA exponent"));
    }
    let mut result = 0u32;
    for byte in value {
        result = (result << 8) | *byte as u32;
    }
    Ok(result)
}

fn parse_certificate(der: &[u8]) -> SapResult<ParsedCertificate<'_>> {
    let outer = tlv(der)?;
    expect(0x30, &outer, "certificate")?;
    if outer.raw.len() != der.len() {
        return Err(invalid("Invalid DER certificate"));
    }
    let outer_fields = children(outer.value)?;
    if outer_fields.len() < 3 {
        return Err(invalid("Invalid DER certificate"));
    }
    let tbs = &outer_fields[0];
    expect(0x30, tbs, "tbsCertificate")?;
    let algorithm = &outer_fields[1];
    expect(0x30, algorithm, "signatureAlgorithm")?;
    let signature = &outer_fields[2];
    expect(0x03, signature, "signatureValue")?;
    if signature.value.is_empty() || signature.value[0] != 0 {
        return Err(invalid("Invalid DER signature bits"));
    }
    let algorithm_fields = children(algorithm.value)?;
    if algorithm_fields.is_empty() || algorithm_fields[0].tag != 0x06 {
        return Err(invalid("Invalid DER signature algorithm"));
    }
    let signature_oid = algorithm_fields[0].value;

    let tbs_fields = children(tbs.value)?;
    let mut index = 0;
    if !tbs_fields.is_empty() && tbs_fields[0].tag == 0xa0 {
        index = 1;
    }
    if tbs_fields.len() < index + 6 {
        return Err(invalid("Invalid DER tbsCertificate"));
    }
    let serial = &tbs_fields[index];
    expect(0x02, serial, "serialNumber")?;
    index += 1;
    index += 1; // signature AlgorithmIdentifier
    index += 1; // issuer
    index += 1; // validity
    index += 1; // subject
    let spki = &tbs_fields[index];
    expect(0x30, spki, "subjectPublicKeyInfo")?;

    // Unknown extensions are ignored except for the SAP marker, which is
    // the only extension the reference parser accepts by callback.
    let mut sap_marker = false;
    for element in &tbs_fields[index + 1..] {
        if element.tag != 0xa3 {
            continue;
        }
        let wrapper = tlv(element.value)?;
        expect(0x30, &wrapper, "extensions")?;
        for extension in children(wrapper.value)? {
            expect(0x30, &extension, "extension")?;
            let fields = children(extension.value)?;
            if fields.is_empty() || fields[0].tag != 0x06 {
                return Err(invalid("Invalid DER extension"));
            }
            let value = fields
                .last()
                .ok_or_else(|| invalid("Invalid DER extension"))?;
            if value.tag != 0x04 {
                return Err(invalid("Invalid DER extension"));
            }
            if fields[0].value == certificate_marker {
                if value.value != [0x05, 0x00] {
                    return Err(invalid("Invalid SAP certificate marker extension"));
                }
                sap_marker = true;
            }
        }
    }

    let spki_fields = children(spki.value)?;
    if spki_fields.len() < 2 {
        return Err(invalid("Invalid DER subjectPublicKeyInfo"));
    }
    expect(0x03, &spki_fields[1], "subjectPublicKey")?;
    if spki_fields[1].value.is_empty() || spki_fields[1].value[0] != 0 {
        return Err(invalid("Invalid DER public key bits"));
    }
    let key = tlv(&spki_fields[1].value[1..])?;
    expect(0x30, &key, "RSAPublicKey")?;
    let key_fields = children(key.value)?;
    if key_fields.len() < 2 {
        return Err(invalid("Invalid DER RSAPublicKey"));
    }
    expect(0x02, &key_fields[0], "RSA modulus")?;
    expect(0x02, &key_fields[1], "RSA exponent")?;
    let modulus = BigUint::from_bytes_be(key_fields[0].value);
    let exponent = parse_integer_u32(key_fields[1].value)?;

    Ok(ParsedCertificate {
        tbs: tbs.raw,
        serial: serial.value,
        modulus,
        exponent,
        signature_oid,
        signature: &signature.value[1..],
        sap_marker,
    })
}

fn digest_info(oid: &[u8], digest: &[u8]) -> SapResult<Vec<u8>> {
    // DigestInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }
    let algorithm: &[u8] = if oid == OID_SHA1_WITH_RSA {
        &[
            0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
        ]
    } else if oid == OID_SHA256_WITH_RSA {
        &[
            0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
            0x00,
        ]
    } else {
        return Err(invalid("Unsupported certificate signature algorithm"));
    };
    let mut body = algorithm.to_vec();
    body.push(0x04);
    body.push(digest.len() as u8);
    body.extend_from_slice(digest);
    let mut result = Vec::with_capacity(body.len() + 2);
    result.push(0x30);
    result.push(body.len() as u8);
    result.extend_from_slice(&body);
    Ok(result)
}

fn verify_signature(
    child: &ParsedCertificate<'_>,
    issuer: &ParsedCertificate<'_>,
) -> SapResult<()> {
    let digest = if child.signature_oid == OID_SHA1_WITH_RSA {
        super::crypto::sha1(child.tbs).to_vec()
    } else if child.signature_oid == OID_SHA256_WITH_RSA {
        use sha2::Digest as _;
        sha2::Sha256::digest(child.tbs).to_vec()
    } else {
        return Err(invalid("Unsupported certificate signature algorithm"));
    };
    let info = digest_info(child.signature_oid, &digest)?;
    let key_size = (issuer.modulus.bits() as usize).div_ceil(8);
    if child.signature.len() != key_size || key_size < info.len() + 11 {
        return Err(invalid("Invalid SAP certificate chain signature"));
    }
    let signature = BigUint::from_bytes_be(child.signature);
    if signature >= issuer.modulus {
        return Err(invalid("Invalid SAP certificate chain signature"));
    }
    let decrypted = signature.modpow(&BigUint::from(issuer.exponent), &issuer.modulus);
    let mut encoded = decrypted.to_bytes_be();
    if encoded.len() < key_size {
        let mut padded = vec![0u8; key_size - encoded.len()];
        padded.extend_from_slice(&encoded);
        encoded = padded;
    }
    let padding = key_size - info.len();
    if encoded.len() != key_size
        || encoded[0] != 0
        || encoded[1] != 1
        || encoded[padding - 1] != 0
        || encoded[padding..] != info
        || !encoded[2..padding - 1].iter().all(|byte| *byte == 0xff)
    {
        return Err(invalid("Invalid SAP certificate chain signature"));
    }
    Ok(())
}

pub(crate) fn certificate_parameters(data: &[u8]) -> SapResult<CertificateParameters> {
    if data.len() < 6 || data[0] != 1 || data[1] == 0 || data[1] > 8 {
        return Err(invalid("Unsupported SAP certificate container"));
    }
    let mut chain: Vec<ParsedCertificate<'_>> = Vec::new();
    let mut offset = 2usize;
    for _ in 0..data[1] {
        if data.len() - offset < 4 {
            return Err(invalid("Truncated certificate length"));
        }
        let mut length = 0usize;
        for byte in 0..4 {
            length = (length << 8) | data[offset + byte] as usize;
        }
        offset += 4;
        if length == 0 || length > data.len() - offset {
            return Err(invalid("Truncated certificate data"));
        }
        let certificate = parse_certificate(&data[offset..offset + length])?;
        if let Some(previous) = chain.last() {
            verify_signature(&certificate, previous)?;
        } else if certificate.modulus != *trusted_root_modulus() || certificate.exponent != 65537 {
            return Err(invalid(
                "SAP certificate chain is not anchored at the pinned Apple CA",
            ));
        }
        chain.push(certificate);
        offset += length;
    }
    let certificate = chain
        .last()
        .ok_or_else(|| invalid("Unsupported SAP certificate container"))?;
    if !certificate.sap_marker {
        return Err(invalid(
            "SAP leaf certificate is missing its marker extension",
        ));
    }
    if chain.len() < 2 {
        return Err(invalid(
            "SAP certificate chain must contain an issuer and a leaf",
        ));
    }
    if certificate.modulus.bits() != 2048 || certificate.exponent != 65537 {
        return Err(invalid("Unsupported SAP certificate key or identifier"));
    }
    if certificate.serial.len() != 8 {
        return Err(invalid("Unsupported SAP certificate key or identifier"));
    }
    let mut parameters = CertificateParameters {
        modulus: [0u8; 256],
        identifier: [0u8; 8],
    };
    let modulus = certificate.modulus.to_bytes_be();
    if modulus.len() != 256 {
        return Err(invalid("Unsupported SAP certificate key or identifier"));
    }
    parameters.modulus.copy_from_slice(&modulus);
    parameters.identifier.copy_from_slice(certificate.serial);
    Ok(parameters)
}

/// `rsa_public`: raw RSA with exponent 65537 over a 256-byte block.
pub(crate) fn rsa_public(encoded: &[u8; 256], modulus: &[u8; 256]) -> SapResult<[u8; 256]> {
    if modulus[0] & 0x80 == 0 || modulus[255] & 1 == 0 {
        return Err(invalid(
            "Expected a 256-byte RSA block and odd 2048-bit modulus",
        ));
    }
    let input = BigUint::from_bytes_be(encoded);
    let key = BigUint::from_bytes_be(modulus);
    if input >= key {
        return Err(invalid("RSA input exceeds modulus"));
    }
    let result = input.modpow(&BigUint::from(65537u32), &key);
    let value = result.to_bytes_be();
    let mut output = [0u8; 256];
    if value.len() > 256 {
        return Err(invalid("RSA result exceeds 256 bytes"));
    }
    output[256 - value.len()..].copy_from_slice(&value);
    Ok(output)
}
