//! Minimal, zero-dependency pure-Rust ASN.1 DER PKCS#7 Authenticode feature extractor
//! matching `thrember`'s 8-dimensional `AuthenticodeSignature` block (`2472..2480`):
//!
//! - `[0]` `num_certs`          : count of Authenticode SignedData structures (including nested SHA-256 dual-sigs)
//! - `[1]` `self_signed`        : 1 if any non-root certificate has identical DER `issuer == subject`
//! - `[2]` `empty_program_name` : 1 if `SpcSpOpusInfo` lacks a `programName` field
//! - `[3]` `no_countersigner`   : 1 if a SignedData block has no countersignature / RFC3161 timestamp
//! - `[4]` `parse_error`        : 1 if DER/PKCS#7 structure failed to parse cleanly
//! - `[5]` `chain_max_depth`    : maximum number of X.509 certificates embedded in a SignedData
//! - `[6]` `latest_signing_time`: latest countersigner Unix timestamp (seconds)
//! - `[7]` `signing_time_diff`  : `signing_time - pe_coff_timestamp` for the last countersigned SignedData

/// Raw DER TLV node.
#[derive(Clone, Copy)]
struct Der<'a> {
    tag: u8,
    raw: &'a [u8],
    body: &'a [u8],
}

fn read_der<'a>(input: &'a [u8]) -> Option<(Der<'a>, &'a [u8])> {
    let &tag = input.first()?;
    let &b1 = input.get(1)?;
    let (len, hdr_len) = if b1 & 0x80 == 0 {
        (b1 as usize, 2usize)
    } else {
        let nbytes = (b1 & 0x7f) as usize;
        if nbytes == 0 || nbytes > 4 {
            // Indefinite-length BER or absurd length
            return None;
        }
        let lb = input.get(2..2 + nbytes)?;
        let mut l = 0usize;
        for &b in lb {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + nbytes)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((
        Der {
            tag,
            raw: &input[..end],
            body: &input[hdr_len..end],
        },
        &input[end..],
    ))
}

/// Iterate immediate DER children inside a constructed body.
fn children<'a>(mut body: &'a [u8]) -> Vec<Der<'a>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let Some((node, rest)) = read_der(body) else {
            break;
        };
        out.push(node);
        body = rest;
    }
    out
}

// Well-known DER-encoded OID value bytes (without tag 0x06 + length):
// 1.2.840.113549.1.7.2     (PKCS#7 signedData)
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
// 1.3.6.1.4.1.311.2.1.12   (SPC_SP_OPUS_INFO_OBJID)
const OID_SPC_OPUS_INFO: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0c];
// 1.2.840.113549.1.9.6     (countersignature)
const OID_COUNTERSIGNATURE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06];
// 1.2.840.113549.1.9.5     (signingTime)
const OID_SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
// 1.3.6.1.4.1.311.3.3.1    (szOID_RFC3161_counterSign)
const OID_MS_RFC3161: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01];
// 1.3.6.1.4.1.311.2.4.1    (szOID_NESTED_SIGNATURE)
const OID_NESTED_SIG: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01];
// 1.2.840.113549.1.9.16.2.14 (id-aa-timeStampToken)
const OID_TIMESTAMP_TOKEN: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e];

#[derive(Default)]
struct AuthStats {
    num_certs: u32,
    self_signed: u32,
    empty_program_name: u32,
    no_countersigner: u32,
    parse_error: u32,
    chain_max_depth: u32,
    latest_signing_time: f64,
    signing_time_diff: f64,
}

/// Extract the 8 Authenticode features from a PE security directory slice (`cert_off..cert_off+cert_sz`).
pub fn extract_authenticode(data: &[u8], sec_file_off: u32, sec_size: u32, pe_timestamp: u32, out: &mut [f32]) {
    debug_assert_eq!(out.len(), 8);
    if sec_file_off == 0 || sec_size < 8 {
        return;
    }
    let off = sec_file_off as usize;
    let sz = sec_size as usize;
    if off.checked_add(sz).is_none_or(|e| e > data.len()) {
        return;
    }

    let mut stats = AuthStats::default();
    let mut pos = off;
    let end = off + sz;
    let mut visited_any = false;

    while pos + 8 <= end {
        let dw_len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let w_type = u16::from_le_bytes(data[pos + 6..pos + 8].try_into().unwrap());
        if dw_len < 8 || pos + dw_len > end {
            if !visited_any {
                stats.parse_error = 1;
            }
            break;
        }
        if w_type == 0x0002 {
            // WIN_CERT_TYPE_PKCS_SIGNED_DATA
            visited_any = true;
            let pkcs7 = &data[pos + 8..pos + dw_len];
            if !parse_content_info(pkcs7, pe_timestamp, &mut stats, 0) {
                stats.parse_error = 1;
            }
        }
        // WIN_CERTIFICATE entries are 8-byte aligned.
        let step = (dw_len + 7) & !7;
        if step == 0 {
            break;
        }
        pos = pos.saturating_add(step);
    }

    out[0] = stats.num_certs as f32;
    out[1] = stats.self_signed as f32;
    out[2] = stats.empty_program_name as f32;
    out[3] = stats.no_countersigner as f32;
    out[4] = stats.parse_error as f32;
    out[5] = stats.chain_max_depth as f32;
    out[6] = stats.latest_signing_time as f32;
    out[7] = stats.signing_time_diff as f32;
}

fn parse_content_info(blob: &[u8], pe_timestamp: u32, stats: &mut AuthStats, depth: u8) -> bool {
    if depth > 4 {
        return false;
    }
    let Some((seq, _)) = read_der(blob) else {
        return false;
    };
    if seq.tag != 0x30 {
        return false;
    }
    let ch = children(seq.body);
    if ch.len() < 2 || ch[0].tag != 0x06 || ch[0].body != OID_SIGNED_DATA || ch[1].tag != 0xa0 {
        return false;
    }
    let Some((sd_seq, _)) = read_der(ch[1].body) else {
        return false;
    };
    if sd_seq.tag != 0x30 {
        return false;
    }
    let sd_fields = children(sd_seq.body);
    // SignedData ::= SEQUENCE { version, digestAlgorithms, contentInfo, [0] certificates OPTIONAL, [1] crls OPTIONAL, signerInfos }
    if sd_fields.len() < 4 {
        return false;
    }

    // Certificates ([0] IMPLICIT)
    let mut certs: Vec<Der<'_>> = Vec::new();
    let mut signer_infos_node: Option<Der<'_>> = None;
    for f in &sd_fields[3..] {
        if f.tag == 0xa0 {
            certs = children(f.body);
        } else if f.tag == 0x31 {
            signer_infos_node = Some(*f);
        }
    }

    let Some(si_set) = signer_infos_node else {
        return false;
    };
    let si_list = children(si_set.body);
    let Some(signer_info) = si_list.first() else {
        return false;
    };
    if signer_info.tag != 0x30 {
        return false;
    }

    stats.num_certs += 1;

    // Certificate chain depth & self-signed check (matches signify: check certs[:-1] for issuer == subject)
    let n_certs = certs.len() as u32;
    if n_certs > stats.chain_max_depth {
        stats.chain_max_depth = n_certs;
    }
    if certs.len() > 1 {
        for cert in &certs[..certs.len() - 1] {
            if is_cert_self_signed(*cert) {
                stats.self_signed = 1;
            }
        }
    }

    // Walk SignerInfo fields to inspect authenticatedAttributes ([0]) and unauthenticatedAttributes ([1])
    let si_fields = children(signer_info.body);
    let mut has_program_name = false;
    let mut signing_time: Option<f64> = None;
    let mut nested_sigs: Vec<&[u8]> = Vec::new();

    for f in &si_fields {
        if f.tag == 0xa0 {
            // authenticatedAttributes
            for attr in children(f.body) {
                if attr.tag != 0x30 {
                    continue;
                }
                let af = children(attr.body);
                if af.len() >= 2 && af[0].tag == 0x06 && af[0].body == OID_SPC_OPUS_INFO && af[1].tag == 0x31 {
                    if opus_info_has_program_name(af[1].body) {
                        has_program_name = true;
                    }
                }
            }
        } else if f.tag == 0xa1 {
            // unauthenticatedAttributes
            for attr in children(f.body) {
                if attr.tag != 0x30 {
                    continue;
                }
                let af = children(attr.body);
                if af.len() < 2 || af[0].tag != 0x06 || af[1].tag != 0x31 {
                    continue;
                }
                let oid = af[0].body;
                if oid == OID_COUNTERSIGNATURE {
                    if let Some(ts) = extract_pk7_countersigner_time(af[1].body) {
                        signing_time = Some(ts);
                    }
                } else if oid == OID_MS_RFC3161 || oid == OID_TIMESTAMP_TOKEN {
                    if let Some(ts) = extract_rfc3161_time(af[1].body) {
                        signing_time = Some(ts);
                    }
                } else if oid == OID_NESTED_SIG {
                    for ns in children(af[1].body) {
                        nested_sigs.push(ns.raw);
                    }
                }
            }
        }
    }

    if !has_program_name {
        stats.empty_program_name = 1;
    }
    if let Some(ts) = signing_time {
        if ts >= stats.latest_signing_time {
            stats.latest_signing_time = ts;
        }
        stats.signing_time_diff = ts - (pe_timestamp as f64);
    } else {
        stats.no_countersigner = 1;
    }

    for ns in nested_sigs {
        let _ = parse_content_info(ns, pe_timestamp, stats, depth + 1);
    }

    true
}

/// Check X.509 Certificate TBSCertificate for identical raw DER `issuer == subject`.
fn is_cert_self_signed(cert: Der<'_>) -> bool {
    if cert.tag != 0x30 {
        return false;
    }
    let outer = children(cert.body);
    let Some(tbs) = outer.first() else {
        return false;
    };
    if tbs.tag != 0x30 {
        return false;
    }
    let f = children(tbs.body);
    // TBSCertificate: [0] version (optional), serialNumber, signature, issuer, validity, subject
    let base = if f.first().is_some_and(|n| n.tag == 0xa0) { 1 } else { 0 };
    if f.len() <= base + 4 {
        return false;
    }
    let issuer = f[base + 2];
    let subject = f[base + 4];
    issuer.tag == 0x30 && subject.tag == 0x30 && issuer.raw == subject.raw
}

/// SpcSpOpusInfo ::= SEQUENCE { programName [0] EXPLICIT SpcString OPTIONAL, moreInfo [1] ... }
fn opus_info_has_program_name(set_body: &[u8]) -> bool {
    let Some((seq, _)) = read_der(set_body) else {
        return false;
    };
    if seq.tag != 0x30 {
        return false;
    }
    for f in children(seq.body) {
        if f.tag == 0xa0 && !f.body.is_empty() {
            return true;
        }
    }
    false
}

/// Standard PKCS#9 Countersigner (SignerInfo containing authenticatedAttribute `signingTime`).
fn extract_pk7_countersigner_time(set_body: &[u8]) -> Option<f64> {
    let (si, _) = read_der(set_body)?;
    if si.tag != 0x30 {
        return None;
    }
    for f in children(si.body) {
        if f.tag == 0xa0 {
            for attr in children(f.body) {
                if attr.tag != 0x30 {
                    continue;
                }
                let af = children(attr.body);
                if af.len() >= 2 && af[0].tag == 0x06 && af[0].body == OID_SIGNING_TIME && af[1].tag == 0x31 {
                    if let Some((t_node, _)) = read_der(af[1].body) {
                        if let Some(ts) = parse_asn1_time(t_node) {
                            return Some(ts);
                        }
                    }
                }
            }
        }
    }
    None
}

/// RFC 3161 TimeStampToken (SignedData whose encapsulated `TSTInfo` contains `genTime` GeneralizedTime).
fn extract_rfc3161_time(set_body: &[u8]) -> Option<f64> {
    // Walk down to GeneralizedTime (0x18) inside encapsulated contentInfo (OCTET STRING -> SEQUENCE -> GeneralizedTime)
    let (ci, _) = read_der(set_body)?;
    if ci.tag != 0x30 {
        return None;
    }
    let ch = children(ci.body);
    if ch.len() < 2 || ch[1].tag != 0xa0 {
        return None;
    }
    let (sd, _) = read_der(ch[1].body)?;
    let sd_f = children(sd.body);
    if sd_f.len() < 3 || sd_f[2].tag != 0x30 {
        return None;
    }
    let eci = children(sd_f[2].body);
    if eci.len() < 2 || eci[1].tag != 0xa0 {
        return None;
    }
    let (oct, _) = read_der(eci[1].body)?;
    if oct.tag != 0x04 {
        return None;
    }
    let (tst, _) = read_der(oct.body)?;
    if tst.tag != 0x30 {
        return None;
    }
    for f in children(tst.body) {
        if f.tag == 0x18 || f.tag == 0x17 {
            if let Some(ts) = parse_asn1_time(f) {
                return Some(ts);
            }
        }
    }
    None
}

/// Parse ASN.1 UTCTime (`0x17`, `YYMMDDHHMMSSZ`) or GeneralizedTime (`0x18`, `YYYYMMDDHHMMSS(.fff)?Z`) to Unix seconds.
fn parse_asn1_time(node: Der<'_>) -> Option<f64> {
    let s = std::str::from_utf8(node.body).ok()?;
    let b = s.as_bytes();
    let d2 = |off: usize| -> Option<i64> {
        let a = *b.get(off)? as i64 - b'0' as i64;
        let c = *b.get(off + 1)? as i64 - b'0' as i64;
        if !(0..=9).contains(&a) || !(0..=9).contains(&c) {
            return None;
        }
        Some(a * 10 + c)
    };

    let (year, month, day, hour, min, sec) = if node.tag == 0x17 && b.len() >= 12 {
        let yy = d2(0)?;
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (year, d2(2)?, d2(4)?, d2(6)?, d2(8)?, d2(10)?)
    } else if node.tag == 0x18 && b.len() >= 14 {
        let year = d2(0)? * 100 + d2(2)?;
        (year, d2(4)?, d2(6)?, d2(8)?, d2(10)?, d2(12)?)
    } else {
        return None;
    };

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some((days * 86400 + hour * 3600 + min * 60 + sec) as f64)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
