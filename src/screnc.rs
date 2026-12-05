//! Decoder for script blocks made by the Windows Script Encoder (`#@~^` ... `^#~@`), as ClamAV's
//! HTML normaliser applies it to `<script language="JScript.Encode">` and `"VBScript.Encode"`
//! elements (observed with `sigtool --html-normalise` on constructed blocks).
//!
//! A block is the marker `#@~^`, eight bytes of length field, the encoded data and twelve bytes
//! of checksum and end marker. The data bytes 0x09 and 0x20..=0x7f except `<`, `>` and `@` are
//! substituted through one of three tables, chosen by the position of the byte in the decoded
//! output (cycling every 64 bytes); `@` starts a two-byte escape.

/// Table for each position modulo 64.
const PICK: [u8; 64] = [
    1, 2, 0, 1, 2, 0, 2, 0, 0, 2, 0, 2, 1, 0, 2, 0, 1, 0, 2, 0, 1, 1, 2, 0, 0, 2, 1, 0, 2, 0, 0, 2, //
    1, 1, 0, 2, 0, 2, 0, 1, 0, 1, 1, 2, 0, 1, 0, 2, 1, 0, 2, 0, 1, 1, 2, 0, 0, 1, 1, 2, 0, 1, 0, 2,
];

/// Plain byte for each encoded byte in the three tables (identity outside the substituted set).
/// Each table maps two encoded bytes to whitespace; which of them is the tab and which the space
/// cannot be told from any output (both are dropped or written as a space).
static DECODE: [[u8; 3]; 128] = [
    [0x00, 0x00, 0x00], [0x01, 0x01, 0x01], [0x02, 0x02, 0x02], [0x03, 0x03, 0x03],
    [0x04, 0x04, 0x04], [0x05, 0x05, 0x05], [0x06, 0x06, 0x06], [0x07, 0x07, 0x07],
    [0x08, 0x08, 0x08], [0x7b, 0x57, 0x6e], [0x0a, 0x0a, 0x0a], [0x0b, 0x0b, 0x0b],
    [0x0c, 0x0c, 0x0c], [0x0d, 0x0d, 0x0d], [0x0e, 0x0e, 0x0e], [0x0f, 0x0f, 0x0f],
    [0x10, 0x10, 0x10], [0x11, 0x11, 0x11], [0x12, 0x12, 0x12], [0x13, 0x13, 0x13],
    [0x14, 0x14, 0x14], [0x15, 0x15, 0x15], [0x16, 0x16, 0x16], [0x17, 0x17, 0x17],
    [0x18, 0x18, 0x18], [0x19, 0x19, 0x19], [0x1a, 0x1a, 0x1a], [0x1b, 0x1b, 0x1b],
    [0x1c, 0x1c, 0x1c], [0x1d, 0x1d, 0x1d], [0x1e, 0x1e, 0x1e], [0x1f, 0x1f, 0x1f],
    [0x32, 0x2e, 0x2d], [0x30, 0x47, 0x75], [0x21, 0x7a, 0x52], [0x29, 0x56, 0x60],
    [0x5b, 0x42, 0x71], [0x38, 0x6a, 0x5e], [0x33, 0x2f, 0x49], [0x3d, 0x26, 0x5c],
    [0x58, 0x49, 0x62], [0x3a, 0x41, 0x7d], [0x35, 0x34, 0x29], [0x65, 0x32, 0x36],
    [0x39, 0x5b, 0x20], [0x5c, 0x76, 0x7c], [0x56, 0x72, 0x7a], [0x73, 0x43, 0x7f],
    [0x66, 0x38, 0x6b], [0x4e, 0x39, 0x63], [0x45, 0x70, 0x33], [0x6b, 0x45, 0x2b],
    [0x62, 0x68, 0x68], [0x59, 0x71, 0x51], [0x78, 0x4f, 0x66], [0x5e, 0x09, 0x76],
    [0x7d, 0x62, 0x31], [0x4a, 0x44, 0x64], [0x6d, 0x23, 0x54], [0x71, 0x75, 0x43],
    [0x3c, 0x3c, 0x3c], [0x60, 0x7e, 0x3a], [0x3e, 0x3e, 0x3e], [0x53, 0x5e, 0x7e],
    [0x40, 0x40, 0x40], [0x42, 0x77, 0x45], [0x27, 0x4a, 0x2c], [0x48, 0x61, 0x2a],
    [0x72, 0x5d, 0x74], [0x75, 0x22, 0x27], [0x31, 0x4b, 0x37], [0x37, 0x6f, 0x44],
    [0x4d, 0x4e, 0x79], [0x52, 0x3b, 0x59], [0x22, 0x4c, 0x2f], [0x54, 0x50, 0x6f],
    [0x6a, 0x67, 0x26], [0x47, 0x2a, 0x72], [0x64, 0x7d, 0x6a], [0x2d, 0x74, 0x39],
    [0x09, 0x54, 0x7b], [0x7f, 0x2b, 0x3f], [0x2e, 0x2d, 0x38], [0x4c, 0x2c, 0x77],
    [0x5d, 0x30, 0x67], [0x7e, 0x6e, 0x53], [0x6c, 0x6b, 0x47], [0x6f, 0x66, 0x34],
    [0x79, 0x35, 0x78], [0x74, 0x25, 0x5d], [0x43, 0x21, 0x30], [0x26, 0x64, 0x23],
    [0x76, 0x4d, 0x5a], [0x25, 0x52, 0x5b], [0x24, 0x63, 0x6c], [0x2b, 0x3f, 0x48],
    [0x28, 0x7b, 0x55], [0x23, 0x78, 0x70], [0x41, 0x29, 0x69], [0x34, 0x28, 0x2e],
    [0x20, 0x73, 0x4c], [0x2a, 0x59, 0x21], [0x44, 0x33, 0x24], [0x3f, 0x7f, 0x4e],
    [0x77, 0x6d, 0x50], [0x3b, 0x55, 0x09], [0x55, 0x53, 0x56], [0x69, 0x7c, 0x73],
    [0x61, 0x3a, 0x35], [0x63, 0x5f, 0x61], [0x50, 0x65, 0x4b], [0x67, 0x46, 0x58],
    [0x51, 0x58, 0x3b], [0x49, 0x31, 0x57], [0x4f, 0x69, 0x22], [0x46, 0x6c, 0x6d],
    [0x68, 0x5a, 0x4d], [0x7c, 0x48, 0x25], [0x36, 0x27, 0x28], [0x70, 0x5c, 0x46],
    [0x6e, 0x3d, 0x4a], [0x7a, 0x24, 0x32], [0x2f, 0x79, 0x41], [0x5f, 0x37, 0x3d],
    [0x4b, 0x60, 0x5f], [0x5a, 0x51, 0x4f], [0x2c, 0x20, 0x42], [0x57, 0x36, 0x65],
];

/// One decoded block.
pub(crate) struct Block {
    /// The length field as read (eight bytes, fewer when the input ends inside it).
    pub field: Vec<u8>,
    /// The decoded data.
    pub decoded: Vec<u8>,
    /// Bytes of the length field or of the trailer held back when the input ends inside them;
    /// they are written out as they are.
    pub pending: Vec<u8>,
    /// Position after the block.
    pub end: usize,
    /// The input ended right after an `@`.
    pub dangling: bool,
}

/// Value of a length field character; an invalid one counts as -1 in the second and third
/// position and as 0 elsewhere (observed: `A!AAAA` decodes 61439 bytes, `!QAAAA` one).
fn b64(c: u8, k: usize) -> i64 {
    match c {
        b'A'..=b'Z' => (c - b'A') as i64,
        b'a'..=b'z' => (c - b'a') as i64 + 26,
        b'0'..=b'9' => (c - b'0') as i64 + 52,
        b'+' => 62,
        b'/' => 63,
        _ if k == 1 || k == 2 => -1,
        _ => 0,
    }
}

/// Decodes the block whose marker `#@~^` ends at `b[i]`. CR and NUL are skipped everywhere; a
/// line feed counts as a byte of the length field and of the trailer, is skipped in the data,
/// except that line feeds right after the length field become one encoded space. The length is
/// the number of data bytes (an escape counts two) as a little-endian value in base64; when an
/// escape steps over the end, decoding runs to the end of the input. A byte >= 0x80 is copied with
/// the byte after it, counted once and given no position; other bytes outside the substituted set
/// are copied.
/// After the data, twelve bytes (checksum and `^#~@`) are skipped whatever they are.
pub(crate) fn decode(b: &[u8], i: usize) -> Block {
    let mut j = i;
    let mut field = Vec::with_capacity(8);
    while field.len() < 8 && j < b.len() {
        if !matches!(b[j], b'\r' | 0) {
            field.push(b[j]);
        }
        j += 1;
    }
    if field.len() < 8 {
        return Block { pending: field.clone(), field, decoded: Vec::new(), end: b.len(), dangling: false };
    }
    let v: Vec<i64> = field[..6].iter().enumerate().map(|(k, &c)| b64(c, k)).collect();
    let len = (v[0] << 2) + (v[1] >> 4) + ((v[1] & 0xf) << 12) + ((v[2] >> 2) << 8) + ((v[2] & 3) << 22) + (v[3] << 16) + ((v[4] << 2) << 24) + ((v[5] >> 4) << 24);
    let mut decoded = Vec::new();
    let mut dangling = false;
    if len > 0 {
        let mut rem = len;
        let mut pos = 0usize;
        let mut start = true;
        while j < b.len() && rem != 0 {
            let c = b[j];
            let mut x = c;
            match c {
                b'\r' | 0 => {
                    j += 1;
                    continue;
                }
                b'\n' if start => {
                    while j < b.len() && matches!(b[j], b'\n' | b'\r' | 0) {
                        j += 1;
                    }
                    j -= 1;
                    x = b' ';
                }
                b'\n' => {
                    j += 1;
                    continue;
                }
                0x80.. => {
                    // a double-byte character: copied with the byte after it, counted once
                    decoded.extend_from_slice(&b[j..(j + 2).min(b.len())]);
                    j += 2;
                    rem -= 1;
                    start = false;
                    continue;
                }
                b'@' => {
                    let Some(&e) = b.get(j + 1) else {
                        j += 1;
                        dangling = true;
                        break;
                    };
                    decoded.push(match e {
                        b'&' => b'\n',
                        b'#' => b'\r',
                        b'*' => b'>',
                        b'!' => b'<',
                        b'$' => b'@',
                        _ => 0xff,
                    });
                    j += 2;
                    pos += 1;
                    rem -= 2;
                    start = false;
                    continue;
                }
                _ => {}
            }
            decoded.push(DECODE.get(x as usize).map_or(x, |t| t[PICK[pos % 64] as usize]));
            j += 1;
            pos += 1;
            rem -= 1;
            start = false;
        }
        if rem != 0 {
            return Block { field, decoded, pending: Vec::new(), end: b.len(), dangling };
        }
    }
    let mut pending = Vec::new();
    while pending.len() < 12 && j < b.len() {
        if !matches!(b[j], b'\r' | 0) {
            pending.push(b[j]);
        }
        j += 1;
    }
    if pending.len() == 12 {
        pending.clear();
    }
    Block { field, decoded, pending, end: j, dangling }
}
