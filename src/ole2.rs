//! Safe OLE2 / Compound File Binary Format (CFBF) parser and MS-OVBA VBA macro
//! source decompressor.
//!
//! Defenses: strict bounds checks, FAT/MiniFAT cycle detection via visited bitset,
//! and strict per-stream / total size caps.

const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FATSECT: u32 = 0xFFFF_FFFD;

const MAX_STREAMS: usize = 512;
const MAX_DIR_BYTES: usize = 4 << 20;

pub struct OleStream {
    pub name: String,
    pub data: Vec<u8>,
    /// Directory entry of the storage holding the stream; `u32::MAX` for data taken out of a stream
    /// and for entries outside the directory tree.
    pub storage: u32,
}

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}

fn sector_slice<'a>(data: &'a [u8], sect: u32, sect_size: usize) -> Option<&'a [u8]> {
    let off = (sect as usize).checked_add(1)?.checked_mul(sect_size)?;
    data.get(off..off.checked_add(sect_size)?)
}

fn read_chain(data: &[u8], fat: &[u32], start: u32, sect_size: usize, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    if start >= FATSECT || fat.is_empty() {
        return out;
    }
    let mut visited = vec![false; fat.len()];
    let mut cur = start;
    while (cur as usize) < fat.len() && out.len() < max_bytes {
        if visited[cur as usize] {
            break; // FAT cycle detected
        }
        visited[cur as usize] = true;
        let Some(slice) = sector_slice(data, cur, sect_size) else { break };
        let take = slice.len().min(max_bytes - out.len());
        out.extend_from_slice(&slice[..take]);
        cur = fat[cur as usize];
        if cur >= FATSECT {
            break;
        }
    }
    out
}

fn read_mini_chain(mini_stream: &[u8], minifat: &[u32], start: u32, mini_size: usize, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    if start >= FATSECT || minifat.is_empty() || mini_size == 0 {
        return out;
    }
    let mut visited = vec![false; minifat.len()];
    let mut cur = start;
    while (cur as usize) < minifat.len() && out.len() < max_bytes {
        if visited[cur as usize] {
            break; // MiniFAT cycle detected
        }
        visited[cur as usize] = true;
        let Some(off) = (cur as usize).checked_mul(mini_size) else { break };
        let Some(slice) = mini_stream.get(off..off.saturating_add(mini_size).min(mini_stream.len())) else { break };
        let take = slice.len().min(max_bytes - out.len());
        out.extend_from_slice(&slice[..take]);
        cur = minifat[cur as usize];
        if cur >= FATSECT {
            break;
        }
    }
    out
}

fn decode_utf16_name(raw: &[u8], byte_len: usize) -> String {
    let len = byte_len.min(raw.len()) & !1;
    let units: Vec<u16> = raw[..len].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units)
}

/// Extract all streams from an OLE2 compound file, plus decompressed MS-OVBA
/// VBA macro source code streams when present.
pub fn extract_streams(data: &[u8], max_stream_size: usize, max_total_size: usize) -> Vec<OleStream> {
    if data.len() < 512 || !data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Vec::new();
    }
    let Some(sect_shift) = rd16(data, 30) else { return Vec::new() };
    let Some(mini_shift) = rd16(data, 32) else { return Vec::new() };
    if !(7..=16).contains(&sect_shift) || !(4..=sect_shift).contains(&mini_shift) {
        return Vec::new();
    }
    let sect_size = 1usize << sect_shift;
    let mini_size = 1usize << mini_shift;
    let max_sectors = data.len() / sect_size;
    if max_sectors == 0 {
        return Vec::new();
    }

    let Some(dir_first) = rd32(data, 48) else { return Vec::new() };
    let mini_cutoff = rd32(data, 56).unwrap_or(4096) as usize;
    let minifat_first = rd32(data, 60).unwrap_or(ENDOFCHAIN);
    let difat_first = rd32(data, 68).unwrap_or(ENDOFCHAIN);
    let difat_count = rd32(data, 72).unwrap_or(0).min(1024);

    // 1. Collect FAT sector numbers from header DIFAT (109 entries) + DIFAT chain
    let mut fat_sectors: Vec<u32> = Vec::new();
    for i in 0..109 {
        if let Some(s) = rd32(data, 76 + i * 4) {
            if s < FATSECT {
                fat_sectors.push(s);
            }
        }
    }
    let mut dif_cur = difat_first;
    let mut dif_steps = 0u32;
    let entries_per_sect = sect_size / 4;
    while dif_cur < FATSECT && dif_steps < difat_count && entries_per_sect > 1 {
        dif_steps += 1;
        let Some(slice) = sector_slice(data, dif_cur, sect_size) else { break };
        for i in 0..entries_per_sect - 1 {
            if let Some(s) = rd32(slice, i * 4) {
                if s < FATSECT {
                    fat_sectors.push(s);
                }
            }
        }
        let next = rd32(slice, (entries_per_sect - 1) * 4).unwrap_or(ENDOFCHAIN);
        if next == dif_cur {
            break;
        }
        dif_cur = next;
    }

    // 2. Build FAT table (capped at max_sectors + entries_per_sect)
    let fat_cap = (max_sectors + entries_per_sect).min(1 << 20);
    let mut fat: Vec<u32> = Vec::with_capacity((fat_sectors.len() * entries_per_sect).min(fat_cap));
    for &fs in &fat_sectors {
        if fat.len() >= fat_cap {
            break;
        }
        let Some(slice) = sector_slice(data, fs, sect_size) else { continue };
        for chunk in slice.chunks_exact(4) {
            if fat.len() >= fat_cap {
                break;
            }
            fat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
    }
    if fat.is_empty() {
        return Vec::new();
    }

    // 3. Read Directory stream
    let dir_bytes = read_chain(data, &fat, dir_first, sect_size, MAX_DIR_BYTES);
    if dir_bytes.len() < 128 {
        return Vec::new();
    }

    // 4. Locate Root Entry (mini-stream) and read MiniFAT
    let mut mini_stream = Vec::new();
    let mut minifat: Vec<u32> = Vec::new();
    let root = &dir_bytes[..128];
    if root[66] == 5 {
        let root_start = rd32(root, 116).unwrap_or(ENDOFCHAIN);
        let root_size = rd64(root, 120).unwrap_or(0);
        let root_size = if sect_size == 512 { (root_size & 0xFFFF_FFFF) as usize } else { root_size.min(max_total_size as u64) as usize };
        if root_start < FATSECT && root_size > 0 {
            mini_stream = read_chain(data, &fat, root_start, sect_size, root_size.min(max_total_size));
        }
    }
    if minifat_first < FATSECT && !mini_stream.is_empty() {
        let mf_bytes = read_chain(data, &fat, minifat_first, sect_size, (1 << 20).min(max_total_size));
        minifat = mf_bytes.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    }

    // 5. Extract all stream entries
    let mut streams = Vec::new();
    let mut total = 0usize;
    let mut vba_offsets: Vec<(String, usize)> = Vec::new();

    let storages = parent_storages(&dir_bytes);
    for (index, entry) in dir_bytes.chunks_exact(128).enumerate().skip(1) {
        if streams.len() >= MAX_STREAMS || total >= max_total_size {
            break;
        }
        let obj_type = entry[66];
        if obj_type != 2 {
            continue; // only regular streams
        }
        let name_len = rd16(entry, 64).unwrap_or(0) as usize;
        let name = decode_utf16_name(&entry[..64], name_len);
        let start = rd32(entry, 116).unwrap_or(ENDOFCHAIN);
        let raw_size = rd64(entry, 120).unwrap_or(0);
        let size = if sect_size == 512 { (raw_size & 0xFFFF_FFFF) as usize } else { raw_size.min(max_stream_size as u64) as usize };
        if size == 0 || size > max_stream_size || start >= FATSECT {
            continue;
        }
        let budget = max_stream_size.min(max_total_size.saturating_sub(total));
        if size > budget {
            continue;
        }
        let mut content = if size < mini_cutoff && !mini_stream.is_empty() && !minifat.is_empty() {
            read_mini_chain(&mini_stream, &minifat, start, mini_size, size)
        } else {
            read_chain(data, &fat, start, sect_size, size)
        };
        content.truncate(size);
        if content.is_empty() {
            continue;
        }
        total += content.len();

        // If this is the VBA `dir` stream (MS-OVBA compressed), decompress it to find exact module offsets!
        if name.eq_ignore_ascii_case("dir") && content.first() == Some(&0x01) {
            if let Some(dir_decomp) = decompress_vba(&content, 2 << 20) {
                parse_vba_dir_offsets(&dir_decomp, &mut vba_offsets);
            }
        }

        // Unwrap OLE 1.0 Native Package (`\x01Ole10Native`) embedded payloads (common in .doc/.xls/.ppt droppers)
        if name.ends_with("Ole10Native") || name.eq_ignore_ascii_case("Ole10Native") {
            if let Some((emb_name, emb_data)) = extract_ole10native(&content) {
                if !emb_data.is_empty() && total + emb_data.len() <= max_total_size {
                    total += emb_data.len();
                    streams.push(OleStream { name: emb_name, data: emb_data, storage: u32::MAX });
                }
            }
        }

        // Unwrap PowerPoint Binary (`PowerPoint Document`) `ExOleObjStg` (0x1011) compressed embedded OLE2 storages!
        if name.eq_ignore_ascii_case("PowerPoint Document") {
            for emb in extract_ppt_exole(&content, max_stream_size, max_total_size.saturating_sub(total)) {
                total += emb.len();
                streams.push(OleStream { name: "ppt_ole.bin".into(), data: emb, storage: u32::MAX });
            }
        }

        // Extract embedded MS-CAB archives inside `.msi` OLE2 streams when prefixed
        if !content.starts_with(b"MSCF\0\0\0\0") && content.len() > 48 {
            if let Some(cab_off) = memchr::memmem::find(&content, b"MSCF\0\0\0\0") {
                let cab = &content[cab_off..];
                if cab.len() <= max_stream_size && total + cab.len() <= max_total_size {
                    total += cab.len();
                    streams.push(OleStream { name: format!("{name}.cab"), data: cab.to_vec(), storage: u32::MAX });
                }
            }
        }

        streams.push(OleStream { name, data: content, storage: storages.get(index).copied().unwrap_or(u32::MAX) });
    }

    // 6. Decompress MS-OVBA VBA macro module streams!
    let mut extra_vba = Vec::new();
    for s in &streams {
        if total >= max_total_size || streams.len() + extra_vba.len() >= MAX_STREAMS * 2 {
            break;
        }
        let budget = max_stream_size.min(max_total_size.saturating_sub(total));
        // First try exact offset from VBA `dir` stream
        let mut decompressed = None;
        if let Some((_, off)) = vba_offsets.iter().find(|(n, _)| n.eq_ignore_ascii_case(&s.name)) {
            if *off < s.data.len() {
                decompressed = decompress_vba(&s.data[*off..], budget);
            }
        }
        // Fallback: heuristic scan for MS-OVBA signature `0x01` followed by compressed chunk header
        // yielding recognizable VBA source (handles stomped/missing `dir` streams!)
        if decompressed.is_none() && s.data.len() >= 16 {
            decompressed = try_heuristic_vba(&s.data, budget);
        }
        if let Some(vba) = decompressed {
            if !vba.is_empty() {
                total += vba.len();
                extra_vba.push(OleStream { name: format!("{}.vba", s.name), data: vba, storage: u32::MAX });
            }
        }
    }
    streams.extend(extra_vba);
    streams
}

/// For every directory entry, the storage whose child tree holds it (`u32::MAX` when unreachable from
/// the root entry). Each entry is visited once, so cycles and shared subtrees end the walk.
fn parent_storages(dir: &[u8]) -> Vec<u32> {
    let n = dir.len() / 128;
    let mut parent = vec![u32::MAX; n];
    let mut storages = vec![0usize];
    let mut seen = vec![false; n];
    if n > 0 {
        seen[0] = true;
    }
    while let Some(s) = storages.pop() {
        let mut stack = vec![rd32(dir, s * 128 + 76).unwrap_or(u32::MAX)];
        while let Some(e) = stack.pop() {
            let e = e as usize;
            if e >= n || seen[e] {
                continue;
            }
            seen[e] = true;
            parent[e] = s as u32;
            let ent = &dir[e * 128..e * 128 + 128];
            stack.push(rd32(ent, 68).unwrap_or(u32::MAX));
            stack.push(rd32(ent, 72).unwrap_or(u32::MAX));
            if ent[66] == 1 {
                storages.push(e);
            }
        }
    }
    parent
}

pub fn extract_ole10native_pub(b: &[u8]) -> Option<(String, Vec<u8>)> {
    extract_ole10native(b)
}

/// Extract embedded OLE2 storages from PowerPoint Binary `ExOleObjStg` records (`rec_type == 0x1011`).
fn extract_ppt_exole(b: &[u8], max_one: usize, max_total: usize) -> Vec<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut i = 0usize;
    while i + 8 <= b.len() && out.len() < 32 && total < max_total {
        let ver_inst = u16::from_le_bytes([b[i], b[i + 1]]);
        let rec_type = u16::from_le_bytes([b[i + 2], b[i + 3]]);
        let rec_len = u32::from_le_bytes([b[i + 4], b[i + 5], b[i + 6], b[i + 7]]) as usize;
        let rec_ver = ver_inst & 0x0F;
        let rec_inst = ver_inst >> 4;
        if rec_type == 0x1011 && rec_len > 4 && i + 8 + rec_len <= b.len() {
            let body = &b[i + 8..i + 8 + rec_len];
            let budget = max_one.min(max_total.saturating_sub(total));
            if rec_inst == 1 {
                // Compressed ExOleObjStg: 4-byte decompressed size followed by zlib stream
                let mut dec = flate2::read::ZlibDecoder::new(&body[4..]);
                let mut buf = Vec::new();
                let _ = dec.by_ref().take(budget as u64 + 1).read_to_end(&mut buf);
                if !buf.is_empty() && buf.len() <= budget {
                    total += buf.len();
                    out.push(buf);
                }
            } else if body.len() <= budget {
                total += body.len();
                out.push(body.to_vec());
            }
            i += 8 + rec_len;
        } else if rec_ver == 0x0F {
            // Container record: descend into children!
            i += 8;
        } else if i + 8 + rec_len <= b.len() {
            i += 8 + rec_len;
        } else {
            break;
        }
    }
    out
}

/// Extract an embedded file payload from an OLE 1.0 Native (`\x01Ole10Native`) stream.
/// Layout: u32 total_size, u16 flags (0x0002), NUL-term label, NUL-term filename,
/// u16 flags2, u16 unknown, u32 cmd_len + NUL-term cmd (or NUL-term temp path), u32 payload_size, payload[..].
fn extract_ole10native(b: &[u8]) -> Option<(String, Vec<u8>)> {
    if b.len() < 16 {
        return None;
    }
    let total_sz = rd32(b, 0)? as usize;
    let body = b.get(4..4usize.checked_add(total_sz)?.min(b.len()))?;
    // Standard Ole10Native package starts with u16 flags == 0x0002
    if rd16(body, 0) != Some(2) {
        return None;
    }
    let mut i = 2usize;
    let next_cstr = |buf: &[u8], pos: &mut usize| -> Option<String> {
        let rel = memchr::memchr(0, buf.get(*pos..)?)?;
        let s = String::from_utf8_lossy(&buf[*pos..*pos + rel]).into_owned();
        *pos += rel + 1;
        Some(s)
    };
    let label = next_cstr(body, &mut i)?;
    let _orig_path = next_cstr(body, &mut i)?;
    // Skip u16 flags2 + u16 type (4 bytes), then u32 temp_path_len + temp_path
    i = i.checked_add(4)?;
    let tp_len = rd32(body, i)? as usize;
    i = i.checked_add(4)?;
    if tp_len > 0 && tp_len <= 1024 && i + tp_len <= body.len() {
        i += tp_len;
    } else {
        // Some producers store NUL-terminated string directly without length prefix
        let _ = next_cstr(body, &mut i);
    }
    let payload_sz = rd32(body, i)? as usize;
    i = i.checked_add(4)?;
    if payload_sz == 0 || payload_sz > body.len().saturating_sub(i) {
        return None;
    }
    let name = if label.is_empty() { "ole10native.bin".to_string() } else { label };
    Some((name, body[i..i + payload_sz].to_vec()))
}

/// Parse MS-OVBA decompressed `dir` stream for `(MODULESTREAMNAME, MODULEOFFSET)` pairs.
fn parse_vba_dir_offsets(dir: &[u8], out: &mut Vec<(String, usize)>) {
    let mut i = 0;
    let mut cur_name: Option<String> = None;
    while i + 6 <= dir.len() {
        let id = u16::from_le_bytes([dir[i], dir[i + 1]]);
        let size = u32::from_le_bytes([dir[i + 2], dir[i + 3], dir[i + 4], dir[i + 5]]) as usize;
        i += 6;
        // Special MS-OVBA record quirks: PROJECTVERSION (0x0009) has 4+2=6 bytes regardless of size field
        if id == 0x0009 {
            i = i.saturating_add(6);
            continue;
        }
        if i.saturating_add(size) > dir.len() {
            break;
        }
        let payload = &dir[i..i + size];
        i += size;
        match id {
            0x001A => {
                // MODULESTREAMNAME (MBCS)
                cur_name = Some(String::from_utf8_lossy(payload).to_string());
            }
            0x0031 if payload.len() >= 4 => {
                // MODULEOFFSET
                let off = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
                if let Some(n) = cur_name.take() {
                    out.push((n, off));
                }
            }
            _ => {}
        }
    }
}

/// Fallback heuristic: locate an MS-OVBA compressed source block inside a module stream.
fn try_heuristic_vba(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    // Look for `0x01` followed by a chunk header with signature bits `(hdr & 0x7000) == 0x3000`
    // and check if the decompressed output contains `Attribute VB_` (universal in VBA modules).
    let mut pos = 0;
    let mut tries = 0;
    while pos + 4 < data.len() && tries < 64 {
        let Some(rel) = memchr::memchr(0x01, &data[pos..data.len() - 3]) else { break };
        let idx = pos + rel;
        pos = idx + 1;
        let hdr = u16::from_le_bytes([data[idx + 1], data[idx + 2]]);
        if (hdr & 0x7000) != 0x3000 {
            continue;
        }
        // Quick filter: in compressed VBA modules, the first literal bytes almost always start with "Attribut"
        if (hdr & 0x8000) != 0 && data.get(idx + 3..idx + 12).is_some_and(|w| w.windows(4).any(|x| x == b"Attr")) {
            tries += 1;
            if let Some(dec) = decompress_vba(&data[idx..], max_out) {
                if memchr::memmem::find(&dec[..dec.len().min(256)], b"Attribute VB_").is_some() {
                    return Some(dec);
                }
            }
        }
    }
    None
}

/// Decompress an MS-OVBA (§2.4.1) RLE-compressed container starting with signature byte `0x01`.
pub fn decompress_vba(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if input.len() < 3 || input[0] != 0x01 {
        return None;
    }
    let mut out = Vec::with_capacity((input.len() * 2).min(max_out).min(1 << 20));
    let mut pos = 1usize;

    while pos + 2 <= input.len() && out.len() < max_out {
        let hdr = u16::from_le_bytes([input[pos], input[pos + 1]]);
        let sig = (hdr >> 12) & 0x07;
        if sig != 0b011 {
            return if out.is_empty() { None } else { Some(out) };
        }
        let chunk_data_len = (hdr & 0x0FFF) as usize + 1;
        let compressed = (hdr & 0x8000) != 0;
        pos += 2;
        let chunk_end = pos.saturating_add(chunk_data_len).min(input.len());

        if !compressed {
            let avail = chunk_end - pos;
            let take = avail.min(max_out - out.len());
            out.extend_from_slice(&input[pos..pos + take]);
            pos = chunk_end;
            continue;
        }

        let chunk_out_start = out.len();
        while pos < chunk_end && out.len() < max_out {
            let flags = input[pos];
            pos += 1;
            for bit in 0..8 {
                if pos >= chunk_end || out.len() >= max_out {
                    break;
                }
                if (flags & (1u8 << bit)) == 0 {
                    out.push(input[pos]);
                    pos += 1;
                } else {
                    if pos + 2 > chunk_end {
                        pos = chunk_end;
                        break;
                    }
                    let token = u16::from_le_bytes([input[pos], input[pos + 1]]);
                    pos += 2;
                    let diff = out.len() - chunk_out_start;
                    if diff == 0 {
                        return None;
                    }
                    let bit_count = if diff <= 1 {
                        4u32
                    } else {
                        (usize::BITS - (diff - 1).leading_zeros()).clamp(4, 12)
                    };
                    let len_mask = 0xFFFFu16 >> bit_count;
                    let off_mask = !len_mask;
                    let copy_len = ((token & len_mask) as usize) + 3;
                    let copy_off = (((token & off_mask) >> (16 - bit_count)) as usize) + 1;
                    if copy_off > out.len() {
                        return None;
                    }
                    for _ in 0..copy_len {
                        if out.len() >= max_out {
                            break;
                        }
                        let b = out[out.len() - copy_off];
                        out.push(b);
                    }
                }
            }
        }
        pos = chunk_end;
    }

    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}
