//! Image decoding, ClamAV-compatible 64-bit perceptual fuzzy hashing (`fuzzy_img`),
//! HTML CSS `data:image/...;base64,...` extraction, and PE `.rsrc` resource
//! extraction (`RT_VERSION` for `VI:` offsets and `RT_ICON` for `.idb` / `IconGroup1` / `IconGroup2`).

use image::imageops::FilterType;
use image::{ImageDecoder, ImageReader, Limits as ImgLimits};
use std::io::Cursor;
use std::sync::{Condvar, Mutex};

/// Cap image dimensions and decode allocation to defeat image decompression bombs.
const MAX_IMG_DIM: u32 = 16_384;
const MAX_IMG_ALLOC: u64 = 64 << 20;

/// Admission budget for simultaneously decoded images in one daemon.
pub(crate) struct ImageBudget {
    capacity: u64,
    available: Mutex<u64>,
    released: Condvar,
}

impl ImageBudget {
    pub(crate) fn new(bytes: u64) -> Self {
        Self { capacity: bytes.max(1), available: Mutex::new(bytes.max(1)), released: Condvar::new() }
    }

    fn acquire(&self, estimate: u64) -> ImagePermit<'_> {
        // An individually large decode can run alone without changing its verdict.
        let bytes = estimate.min(self.capacity);
        let mut available = self.released.wait_while(self.available.lock().unwrap(), |v| *v < bytes).unwrap();
        *available -= bytes;
        ImagePermit { budget: self, bytes }
    }
}

struct ImagePermit<'a> {
    budget: &'a ImageBudget,
    bytes: u64,
}

impl Drop for ImagePermit<'_> {
    fn drop(&mut self) {
        *self.budget.available.lock().unwrap() += self.bytes;
        self.budget.released.notify_all();
    }
}

/// Compute ClamAV's 64-bit perceptual image fuzzy hash (`fuzzy_img#...`).
///
/// Pipeline (matching ClamAV `libclamav_rust/src/fuzzy_hash.rs`):
/// 1. Decode image (PNG, JPEG, GIF, BMP, TIFF, WebP) with strict DoS limits.
/// 2. Convert to BT.601 grayscale (`0.299*R + 0.587*G + 0.114*B`).
/// 3. Resize to 32x32 using Lanczos3 (`resize_exact(32, 32, FilterType::Lanczos3)`).
/// 4. Compute 2D Type-II DCT on the 32x32 matrix.
/// 5. Take the top-left 8x8 low-frequency block (64 coefficients) and threshold
///    each coefficient against the block's median (`val > median`).
pub fn fuzzy_image_hash(data: &[u8]) -> Option<u64> {
    fuzzy_image_hash_with_budget(data, None)
}

pub(crate) fn fuzzy_image_hash_with_budget(data: &[u8], budget: Option<&ImageBudget>) -> Option<u64> {
    let mut reader = ImageReader::new(Cursor::new(data)).with_guessed_format().ok()?;
    let mut limits = ImgLimits::default();
    limits.max_image_width = Some(MAX_IMG_DIM);
    limits.max_image_height = Some(MAX_IMG_DIM);
    limits.max_alloc = Some(MAX_IMG_ALLOC);
    reader.limits(limits.clone());
    let mut decoder = reader.into_decoder().ok()?;
    let (w, h) = decoder.dimensions();
    if w == 0 || h == 0 || w > MAX_IMG_DIM || h > MAX_IMG_DIM {
        return None;
    }

    let pixels = u64::from(w) * u64::from(h);
    let decoded_bytes = decoder.total_bytes();
    limits.reserve(decoded_bytes).ok()?;
    decoder.set_limits(limits).ok()?;
    let _permit = budget.map(|b| b.acquire(decoded_bytes + 3 * pixels + (1 << 20)));
    let img = image::DynamicImage::from_decoder(decoder).ok()?;
    let gray = match img {
        image::DynamicImage::ImageLuma8(gray) => gray,
        other => {
            let mut bytes = other.into_rgb8().into_raw();
            // Compact RGB into the same allocation, retaining the exact BT.601 rounding.
            for i in 0..pixels as usize {
                let rgb = &bytes[i * 3..i * 3 + 3];
                bytes[i] = (0.299f32 * rgb[0] as f32 + 0.587f32 * rgb[1] as f32 + 0.114f32 * rgb[2] as f32)
                    .round().clamp(0.0, 255.0) as u8;
            }
            bytes.truncate(pixels as usize);
            image::GrayImage::from_raw(w, h, bytes)?
        }
    };

    // Resize to 32x32 with Lanczos3 (same as ClamAV / imagehash pHash)
    let small = image::imageops::resize(&gray, 32, 32, FilterType::Lanczos3);
    let mut mat = [[0.0f64; 32]; 32];
    for y in 0..32 {
        for x in 0..32 {
            mat[y][x] = small.get_pixel(x as u32, y as u32)[0] as f64;
        }
    }

    // Precompute DCT-II cosine table for N = 32 (only need k in 0..8 for the 8x8 low-freq block)
    let mut cos_tab = [[0.0f64; 32]; 8];
    for k in 0..8 {
        for n in 0..32 {
            cos_tab[k][n] = (std::f64::consts::PI * (n as f64 + 0.5) * (k as f64) / 32.0).cos();
        }
    }

    // Row-wise 1D DCT-II (only columns 0..8 needed)
    let mut tmp = [[0.0f64; 8]; 32];
    for r in 0..32 {
        for k in 0..8 {
            let mut sum = 0.0f64;
            for n in 0..32 {
                sum += mat[r][n] * cos_tab[k][n];
            }
            tmp[r][k] = sum;
        }
    }

    // Column-wise 1D DCT-II (unnormalized, matching ClamAV's rustdct Type-II DCT)
    let mut low = [0.0f64; 64];
    for r in 0..8 {
        for c in 0..8 {
            let mut sum = 0.0f64;
            for n in 0..32 {
                sum += tmp[n][c] * cos_tab[r][n];
            }
            // Snap floating-point zero noise (< 1e-9) to exact 0.0 (matching butterfly FFT/DCT zero cancellations)
            low[r * 8 + c] = if sum.abs() < 1e-9 { 0.0 } else { sum };
        }
    }

    let mut sorted = low;
    sorted.sort_by(|a, b| a.total_cmp(b));
    let median = (sorted[31] + sorted[32]) * 0.5;

    let mut hash: u64 = 0;
    for (i, &v) in low.iter().enumerate() {
        if v > median {
            hash |= 1u64 << (63 - i);
        }
    }
    Some(hash)
}

// ---------- PE .rsrc Resource Parsing (RT_VERSION for VI: & RT_ICON for .idb) ----------

const RT_ICON: u32 = 3;
const RT_VERSION: u32 = 16;

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

struct PeSect {
    va: u32,
    vsize: u32,
    roff: u32,
    rsize: u32,
}

struct PeRsrc<'a> {
    data: &'a [u8],
    rsrc_off: usize,
    sections: Vec<PeSect>,
}

impl<'a> PeRsrc<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        if !data.starts_with(b"MZ") {
            return None;
        }
        let pe = rd32(data, 0x3c)? as usize;
        if data.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let nsect = rd16(data, pe + 6)? as usize;
        let opt_size = rd16(data, pe + 20)? as usize;
        let opt = pe.checked_add(24)?;
        let magic = rd16(data, opt)?;
        let dd_off = match magic {
            0x10b => opt.checked_add(96)?,  // PE32
            0x20b => opt.checked_add(112)?, // PE32+
            _ => return None,
        };
        let file_align = rd32(data, opt.checked_add(36)?).unwrap_or(0x200).max(1);
        // DataDirectory[2] = Resource Table
        let rsrc_rva = rd32(data, dd_off.checked_add(16)?)?;
        let rsrc_size = rd32(data, dd_off.checked_add(20)?)?;
        if rsrc_rva == 0 || rsrc_size == 0 {
            return None;
        }
        let st = opt.checked_add(opt_size)?;
        let mut sections = Vec::with_capacity(nsect.min(96));
        for i in 0..nsect.min(96) {
            let s = st.checked_add(i * 40)?;
            let vsize = rd32(data, s + 8)?;
            let va = rd32(data, s + 12)?;
            let rsize = rd32(data, s + 16)?;
            let mut roff = rd32(data, s + 20)?;
            if file_align >= 0x200 {
                roff &= !0x1ff;
            }
            sections.push(PeSect { va, vsize, roff, rsize });
        }
        let rsrc_off = rva_to_off(&sections, rsrc_rva)?;
        Some(PeRsrc { data, rsrc_off, sections })
    }

    fn collect_type(&self, target_type: u32, max_items: usize) -> Vec<&'a [u8]> {
        let mut out = Vec::new();
        // Level 1: resource type directory at rsrc_off
        let Some(entries) = self.dir_entries(self.rsrc_off) else { return out };
        for (id_or_name, off) in entries {
            if (id_or_name & 0x8000_0000) == 0 && id_or_name == target_type && (off & 0x8000_0000) != 0 {
                let l2_off = self.rsrc_off.saturating_add((off & 0x7FFF_FFFF) as usize);
                self.walk_leaf(l2_off, 1, max_items, &mut out);
            }
        }
        out
    }

    fn dir_entries(&self, dir_off: usize) -> Option<Vec<(u32, u32)>> {
        let named = rd16(self.data, dir_off.checked_add(12)?)? as usize;
        let id_cnt = rd16(self.data, dir_off.checked_add(14)?)? as usize;
        let total = (named + id_cnt).min(256);
        let mut res = Vec::with_capacity(total);
        for i in 0..total {
            let e = dir_off.checked_add(16 + i * 8)?;
            res.push((rd32(self.data, e)?, rd32(self.data, e + 4)?));
        }
        Some(res)
    }

    fn walk_leaf(&self, dir_off: usize, depth: u8, max_items: usize, out: &mut Vec<&'a [u8]>) {
        if depth > 4 || out.len() >= max_items {
            return;
        }
        let Some(entries) = self.dir_entries(dir_off) else { return };
        for (_, off) in entries {
            if out.len() >= max_items {
                break;
            }
            if (off & 0x8000_0000) != 0 {
                let next = self.rsrc_off.saturating_add((off & 0x7FFF_FFFF) as usize);
                if next != dir_off {
                    self.walk_leaf(next, depth + 1, max_items, out);
                }
            } else {
                // IMAGE_RESOURCE_DATA_ENTRY (16 bytes): OffsetToData (RVA), Size, CodePage, Reserved
                let entry_off = self.rsrc_off.saturating_add(off as usize);
                if let (Some(data_rva), Some(sz)) = (rd32(self.data, entry_off), rd32(self.data, entry_off + 4)) {
                    let sz = sz as usize;
                    if sz > 0 && sz <= (4 << 20) {
                        if let Some(foff) = rva_to_off(&self.sections, data_rva) {
                            if let Some(slice) = self.data.get(foff..foff.saturating_add(sz)) {
                                out.push(slice);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn rva_to_off(sections: &[PeSect], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.vsize.max(s.rsize);
        if rva >= s.va && rva < s.va.saturating_add(span) {
            return Some((s.roff as usize).checked_add((rva - s.va) as usize)?);
        }
    }
    None
}

/// Extract concatenated `RT_VERSION` (`VS_VERSION_INFO`) resources from a PE file for `VI:` matching.
pub fn pe_version_info(data: &[u8]) -> Option<Vec<u8>> {
    let rsrc = PeRsrc::parse(data)?;
    let items = rsrc.collect_type(RT_VERSION, 8);
    if items.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for it in items {
        if out.len().saturating_add(it.len()) > (1 << 20) {
            break;
        }
        out.extend_from_slice(it);
    }
    if out.is_empty() { None } else { Some(out) }
}

// ---------- PE Icon Extraction & ClamAV 62-byte `.idb` Signature Matching ----------

/// Decode a Windows PE `RT_ICON` blob (either embedded PNG or DIB BITMAPINFOHEADER) into RGBA.
fn decode_pe_icon(raw: &[u8]) -> Option<image::RgbaImage> {
    if raw.starts_with(b"\x89PNG") {
        let mut reader = ImageReader::new(Cursor::new(raw)).with_guessed_format().ok()?;
        let mut limits = ImgLimits::default();
        limits.max_image_width = Some(512);
        limits.max_image_height = Some(512);
        limits.max_alloc = Some(4 << 20);
        reader.limits(limits);
        return reader.decode().ok().map(|i| i.to_rgba8());
    }
    // Windows DIB BITMAPINFOHEADER (40 bytes)
    if raw.len() < 40 {
        return None;
    }
    let hdr_sz = rd32(raw, 0)? as usize;
    if hdr_sz < 40 || hdr_sz > raw.len() {
        return None;
    }
    let w = rd32(raw, 4)? as i32;
    let h2 = rd32(raw, 8)? as i32;
    let bpp = rd16(raw, 14)?;
    let comp = rd32(raw, 16)?;
    if w <= 0 || w > 256 || h2 <= 0 || h2 > 512 || comp != 0 {
        return None;
    }
    let w = w as u32;
    let h = (h2 / 2).max(1) as u32;
    if h > 256 {
        return None;
    }
    let mut colors_used = rd32(raw, 32)? as usize;
    if bpp <= 8 && colors_used == 0 {
        colors_used = 1usize << bpp;
    }
    let pal_off = hdr_sz;
    let pal_bytes = if bpp <= 8 { colors_used.checked_mul(4)? } else { 0 };
    let xor_off = pal_off.checked_add(pal_bytes)?;
    if xor_off >= raw.len() {
        return None;
    }
    let row_stride = ((w as usize * bpp as usize + 31) / 32) * 4;
    let xor_size = row_stride.checked_mul(h as usize)?;
    let and_off = xor_off.checked_add(xor_size)?;
    if and_off > raw.len() {
        return None;
    }
    let and_stride = ((w as usize + 31) / 32) * 4;

    let mut out = image::RgbaImage::new(w, h);
    for row in 0..h as usize {
        let y = (h as usize - 1 - row) as u32; // bottom-up DIB
        let rbase = xor_off + row * row_stride;
        let abase = and_off + row * and_stride;
        for x in 0..w as usize {
            let (r, g, b, mut a) = match bpp {
                32 => {
                    let p = rbase + x * 4;
                    if p + 4 > raw.len() { return None; }
                    (raw[p + 2], raw[p + 1], raw[p], raw[p + 3])
                }
                24 => {
                    let p = rbase + x * 3;
                    if p + 3 > raw.len() { return None; }
                    (raw[p + 2], raw[p + 1], raw[p], 255)
                }
                8 => {
                    let idx = *raw.get(rbase + x)? as usize;
                    let po = pal_off + idx * 4;
                    if po + 4 > xor_off { (0, 0, 0, 255) } else { (raw[po + 2], raw[po + 1], raw[po], 255) }
                }
                4 => {
                    let byte = *raw.get(rbase + x / 2)?;
                    let idx = if x % 2 == 0 { (byte >> 4) as usize } else { (byte & 0x0F) as usize };
                    let po = pal_off + idx * 4;
                    if po + 4 > xor_off { (0, 0, 0, 255) } else { (raw[po + 2], raw[po + 1], raw[po], 255) }
                }
                1 => {
                    let byte = *raw.get(rbase + x / 8)?;
                    let idx = ((byte >> (7 - (x % 8))) & 1) as usize;
                    let po = pal_off + idx * 4;
                    if po + 4 > xor_off { (0, 0, 0, 255) } else { (raw[po + 2], raw[po + 1], raw[po], 255) }
                }
                _ => return None,
            };
            if bpp < 32 {
                if let Some(&ab) = raw.get(abase + x / 8) {
                    if (ab & (0x80 >> (x % 8))) != 0 {
                        a = 0;
                    }
                }
            }
            out.put_pixel(x as u32, y, image::Rgba([r, g, b, a]));
        }
    }
    Some(out)
}

/// Extract PE icon signatures (ClamAV's 62-byte `icomtr` descriptor) for `.idb` matching.
pub fn pe_icon_signatures(data: &[u8]) -> Vec<[u8; 62]> {
    let Some(rsrc) = PeRsrc::parse(data) else { return Vec::new() };
    let icons = rsrc.collect_type(RT_ICON, 16);
    let mut out = Vec::new();
    for raw in icons {
        if let Some(rgba) = decode_pe_icon(raw) {
            if let Some(sig) = compute_icon_sig(&rgba) {
                out.push(sig);
            }
        }
    }
    out
}

/// Compute a 62-byte icon descriptor modeled after ClamAV `libclamav/pe_icons.c` `make_icon`:
/// byte 0 = normalized icon size (16, 24, or 32), followed by normalized color/gray/bright/dark/edge/noedge
/// spatial block averages and coordinates.
fn compute_icon_sig(img: &image::RgbaImage) -> Option<[u8; 62]> {
    let (w, h) = img.dimensions();
    if w < 16 || h < 16 {
        return None;
    }
    let sz: u32 = if w >= 32 { 32 } else if w >= 24 { 24 } else { 16 };
    let resized = if w == sz && h == sz {
        img.clone()
    } else {
        image::imageops::resize(img, sz, sz, FilterType::Triangle)
    };
    let n = sz as usize;
    let mut r_grid = vec![0i32; n * n];
    let mut g_grid = vec![0i32; n * n];
    let mut b_grid = vec![0i32; n * n];
    let mut l_grid = vec![0i32; n * n];
    let mut c_grid = vec![0i32; n * n]; // colorfulness
    let mut mask = vec![false; n * n];

    let mut rsum = 0u64;
    let mut gsum = 0u64;
    let mut bsum = 0u64;
    let mut ccount = 0u64;
    for y in 0..n {
        for x in 0..n {
            let p = resized.get_pixel(x as u32, y as u32);
            let idx = y * n + x;
            if p[3] < 128 {
                continue;
            }
            mask[idx] = true;
            let (r, g, b) = (p[0] as i32, p[1] as i32, p[2] as i32);
            r_grid[idx] = r;
            g_grid[idx] = g;
            b_grid[idx] = b;
            let luma = (299 * r + 587 * g + 114 * b) / 1000;
            l_grid[idx] = luma;
            let maxc = r.max(g).max(b);
            let minc = r.min(g).min(b);
            let sat = maxc - minc;
            c_grid[idx] = sat;
            rsum += r as u64;
            gsum += g as u64;
            bsum += b as u64;
            if sat > 20 {
                ccount += 1;
            }
        }
    }
    let vis = mask.iter().filter(|&&m| m).count().max(1) as u64;

    // Sobel edge magnitude
    let mut edge = vec![0i32; n * n];
    for y in 1..n - 1 {
        for x in 1..n - 1 {
            let gx = -l_grid[(y - 1) * n + x - 1] + l_grid[(y - 1) * n + x + 1]
                - 2 * l_grid[y * n + x - 1] + 2 * l_grid[y * n + x + 1]
                - l_grid[(y + 1) * n + x - 1] + l_grid[(y + 1) * n + x + 1];
            let gy = -l_grid[(y - 1) * n + x - 1] - 2 * l_grid[(y - 1) * n + x] - l_grid[(y - 1) * n + x + 1]
                + l_grid[(y + 1) * n + x - 1] + 2 * l_grid[(y + 1) * n + x] + l_grid[(y + 1) * n + x + 1];
            edge[y * n + x] = (gx.abs() + gy.abs()).min(255);
        }
    }

    // Find 3 strongest non-overlapping 4x4 blocks for each of the 6 channels (color, gray, bright, dark, edge, noedge)
    let top3 = |vals: &[i32]| -> [(u8, u8, u8); 3] {
        let mut used = vec![false; n * n];
        let mut peaks = [(0u8, 0u8, 0u8); 3];
        let rad = (n / 8).max(2);
        for slot in &mut peaks {
            let mut best = (-1i32, 0usize, 0usize);
            for y in 0..n {
                for x in 0..n {
                    let idx = y * n + x;
                    if !mask[idx] || used[idx] { continue; }
                    if vals[idx] > best.0 {
                        best = (vals[idx], x, y);
                    }
                }
            }
            if best.0 < 0 { break; }
            *slot = (best.0.clamp(0, 255) as u8, best.1 as u8, best.2 as u8);
            for dy in best.2.saturating_sub(rad)..=(best.2 + rad).min(n - 1) {
                for dx in best.1.saturating_sub(rad)..=(best.1 + rad).min(n - 1) {
                    used[dy * n + dx] = true;
                }
            }
        }
        peaks
    };

    let gray_metric: Vec<i32> = (0..n * n).map(|i| if mask[i] { 255 - c_grid[i] } else { -1 }).collect();
    let dark_metric: Vec<i32> = (0..n * n).map(|i| if mask[i] { 255 - l_grid[i] } else { -1 }).collect();
    let noedge_metric: Vec<i32> = (0..n * n).map(|i| if mask[i] { 255 - edge[i] } else { -1 }).collect();

    let mut out = [0u8; 62];
    out[0] = sz as u8;
    out[1] = (rsum / vis).min(255) as u8;
    out[2] = (gsum / vis).min(255) as u8;
    out[3] = (bsum / vis).min(255) as u8;
    out[4] = ((ccount * 100) / vis).min(255) as u8;

    let channels = [
        top3(&c_grid),
        top3(&gray_metric),
        top3(&l_grid),
        top3(&dark_metric),
        top3(&edge),
        top3(&noedge_metric),
    ];
    let mut off = 8;
    for ch in channels {
        for (v, x, y) in ch {
            if off + 3 <= 62 {
                out[off] = v;
                out[off + 1] = x;
                out[off + 2] = y;
                off += 3;
            }
        }
    }
    Some(out)
}

/// Similarity check between an extracted PE icon descriptor and a `.idb` 62-byte icon signature.
/// Requires exact icon size class match and high similarity across color/spatial channels.
pub fn icon_matches(a: &[u8; 62], b: &[u8; 62]) -> bool {
    if a[0] != b[0] {
        return false;
    }
    // Check average color & metrics L1 distance (strict threshold to prevent false positives)
    let color_diff: u32 = (1..=4).map(|i| a[i].abs_diff(b[i]) as u32).sum();
    if color_diff > 48 {
        return false;
    }
    let metric_diff: u32 = (8..62).map(|i| a[i].abs_diff(b[i]) as u32).sum();
    metric_diff <= 220
}
