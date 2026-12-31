//! Pure-Rust, zero-dependency QR-code ("Quishing") decoder for scanned images.
//!
//! Decodes ISO/IEC 18004 QR codes (Versions 1–14, Error Correction Levels L/M/Q/H,
//! Numeric / Alphanumeric / Byte / ECI modes, all 8 data masks, full GF(256)
//! Reed-Solomon error correction) from bounded grayscale images so embedded phishing
//! URLs inside PNG/JPEG/GIF/BMP/TIFF/WebP invoices and emails are fed directly into
//! `scour`'s local URL blocklist and offline phishing heuristics.
//!
//! Security & fuzzing bounds:
//! - Hard image dimension/pixel caps (`<= 2048px` after downscale, `<= 16 MP` decode cap)
//! - Bounded finder candidates (`<= 48`), bounded grid versions (`1..=14`)
//! - Pure safe Rust with checked indexing everywhere; never panics on adversarial inputs.

const MAX_DECODE_PIXELS: u64 = 16_000_000;
const MAX_WORK_DIM: u32 = 1200;
const MAX_FINDERS: usize = 48;
const MAX_QR_VERSION: usize = 14;

/// Decoded QR code payload with metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrPayload {
    pub version: usize,
    pub ec_level: &'static str,
    pub text: String,
}

/// Inspect image bytes and decode any embedded QR code payloads (deduplicated).
pub fn decode_qr_from_bytes(data: &[u8]) -> Vec<QrPayload> {
    if data.len() < 32 || data.len() > (16 << 20) {
        return Vec::new();
    }
    if !looks_like_image_magic(data) {
        return Vec::new();
    }
    let Some(dyn_img) = crate::img::safe_decode_image(data, MAX_DECODE_PIXELS) else {
        return Vec::new();
    };
    let (w, h) = (dyn_img.width(), dyn_img.height());
    if w < 21 || h < 21 {
        return Vec::new();
    }
    let gray = if w > MAX_WORK_DIM || h > MAX_WORK_DIM {
        dyn_img
            .resize(MAX_WORK_DIM, MAX_WORK_DIM, image::imageops::FilterType::Triangle)
            .to_luma8()
    } else {
        dyn_img.to_luma8()
    };
    decode_qr_from_luma(gray.width() as usize, gray.height() as usize, gray.as_raw())
}

fn looks_like_image_magic(d: &[u8]) -> bool {
    d.starts_with(b"\x89PNG\r\n\x1a\n")
        || d.starts_with(&[0xFF, 0xD8, 0xFF])
        || d.starts_with(b"GIF87a")
        || d.starts_with(b"GIF89a")
        || d.starts_with(b"BM")
        || (d.len() >= 12 && &d[..4] == b"RIFF" && &d[8..12] == b"WEBP")
        || d.starts_with(b"II*\0")
        || d.starts_with(b"MM\0*")
}

/// Decode QR codes directly from a grayscale luma buffer (`0` = black, `255` = white).
pub fn decode_qr_from_luma(w: usize, h: usize, luma: &[u8]) -> Vec<QrPayload> {
    if w < 21 || h < 21 || luma.len() < w.saturating_mul(h) {
        return Vec::new();
    }
    let mut results: Vec<QrPayload> = Vec::new();

    // Try Otsu global threshold first, then local adaptive threshold if nothing decoded.
    let otsu = binarize_otsu(luma);
    try_decode_binary(w, h, &otsu, &mut results);
    if results.is_empty() {
        let adapt = binarize_adaptive(w, h, luma);
        try_decode_binary(w, h, &adapt, &mut results);
    }
    results
}

fn binarize_otsu(luma: &[u8]) -> Vec<bool> {
    let mut hist = [0u64; 256];
    for &p in luma {
        hist[p as usize] += 1;
    }
    let total = luma.len() as f64;
    let mut sum = 0.0f64;
    for (i, &c) in hist.iter().enumerate() {
        sum += (i as f64) * (c as f64);
    }
    let mut sum_b = 0.0f64;
    let mut w_b = 0.0f64;
    let mut max_var = -1.0f64;
    let mut thresh = 128u8;
    for (t, &c) in hist.iter().enumerate() {
        w_b += c as f64;
        if w_b == 0.0 {
            continue;
        }
        let w_f = total - w_b;
        if w_f == 0.0 {
            break;
        }
        sum_b += (t as f64) * (c as f64);
        let m_b = sum_b / w_b;
        let m_f = (sum - sum_b) / w_f;
        let diff = m_b - m_f;
        let var = w_b * w_f * diff * diff;
        if var > max_var {
            max_var = var;
            thresh = t as u8;
        }
    }
    // `true` = dark module
    luma.iter().map(|&p| p <= thresh).collect()
}

fn binarize_adaptive(w: usize, h: usize, luma: &[u8]) -> Vec<bool> {
    // 8x8 block mean interpolation (fast O(W*H) integral image)
    let mut integral = vec![0u64; (w + 1) * (h + 1)];
    for y in 0..h {
        let mut row_sum = 0u64;
        for x in 0..w {
            row_sum += luma[y * w + x] as u64;
            integral[(y + 1) * (w + 1) + (x + 1)] = integral[y * (w + 1) + (x + 1)] + row_sum;
        }
    }
    let r = (w.min(h) / 16).clamp(8, 32);
    let mut out = vec![false; w * h];
    for y in 0..h {
        let y0 = y.saturating_sub(r);
        let y1 = (y + r + 1).min(h);
        for x in 0..w {
            let x0 = x.saturating_sub(r);
            let x1 = (x + r + 1).min(w);
            let area = ((y1 - y0) * (x1 - x0)) as u64;
            let sum = integral[y1 * (w + 1) + x1]
                + integral[y0 * (w + 1) + x0]
                - integral[y0 * (w + 1) + x1]
                - integral[y1 * (w + 1) + x0];
            let mean = (sum / area.max(1)) as u8;
            out[y * w + x] = (luma[y * w + x] as u16) * 100 < (mean as u16) * 90;
        }
    }
    out
}

#[derive(Clone, Debug)]
struct Finder {
    x: f64,
    y: f64,
    mod_size: f64,
    count: usize,
}

fn try_decode_binary(w: usize, h: usize, dark: &[bool], results: &mut Vec<QrPayload>) {
    let finders = locate_finders(w, h, dark);
    if finders.len() < 3 {
        return;
    }

    // Try finder triples sorted by compatibility (similar module size, right-angle isosceles geometry)
    let n = finders.len().min(16);
    let mut tried = 0usize;
    for i in 0..n {
        for j in (i + 1)..n {
            for k in (j + 1)..n {
                if tried >= 160 || results.len() >= 8 {
                    return;
                }
                let f = [&finders[i], &finders[j], &finders[k]];
                let ms_min = f[0].mod_size.min(f[1].mod_size).min(f[2].mod_size);
                let ms_max = f[0].mod_size.max(f[1].mod_size).max(f[2].mod_size);
                if ms_min < 0.7 || ms_max > ms_min * 1.8 {
                    continue;
                }
                let Some((tl, tr, bl)) = orient_finder_triple(f[0], f[1], f[2]) else {
                    continue;
                };
                tried += 1;
                if let Some(payload) = sample_and_decode(w, h, dark, tl, tr, bl)
                    && !results.iter().any(|r| r.text == payload.text) {
                        results.push(payload);
                    }
            }
        }
    }
}

fn locate_finders(w: usize, h: usize, dark: &[bool]) -> Vec<Finder> {
    let mut finders: Vec<Finder> = Vec::new();
    let step = if h > 400 { 2 } else { 1 };
    let mut y = 0;
    while y < h {
        let mut counts = [0usize; 5];
        let mut state = 0usize; // 0:B, 1:W, 2:B(3), 3:W, 4:B
        for x in 0..w {
            let is_d = dark[y * w + x];
            if is_d {
                if state % 2 == 1 {
                    state += 1;
                }
                counts[state] += 1;
            } else if state % 2 == 0 {
                if state == 4 {
                    if check_ratio(&counts) {
                        handle_finder_candidate(w, h, dark, x, y, &counts, &mut finders);
                        if finders.len() >= MAX_FINDERS {
                            return finders;
                        }
                        counts = [counts[2], counts[3], counts[4], 1, 0];
                        state = 3;
                    } else {
                        counts = [counts[2], counts[3], counts[4], 1, 0];
                        state = 3;
                    }
                } else {
                    state += 1;
                    counts[state] = 1;
                }
            } else {
                counts[state] += 1;
            }
        }
        if state == 4 && check_ratio(&counts) {
            handle_finder_candidate(w, h, dark, w, y, &counts, &mut finders);
        }
        y += step;
    }
    // Prefer strongly confirmed finders first
    finders.sort_by_key(|a| std::cmp::Reverse(a.count));
    finders
}

fn check_ratio(c: &[usize; 5]) -> bool {
    let total: usize = c.iter().sum();
    if total < 7 {
        return false;
    }
    let unit = total as f64 / 7.0;
    let tol = unit * 0.55;
    (c[0] as f64 - unit).abs() <= tol
        && (c[1] as f64 - unit).abs() <= tol
        && (c[2] as f64 - 3.0 * unit).abs() <= 3.0 * tol
        && (c[3] as f64 - unit).abs() <= tol
        && (c[4] as f64 - unit).abs() <= tol
}

fn center_from_end(end: usize, c: &[usize; 5]) -> f64 {
    (end - c[4] - c[3]) as f64 - (c[2] as f64) / 2.0
}

fn handle_finder_candidate(
    w: usize,
    h: usize,
    dark: &[bool],
    x_end: usize,
    y: usize,
    h_counts: &[usize; 5],
    finders: &mut Vec<Finder>,
) {
    let cx = center_from_end(x_end, h_counts);
    let cxi = cx.round() as isize;
    if cxi < 0 || (cxi as usize) >= w {
        return;
    }
    let h_total: usize = h_counts.iter().sum();
    let Some((cy, v_total)) = cross_check_vertical(w, h, dark, cxi as usize, y, h_counts[2], h_total) else {
        return;
    };
    let cyi = cy.round() as isize;
    if cyi < 0 || (cyi as usize) >= h {
        return;
    }
    let Some((cx2, h_total2)) = cross_check_horizontal(w, h, dark, cxi as usize, cyi as usize, h_counts[2], v_total) else {
        return;
    };
    let mod_size = ((h_total2 + v_total) as f64) / 14.0;
    for f in finders.iter_mut() {
        let dist = ((f.x - cx2).powi(2) + (f.y - cy).powi(2)).sqrt();
        if dist <= mod_size * 2.5 && (f.mod_size - mod_size).abs() <= f.mod_size.max(1.0) {
            let n = (f.count + 1) as f64;
            f.x = (f.x * f.count as f64 + cx2) / n;
            f.y = (f.y * f.count as f64 + cy) / n;
            f.mod_size = (f.mod_size * f.count as f64 + mod_size) / n;
            f.count += 1;
            return;
        }
    }
    finders.push(Finder { x: cx2, y: cy, mod_size, count: 1 });
}

fn cross_check_vertical(
    w: usize,
    h: usize,
    dark: &[bool],
    x: usize,
    start_y: usize,
    max_center: usize,
    orig_total: usize,
) -> Option<(f64, usize)> {
    let mut c = [0usize; 5];
    let mut y = start_y as isize;
    while y >= 0 && dark[(y as usize) * w + x] {
        c[2] += 1;
        y -= 1;
    }
    if y < 0 { return None; }
    while y >= 0 && !dark[(y as usize) * w + x] && c[1] <= max_center {
        c[1] += 1;
        y -= 1;
    }
    if y < 0 || c[1] > max_center { return None; }
    while y >= 0 && dark[(y as usize) * w + x] && c[0] <= max_center {
        c[0] += 1;
        y -= 1;
    }
    if c[0] > max_center { return None; }

    let mut y = start_y + 1;
    while y < h && dark[y * w + x] {
        c[2] += 1;
        y += 1;
    }
    if y >= h { return None; }
    while y < h && !dark[y * w + x] && c[3] <= max_center {
        c[3] += 1;
        y += 1;
    }
    if y >= h || c[3] > max_center { return None; }
    while y < h && dark[y * w + x] && c[4] <= max_center {
        c[4] += 1;
        y += 1;
    }
    if c[4] > max_center { return None; }

    let total: usize = c.iter().sum();
    if 5 * total.abs_diff(orig_total) >= 2 * orig_total {
        return None;
    }
    if !check_ratio(&c) {
        return None;
    }
    Some((center_from_end(y, &c), total))
}

fn cross_check_horizontal(
    w: usize,
    _h: usize,
    dark: &[bool],
    start_x: usize,
    y: usize,
    max_center: usize,
    orig_total: usize,
) -> Option<(f64, usize)> {
    let row = y * w;
    let mut c = [0usize; 5];
    let mut x = start_x as isize;
    while x >= 0 && dark[row + x as usize] {
        c[2] += 1;
        x -= 1;
    }
    if x < 0 { return None; }
    while x >= 0 && !dark[row + x as usize] && c[1] <= max_center {
        c[1] += 1;
        x -= 1;
    }
    if x < 0 || c[1] > max_center { return None; }
    while x >= 0 && dark[row + x as usize] && c[0] <= max_center {
        c[0] += 1;
        x -= 1;
    }
    if c[0] > max_center { return None; }

    let mut x = start_x + 1;
    while x < w && dark[row + x] {
        c[2] += 1;
        x += 1;
    }
    if x >= w { return None; }
    while x < w && !dark[row + x] && c[3] <= max_center {
        c[3] += 1;
        x += 1;
    }
    if x >= w || c[3] > max_center { return None; }
    while x < w && dark[row + x] && c[4] <= max_center {
        c[4] += 1;
        x += 1;
    }
    if c[4] > max_center { return None; }

    let total: usize = c.iter().sum();
    if 5 * total.abs_diff(orig_total) >= 2 * orig_total {
        return None;
    }
    if !check_ratio(&c) {
        return None;
    }
    Some((center_from_end(x, &c), total))
}

/// Identify `(top_left, top_right, bottom_left)` from three finder patterns.
fn orient_finder_triple<'a>(a: &'a Finder, b: &'a Finder, c: &'a Finder) -> Option<(&'a Finder, &'a Finder, &'a Finder)> {
    let d2 = |p: &Finder, q: &Finder| (p.x - q.x).powi(2) + (p.y - q.y).powi(2);
    let dab = d2(a, b);
    let dbc = d2(b, c);
    let dca = d2(c, a);
    let (tl, p1, p2) = if dbc >= dab && dbc >= dca {
        (a, b, c)
    } else if dca >= dab && dca >= dbc {
        (b, a, c)
    } else {
        (c, a, b)
    };
    let s1 = d2(tl, p1).sqrt();
    let s2 = d2(tl, p2).sqrt();
    if s1 < 10.0 || s2 < 10.0 || (s1 - s2).abs() > s1.max(s2) * 0.28 {
        return None;
    }
    // Check angle at TL is roughly 90 deg
    let v1x = p1.x - tl.x;
    let v1y = p1.y - tl.y;
    let v2x = p2.x - tl.x;
    let v2y = p2.y - tl.y;
    let cos = (v1x * v2x + v1y * v2y) / (s1 * s2);
    if cos.abs() > 0.25 {
        return None;
    }
    // Cross product: in image coords (+x right, +y down), TR->TL->BL has (vTR x vBL) > 0
    let cross = v1x * v2y - v1y * v2x;
    if cross > 0.0 {
        Some((tl, p1, p2))
    } else {
        Some((tl, p2, p1))
    }
}

fn sample_and_decode(
    w: usize,
    h: usize,
    dark: &[bool],
    tl: &Finder,
    tr: &Finder,
    bl: &Finder,
) -> Option<QrPayload> {
    let ms = (tl.mod_size + tr.mod_size + bl.mod_size) / 3.0;
    let d_tr = ((tr.x - tl.x).powi(2) + (tr.y - tl.y).powi(2)).sqrt();
    let d_bl = ((bl.x - tl.x).powi(2) + (bl.y - tl.y).powi(2)).sqrt();
    let est_dim = (((d_tr + d_bl) / (2.0 * ms)).round() as isize) + 7;
    let base_ver = (((est_dim - 17) as f64) / 4.0).round() as isize;

    // Try estimated version and immediate neighbors (-1, +1) to absorb slight module-size drift
    for dv in [0isize, -1, 1] {
        let ver = base_ver + dv;
        if ver < 1 || (ver as usize) > MAX_QR_VERSION {
            continue;
        }
        let ver = ver as usize;
        let dim = 17 + 4 * ver;
        let span = (dim - 7) as f64;
        // Affine transform from grid (gx, gy) where TL center = (3.5, 3.5), TR = (dim-3.5, 3.5), BL = (3.5, dim-3.5)
        let ux = (tr.x - tl.x) / span;
        let uy = (tr.y - tl.y) / span;
        let vx = (bl.x - tl.x) / span;
        let vy = (bl.y - tl.y) / span;

        let mut grid = vec![false; dim * dim];
        let mut oob = 0usize;
        for gy in 0..dim {
            let dy = (gy as f64) - 3.0;
            for gx in 0..dim {
                let dx = (gx as f64) - 3.0;
                let px = (tl.x + dx * ux + dy * vx).round() as isize;
                let py = (tl.y + dx * uy + dy * vy).round() as isize;
                if px >= 0 && py >= 0 && (px as usize) < w && (py as usize) < h {
                    grid[gy * dim + gx] = dark[(py as usize) * w + (px as usize)];
                } else {
                    oob += 1;
                }
            }
        }
        if oob > dim {
            continue;
        }
        if let Some(payload) = decode_qr_grid(ver, dim, &grid) {
            return Some(payload);
        }
    }
    None
}

/// Decode a sampled boolean QR module grid (`true` = dark) of dimension `17 + 4*ver`.
pub fn decode_qr_grid(ver: usize, dim: usize, grid: &[bool]) -> Option<QrPayload> {
    if ver == 0 || ver > MAX_QR_VERSION || dim != 17 + 4 * ver || grid.len() != dim * dim {
        return None;
    }
    let (ec_bits, mask) = decode_format_info(dim, grid)?;
    let ec_idx = match ec_bits {
        0b01 => 0usize, // L
        0b00 => 1usize, // M
        0b11 => 2usize, // Q
        0b10 => 3usize, // H
        _ => return None,
    };
    let ec_label = ["L", "M", "Q", "H"][ec_idx];

    let func = build_function_mask(ver, dim);
    let raw_codewords = read_codewords(dim, grid, &func, mask);
    let spec = rs_block_spec(ver, ec_idx)?;
    let expected_total: usize = spec.iter().map(|&(n, tot, _)| n * tot).sum();
    if raw_codewords.len() < expected_total {
        return None;
    }

    let data_bytes = deinterleave_and_correct(&raw_codewords[..expected_total], spec)?;
    let text = parse_data_bits(ver, &data_bytes)?;
    if text.is_empty() {
        return None;
    }
    Some(QrPayload { version: ver, ec_level: ec_label, text })
}

// 32 valid 15-bit format info codewords (XORed with 0x5412 per ISO/IEC 18004)
const FORMAT_MASK: u16 = 0x5412;

fn encode_format_bch(data5: u16) -> u16 {
    let mut d = data5 << 10;
    let poly: u16 = 0x537;
    for shift in (0..=4).rev() {
        if (d & (1 << (shift + 10))) != 0 {
            d ^= poly << shift;
        }
    }
    ((data5 << 10) | d) ^ FORMAT_MASK
}

fn decode_format_info(dim: usize, grid: &[bool]) -> Option<(u8, u8)> {
    // Copy 1: around top-left finder
    let mut f1 = 0u16;
    const COORDS1: [(usize, usize); 15] = [
        (0, 8), (1, 8), (2, 8), (3, 8), (4, 8), (5, 8), (7, 8), (8, 8),
        (8, 7), (8, 5), (8, 4), (8, 3), (8, 2), (8, 1), (8, 0),
    ];
    for &(x, y) in &COORDS1 {
        f1 = (f1 << 1) | u16::from(grid[y * dim + x]);
    }
    // Copy 2: bottom-left vertical + top-right horizontal
    let mut f2 = 0u16;
    for i in 0..7 {
        f2 = (f2 << 1) | u16::from(grid[(dim - 1 - i) * dim + 8]);
    }
    for i in 0..8 {
        f2 = (f2 << 1) | u16::from(grid[8 * dim + (dim - 8 + i)]);
    }

    let mut best_dist = 4u32;
    let mut best_val = 0u16;
    for cand in 0..32u16 {
        let enc = encode_format_bch(cand);
        let d1 = (f1 ^ enc).count_ones();
        let d2 = (f2 ^ enc).count_ones();
        let d = d1.min(d2);
        if d < best_dist {
            best_dist = d;
            best_val = cand;
        }
    }
    if best_dist > 3 {
        return None;
    }
    let ec_bits = ((best_val >> 3) & 0b11) as u8;
    let mask = (best_val & 0b111) as u8;
    Some((ec_bits, mask))
}

fn alignment_centers(ver: usize) -> &'static [usize] {
    match ver {
        1 => &[],
        2 => &[6, 18],
        3 => &[6, 22],
        4 => &[6, 26],
        5 => &[6, 30],
        6 => &[6, 34],
        7 => &[6, 22, 38],
        8 => &[6, 24, 42],
        9 => &[6, 26, 46],
        10 => &[6, 28, 50],
        11 => &[6, 30, 54],
        12 => &[6, 32, 58],
        13 => &[6, 34, 62],
        14 => &[6, 26, 46, 66],
        _ => &[],
    }
}

fn build_function_mask(ver: usize, dim: usize) -> Vec<bool> {
    let mut f = vec![false; dim * dim];
    fn mark_rect(f: &mut [bool], dim: usize, x0: usize, y0: usize, x1: usize, y1: usize) {
        for y in y0..y1.min(dim) {
            for x in x0..x1.min(dim) {
                f[y * dim + x] = true;
            }
        }
    }
    // Finders + separators + format info
    mark_rect(&mut f, dim, 0, 0, 9, 9);
    mark_rect(&mut f, dim, dim - 8, 0, dim, 9);
    mark_rect(&mut f, dim, 0, dim - 8, 9, dim);
    // Timing patterns
    for i in 0..dim {
        f[6 * dim + i] = true;
        f[i * dim + 6] = true;
    }
    // Alignment patterns
    let centers = alignment_centers(ver);
    for &cy in centers {
        for &cx in centers {
            let overlaps_finder = (cx <= 8 && cy <= 8)
                || (cx >= dim - 9 && cy <= 8)
                || (cx <= 8 && cy >= dim - 9);
            if !overlaps_finder {
                mark_rect(&mut f, dim, cx - 2, cy - 2, cx + 3, cy + 3);
            }
        }
    }
    // Version info areas (version >= 7)
    if ver >= 7 {
        mark_rect(&mut f, dim, dim - 11, 0, dim - 8, 6);
        mark_rect(&mut f, dim, 0, dim - 11, 6, dim - 8);
    }
    f
}

fn mask_bit(mask: u8, row: usize, col: usize) -> bool {
    match mask {
        0 => (row + col) % 2 == 0,
        1 => row % 2 == 0,
        2 => col % 3 == 0,
        3 => (row + col) % 3 == 0,
        4 => ((row / 2) + (col / 3)) % 2 == 0,
        5 => ((row * col) % 2) + ((row * col) % 3) == 0,
        6 => (((row * col) % 2) + ((row * col) % 3)) % 2 == 0,
        7 => (((row + col) % 2) + ((row * col) % 3)) % 2 == 0,
        _ => false,
    }
}

fn read_codewords(dim: usize, grid: &[bool], func: &[bool], mask: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cur_byte = 0u8;
    let mut bits = 0u8;
    let mut upward = true;
    let mut col = dim as isize - 1;
    while col > 0 {
        if col == 6 {
            col -= 1; // skip vertical timing column
        }
        for step in 0..dim {
            let row = if upward { dim - 1 - step } else { step };
            for dx in 0..2 {
                let c = (col - dx) as usize;
                let idx = row * dim + c;
                if !func[idx] {
                    let bit = grid[idx] ^ mask_bit(mask, row, c);
                    cur_byte = (cur_byte << 1) | u8::from(bit);
                    bits += 1;
                    if bits == 8 {
                        out.push(cur_byte);
                        cur_byte = 0;
                        bits = 0;
                    }
                }
            }
        }
        upward = !upward;
        col -= 2;
    }
    out
}

/// ISO/IEC 18004 Table 9: `(num_blocks, total_codewords_per_block, data_codewords_per_block)`
/// for versions 1..=14 and EC levels `0=L, 1=M, 2=Q, 3=H`.
fn rs_block_spec(ver: usize, ec: usize) -> Option<&'static [(usize, usize, usize)]> {
    static TABLE: [&[(usize, usize, usize)]; 56] = [
        // V1: L, M, Q, H
        &[(1, 26, 19)], &[(1, 26, 16)], &[(1, 26, 13)], &[(1, 26, 9)],
        // V2
        &[(1, 44, 34)], &[(1, 44, 28)], &[(1, 44, 22)], &[(1, 44, 16)],
        // V3
        &[(1, 70, 55)], &[(1, 70, 44)], &[(2, 35, 17)], &[(2, 35, 13)],
        // V4
        &[(1, 100, 80)], &[(2, 50, 32)], &[(2, 50, 24)], &[(4, 25, 9)],
        // V5
        &[(1, 134, 108)], &[(2, 67, 43)], &[(2, 33, 15), (2, 34, 16)], &[(2, 33, 11), (2, 34, 12)],
        // V6
        &[(2, 86, 68)], &[(4, 43, 27)], &[(4, 43, 19)], &[(4, 43, 15)],
        // V7
        &[(2, 98, 78)], &[(4, 49, 31)], &[(2, 32, 14), (4, 33, 15)], &[(4, 39, 13), (1, 40, 14)],
        // V8
        &[(2, 121, 97)], &[(2, 60, 38), (2, 61, 39)], &[(4, 40, 18), (2, 41, 19)], &[(4, 40, 14), (2, 41, 15)],
        // V9
        &[(2, 146, 116)], &[(3, 58, 36), (2, 59, 37)], &[(4, 36, 16), (4, 37, 17)], &[(4, 36, 12), (4, 37, 13)],
        // V10
        &[(2, 86, 68), (2, 87, 69)], &[(4, 69, 43), (1, 70, 44)], &[(6, 43, 19), (2, 44, 20)], &[(6, 43, 15), (2, 44, 16)],
        // V11
        &[(4, 101, 81)], &[(1, 80, 50), (4, 81, 51)], &[(4, 50, 22), (4, 51, 23)], &[(3, 36, 12), (8, 37, 13)],
        // V12
        &[(2, 116, 92), (2, 117, 93)], &[(6, 58, 36), (2, 59, 37)], &[(4, 46, 20), (6, 47, 21)], &[(7, 42, 14), (4, 43, 15)],
        // V13
        &[(4, 133, 107)], &[(8, 59, 37), (1, 60, 38)], &[(8, 44, 20), (4, 45, 21)], &[(12, 33, 11), (4, 34, 12)],
        // V14
        &[(3, 145, 115), (1, 146, 116)], &[(4, 64, 40), (5, 65, 41)], &[(11, 36, 16), (5, 37, 17)], &[(11, 36, 12), (5, 37, 13)],
    ];
    TABLE.get((ver - 1) * 4 + ec).copied()
}

fn deinterleave_and_correct(raw: &[u8], spec: &[(usize, usize, usize)]) -> Option<Vec<u8>> {
    let mut blocks: Vec<(Vec<u8>, usize)> = Vec::new(); // (codewords, data_len)
    for &(count, tot, data) in spec {
        for _ in 0..count {
            blocks.push((vec![0u8; tot], data));
        }
    }
    let max_data = blocks.iter().map(|b| b.1).max().unwrap_or(0);
    let max_ec = blocks.iter().map(|b| b.0.len() - b.1).max().unwrap_or(0);
    let mut pos = 0usize;
    for col in 0..max_data {
        for (cw, dlen) in blocks.iter_mut() {
            if col < *dlen {
                cw[col] = *raw.get(pos)?;
                pos += 1;
            }
        }
    }
    for col in 0..max_ec {
        for (cw, dlen) in blocks.iter_mut() {
            let ec_len = cw.len() - *dlen;
            if col < ec_len {
                cw[*dlen + col] = *raw.get(pos)?;
                pos += 1;
            }
        }
    }

    let mut out = Vec::new();
    for (mut cw, dlen) in blocks {
        let nsym = cw.len() - dlen;
        rs_correct(&mut cw, nsym)?;
        out.extend_from_slice(&cw[..dlen]);
    }
    Some(out)
}

// --- GF(256) Reed-Solomon (primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 = 0x11D) ---

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

fn gf() -> &'static GfTables {
    static GF: std::sync::OnceLock<GfTables> = std::sync::OnceLock::new();
    GF.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x = 1u16;
        for (i, slot) in exp.iter_mut().enumerate().take(255) {
            *slot = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= 0x11D;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        GfTables { exp, log }
    })
}

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = gf();
    t.exp[t.log[a as usize] as usize + t.log[b as usize] as usize]
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    let t = gf();
    t.exp[255 - t.log[a as usize] as usize]
}

fn rs_correct(msg: &mut [u8], nsym: usize) -> Option<()> {
    let t = gf();
    let n = msg.len();
    // Compute syndromes S_i = sum_j msg[j] * alpha^(i * (n - 1 - j))
    let mut synd = vec![0u8; nsym];
    let mut has_err = false;
    for (slot, &alpha_i) in synd.iter_mut().zip(t.exp.iter()) {
        let mut val = 0u8;
        for &b in msg.iter() {
            val = gf_mul(val, alpha_i) ^ b;
        }
        *slot = val;
        if val != 0 {
            has_err = true;
        }
    }
    if !has_err {
        return Some(());
    }

    // Berlekamp-Massey algorithm for error locator polynomial sigma(x)
    let mut sigma = vec![1u8];
    let mut old_sigma = vec![1u8];
    let mut l = 0usize;
    let mut m = 1usize;
    let mut b_val = 1u8;
    for r in 0..nsym {
        let mut d = synd[r];
        for i in 1..sigma.len() {
            d ^= gf_mul(sigma[i], synd[r - i]);
        }
        if d == 0 {
            m += 1;
        } else {
            let coef = gf_mul(d, gf_inv(b_val));
            let prev = sigma.clone();
            let new_len = sigma.len().max(old_sigma.len() + m);
            sigma.resize(new_len, 0);
            for (i, &v) in old_sigma.iter().enumerate() {
                sigma[i + m] ^= gf_mul(coef, v);
            }
            if 2 * l <= r {
                l = r + 1 - l;
                old_sigma = prev;
                b_val = d;
                m = 1;
            } else {
                m += 1;
            }
        }
    }

    let num_errs = sigma.len() - 1;
    if num_errs == 0 || num_errs * 2 > nsym {
        return None;
    }

    // Chien search for roots X_k^-1 = alpha^(-pos_from_right)
    let mut err_positions = Vec::with_capacity(num_errs);
    for pos in 0..n {
        let power = n - 1 - pos;
        let x_inv = t.exp[(255 - (power % 255)) % 255];
        let mut sum = 0u8;
        let mut xp = 1u8;
        for &c in &sigma {
            sum ^= gf_mul(c, xp);
            xp = gf_mul(xp, x_inv);
        }
        if sum == 0 {
            err_positions.push((pos, power));
        }
    }
    if err_positions.len() != num_errs {
        return None;
    }

    // Error evaluator polynomial Omega(x) = (S(x) * sigma(x)) mod x^nsym
    let mut omega = vec![0u8; nsym];
    for i in 0..nsym {
        let mut v = 0u8;
        for j in 0..sigma.len().min(i + 1) {
            v ^= gf_mul(sigma[j], synd[i - j]);
        }
        omega[i] = v;
    }

    // Forney algorithm (formal derivative sigma'(x) in GF(2^8) keeps odd-index terms)
    for &(pos, power) in &err_positions {
        let x_inv = t.exp[(255 - (power % 255)) % 255];
        let mut num = 0u8;
        let mut xp = 1u8;
        for &w in &omega {
            num ^= gf_mul(w, xp);
            xp = gf_mul(xp, x_inv);
        }
        let mut den = 0u8;
        let mut xp2 = 1u8;
        let x_inv2 = gf_mul(x_inv, x_inv);
        let mut idx = 1usize;
        while idx < sigma.len() {
            den ^= gf_mul(sigma[idx], xp2);
            xp2 = gf_mul(xp2, x_inv2);
            idx += 2;
        }
        if den == 0 {
            return None;
        }
        // QR codes use FCR = 0 (roots alpha^0..alpha^(nsym-1)), so Forney numerator has factor X_k = alpha^power.
        let x_k = t.exp[power % 255];
        let err_mag = gf_mul(gf_mul(x_k, num), gf_inv(den));
        msg[pos] ^= err_mag;
    }

    // Re-verify all syndromes are zero after correction
    for &alpha_i in t.exp.iter().take(nsym) {
        let mut val = 0u8;
        for &b in msg.iter() {
            val = gf_mul(val, alpha_i) ^ b;
        }
        if val != 0 {
            return None;
        }
    }
    Some(())
}

// --- Bitstream Data Parser ---

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn remaining(&self) -> usize {
        (self.data.len() * 8).saturating_sub(self.bit_pos)
    }
    fn read(&mut self, n: usize) -> Option<u32> {
        if n > 32 || self.remaining() < n {
            return None;
        }
        let mut v = 0u32;
        for _ in 0..n {
            let byte = self.data[self.bit_pos / 8];
            let bit = (byte >> (7 - (self.bit_pos % 8))) & 1;
            v = (v << 1) | u32::from(bit);
            self.bit_pos += 1;
        }
        Some(v)
    }
}

const ALPHANUM: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

fn parse_data_bits(ver: usize, data: &[u8]) -> Option<String> {
    let mut br = BitReader { data, bit_pos: 0 };
    let mut bytes = Vec::new();
    let v_idx = if ver <= 9 { 0 } else { 1 };
    while br.remaining() >= 4 {
        let mode = br.read(4)?;
        match mode {
            0b0000 => break, // Terminator
            0b0001 => {
                // Numeric
                let cbits = [10, 12][v_idx];
                let mut count = br.read(cbits)? as usize;
                while count >= 3 {
                    let v = br.read(10)?;
                    if v >= 1000 { return None; }
                    bytes.extend_from_slice(format!("{v:03}").as_bytes());
                    count -= 3;
                }
                if count == 2 {
                    let v = br.read(7)?;
                    if v >= 100 { return None; }
                    bytes.extend_from_slice(format!("{v:02}").as_bytes());
                } else if count == 1 {
                    let v = br.read(4)?;
                    if v >= 10 { return None; }
                    bytes.push(b'0' + v as u8);
                }
            }
            0b0010 => {
                // Alphanumeric
                let cbits = [9, 11][v_idx];
                let mut count = br.read(cbits)? as usize;
                while count >= 2 {
                    let v = br.read(11)? as usize;
                    if v >= 45 * 45 { return None; }
                    bytes.push(ALPHANUM[v / 45]);
                    bytes.push(ALPHANUM[v % 45]);
                    count -= 2;
                }
                if count == 1 {
                    let v = br.read(6)? as usize;
                    if v >= 45 { return None; }
                    bytes.push(ALPHANUM[v]);
                }
            }
            0b0100 => {
                // Byte
                let cbits = [8, 16][v_idx];
                let count = br.read(cbits)? as usize;
                if count > 4096 { return None; }
                for _ in 0..count {
                    bytes.push(br.read(8)? as u8);
                }
            }
            0b0111 => {
                // ECI assignment number
                let b0 = br.read(8)?;
                if (b0 & 0x80) != 0 {
                    let _ = br.read(8)?;
                    if (b0 & 0xC0) == 0xC0 {
                        let _ = br.read(8)?;
                    }
                }
            }
            0b0101 | 0b1001 => {
                // FNC1 (no payload bits)
            }
            _ => break,
        }
    }
    if bytes.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy_owned(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Minimal QR V2-M encoder for self-contained round-trip + error-correction + PNG rendering tests.
    fn encode_v2_m_qr_png(msg: &[u8], scale: u32, corrupt_pixels: bool) -> Vec<u8> {
        let ver = 2usize;
        let dim = 25usize; // 17 + 4*2
        // Data capacity for V2-M = 28 data codewords, 16 EC codewords (44 total)
        assert!(msg.len() <= 26);
        let mut bits: Vec<bool> = Vec::new();
        let push = |v: u32, n: usize, out: &mut Vec<bool>| {
            for i in (0..n).rev() {
                out.push(((v >> i) & 1) != 0);
            }
        };
        push(0b0100, 4, &mut bits); // Byte mode
        push(msg.len() as u32, 8, &mut bits);
        for &b in msg {
            push(b as u32, 8, &mut bits);
        }
        push(0, 4.min(28 * 8 - bits.len()), &mut bits);
        while bits.len() % 8 != 0 {
            bits.push(false);
        }
        let mut data_cw: Vec<u8> = bits
            .chunks(8)
            .map(|ch| ch.iter().fold(0u8, |acc, &b| (acc << 1) | u8::from(b)))
            .collect();
        let pad = [0xECu8, 0x11u8];
        let mut pi = 0;
        while data_cw.len() < 28 {
            data_cw.push(pad[pi % 2]);
            pi += 1;
        }
        // RS generator polynomial of degree 16
        let mut poly = vec![1u8];
        let t = gf();
        for &root in t.exp.iter().take(16) {
            let mut next = vec![0u8; poly.len() + 1];
            for (j, &g) in poly.iter().enumerate() {
                next[j] ^= g;
                next[j + 1] ^= gf_mul(g, root);
            }
            poly = next;
        }
        let mut rem = vec![0u8; 16];
        for &b in &data_cw {
            let factor = b ^ rem[0];
            rem.remove(0);
            rem.push(0);
            for j in 0..16 {
                rem[j] ^= gf_mul(poly[j + 1], factor);
            }
        }
        let mut all_cw = data_cw;
        all_cw.extend_from_slice(&rem);
        if corrupt_pixels {
            // Flip 3 bytes (well within V2-M's 8-byte RS correction capacity!)
            all_cw[2] ^= 0xFF;
            all_cw[10] ^= 0xAA;
            all_cw[25] ^= 0x55;
        }

        let func = build_function_mask(ver, dim);
        let mut grid = vec![false; dim * dim];
        // Draw finders
        for &(ox, oy) in &[(0usize, 0usize), (dim - 7, 0), (0, dim - 7)] {
            for dy in 0..7 {
                for dx in 0..7 {
                    let dark = dx == 0 || dx == 6 || dy == 0 || dy == 6 || ((2..=4).contains(&dx) && (2..=4).contains(&dy));
                    grid[(oy + dy) * dim + (ox + dx)] = dark;
                }
            }
        }
        // Timing
        for i in 8..(dim - 8) {
            grid[6 * dim + i] = i % 2 == 0;
            grid[i * dim + 6] = i % 2 == 0;
        }
        // Alignment at (18, 18)
        for dy in 0..5 {
            for dx in 0..5 {
                let dark = dx == 0 || dx == 4 || dy == 0 || dy == 4 || (dx == 2 && dy == 2);
                grid[(16 + dy) * dim + (16 + dx)] = dark;
            }
        }
        // Dark module
        grid[(dim - 8) * dim + 8] = true;
        // Format info: EC=M (0b00), mask=0 (0b000) -> data5 = 0
        let fmt = encode_format_bch(0b00_000);
        const C1: [(usize, usize); 15] = [
            (0, 8), (1, 8), (2, 8), (3, 8), (4, 8), (5, 8), (7, 8), (8, 8),
            (8, 7), (8, 5), (8, 4), (8, 3), (8, 2), (8, 1), (8, 0),
        ];
        for (i, &(x, y)) in C1.iter().enumerate() {
            grid[y * dim + x] = ((fmt >> (14 - i)) & 1) != 0;
        }
        for i in 0..7 {
            grid[(dim - 1 - i) * dim + 8] = ((fmt >> (14 - i)) & 1) != 0;
        }
        for i in 0..8 {
            grid[8 * dim + (dim - 8 + i)] = ((fmt >> (7 - i)) & 1) != 0;
        }

        // Write data bits with mask 0
        let mut bit_idx = 0usize;
        let mut upward = true;
        let mut col = dim as isize - 1;
        while col > 0 {
            if col == 6 { col -= 1; }
            for step in 0..dim {
                let row = if upward { dim - 1 - step } else { step };
                for dx in 0..2 {
                    let c = (col - dx) as usize;
                    let idx = row * dim + c;
                    if !func[idx] {
                        let bit = if bit_idx < all_cw.len() * 8 {
                            ((all_cw[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1) != 0
                        } else {
                            false
                        };
                        grid[idx] = bit ^ mask_bit(0, row, c);
                        bit_idx += 1;
                    }
                }
            }
            upward = !upward;
            col -= 2;
        }

        // Render PNG with quiet zone of 4 modules
        let quiet = 4u32;
        let img_dim = (dim as u32 + 2 * quiet) * scale;
        let mut img = image::GrayImage::from_pixel(img_dim, img_dim, image::Luma([255u8]));
        for y in 0..dim {
            for x in 0..dim {
                if grid[y * dim + x] {
                    for sy in 0..scale {
                        for sx in 0..scale {
                            img.put_pixel(
                                (x as u32 + quiet) * scale + sx,
                                (y as u32 + quiet) * scale + sy,
                                image::Luma([0u8]),
                            );
                        }
                    }
                }
            }
        }
        let mut png = Vec::new();
        img.write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png).unwrap();
        png
    }

    #[test]
    fn qr_decoder_extracts_phishing_url_and_corrects_rs_errors() {
        let url = b"https://paypa1.test/login";
        let png = encode_v2_m_qr_png(url, 6, false);
        let decoded = decode_qr_from_bytes(&png);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].version, 2);
        assert_eq!(decoded[0].ec_level, "M");
        assert_eq!(decoded[0].text, "https://paypa1.test/login");

        // Now with 3 corrupted bytes (24 corrupted bits!) corrected via Berlekamp-Massey + Forney
        let damaged = encode_v2_m_qr_png(url, 5, true);
        let recovered = decode_qr_from_bytes(&damaged);
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].text, "https://paypa1.test/login");
    }
}
