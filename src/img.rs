//! Image decoding, ClamAV-compatible 64-bit perceptual fuzzy hashing (`fuzzy_img`),
//! HTML CSS `data:image/...;base64,...` extraction, and PE `.rsrc` resource
//! extraction (`RT_VERSION` for `VI:` offsets and `RT_ICON` for `.idb` / `IconGroup1` / `IconGroup2`).

use image::imageops::FilterType;
use image::{ColorType, DynamicImage, ExtendedColorType, ImageBuffer, ImageDecoder, ImageFormat, ImageReader, Limits as ImgLimits};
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

/// Hardened image decode shared with `qr` and `cdr`: enforces dimension/allocation caps,
/// pre-validates JPEG/PNG/TIFF headers against upstream decoder panics, and wraps decoding
/// in `catch_unwind` so malformed/fuzzed images never abort the scanner.
pub(crate) fn safe_decode_image(data: &[u8], max_pixels: u64) -> Option<DynamicImage> {
    let mut reader = ImageReader::new(Cursor::new(data)).with_guessed_format().ok()?;
    let format = reader.format();
    if format == Some(ImageFormat::Jpeg) && !jpeg_safe_for_zune(data) {
        return None;
    }
    if format == Some(ImageFormat::Png) && !png_safe_for_decoder(data) {
        return None;
    }
    let is_tiff = format == Some(ImageFormat::Tiff);
    if is_tiff && !tiff_safe_for_decoder(data) {
        return None;
    }
    let mut limits = ImgLimits::default();
    limits.max_image_width = Some(MAX_IMG_DIM);
    limits.max_image_height = Some(MAX_IMG_DIM);
    limits.max_alloc = Some(MAX_IMG_ALLOC);
    reader.limits(limits.clone());
    let mut decoder = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reader.into_decoder().ok())).ok()??;
    let (w, h) = decoder.dimensions();
    if w == 0 || h == 0 || w > MAX_IMG_DIM || h > MAX_IMG_DIM {
        return None;
    }
    let pixels = u64::from(w) * u64::from(h);
    if max_pixels != 0 && pixels > max_pixels {
        return None;
    }
    let decoded_bytes = decoder.total_bytes();
    limits.reserve(decoded_bytes).ok()?;
    let (color, original) = (decoder.color_type(), decoder.original_color_type());
    let tiff = if is_tiff {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| direct_tiff(data, color, original, decoded_bytes, &limits))).ok()?
    } else {
        None
    };
    if tiff.is_none() {
        decoder.set_limits(limits).ok()?;
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match tiff {
        Some(tiff) => {
            drop(decoder);
            read_direct_tiff(tiff, color, original, w, h)
        }
        None => DynamicImage::from_decoder(decoder).ok(),
    }))
    .ok()??
    .into()
}

/// Compute ClamAV's 64-bit perceptual image fuzzy hash (`fuzzy_img#...`).
///
/// Pipeline (matching ClamAV `libclamav_rust/src/fuzzy_hash.rs`):
/// 1. Decode image (PNG, JPEG, GIF, BMP, TIFF, WebP) with strict DoS limits.
/// 2. Convert to BT.601 grayscale (`0.299*R + 0.587*G + 0.114*B`).
/// 3. Resize to 32x32 using Lanczos3 (`resize_exact(32, 32, FilterType::Lanczos3)`); steps 2 and 3
///    are done by `gray_resize_32`, bit-identical to `image`'s conversion and resize.
/// 4. Compute 2D Type-II DCT on the 32x32 matrix.
/// 5. Take the top-left 8x8 low-frequency block (64 coefficients) and threshold
///    each coefficient against the block's median (`val > median`).
pub fn fuzzy_image_hash(data: &[u8]) -> Option<u64> {
    fuzzy_image_hash_with_budget(data, None, 0)
}

/// `max_pixels` (0 = no cap) skips images with more pixels before anything is decoded.
/// Kept out of line so the hash's code does not depend on how the scan path is inlined.
#[inline(never)]
pub(crate) fn fuzzy_image_hash_with_budget(data: &[u8], budget: Option<&ImageBudget>, max_pixels: u64) -> Option<u64> {
    let mut reader = ImageReader::new(Cursor::new(data)).with_guessed_format().ok()?;
    let format = reader.format();
    if format == Some(ImageFormat::Jpeg) && !jpeg_safe_for_zune(data) {
        return None;
    }
    if format == Some(ImageFormat::Png) && !png_safe_for_decoder(data) {
        return None;
    }
    let is_tiff = format == Some(ImageFormat::Tiff);
    if is_tiff && !tiff_safe_for_decoder(data) {
        return None;
    }
    let mut limits = ImgLimits::default();
    limits.max_image_width = Some(MAX_IMG_DIM);
    limits.max_image_height = Some(MAX_IMG_DIM);
    limits.max_alloc = Some(MAX_IMG_ALLOC);
    reader.limits(limits.clone());
    let mut decoder = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reader.into_decoder().ok())).ok()??;
    let (w, h) = decoder.dimensions();
    if w == 0 || h == 0 || w > MAX_IMG_DIM || h > MAX_IMG_DIM {
        return None;
    }

    let pixels = u64::from(w) * u64::from(h);
    if max_pixels != 0 && pixels > max_pixels {
        return None;
    }
    let decoded_bytes = decoder.total_bytes();
    limits.reserve(decoded_bytes).ok()?;
    let (color, original) = (decoder.color_type(), decoder.original_color_type());
    let tiff = if is_tiff {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| direct_tiff(data, color, original, decoded_bytes, &limits))).ok()?
    } else {
        None
    };
    if tiff.is_none() {
        decoder.set_limits(limits).ok()?;
    }
    let _permit = budget.map(|b| b.acquire(decoded_bytes + 3 * pixels + (1 << 20)));
    // Isolate panics in third-party image decoders (`zune-jpeg`, `image-webp`, `png`, `tiff`, etc.)
    // so an upstream `assert!()` never aborts the scanner daemon; `_permit` drops cleanly on unwind.
    let img = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match tiff {
        Some(tiff) => {
            drop(decoder);
            read_direct_tiff(tiff, color, original, w, h)
        }
        None => DynamicImage::from_decoder(decoder).ok(),
    }))
    .ok()??;
    let mat = gray_resize_32(img, Kernels::detect())?.map(|row| row.map(f64::from));

    // DCT-II cosine table for N = 32 (only need k in 0..8 for the 8x8 low-freq block), built once
    static COS_TAB: std::sync::OnceLock<[[f64; 32]; 8]> = std::sync::OnceLock::new();
    let cos_tab = COS_TAB.get_or_init(|| {
        let mut cos_tab = [[0.0f64; 32]; 8];
        for k in 0..8 {
            for n in 0..32 {
                cos_tab[k][n] = (std::f64::consts::PI * (n as f64 + 0.5) * (k as f64) / 32.0).cos();
            }
        }
        cos_tab
    });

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

/// Guard against an upstream `u32` multiplication overflow in `tiff 0.11.3`
/// (`decoder/image.rs:336`: `(height.saturating_sub(1) / rows_per_strip + 1) * planes as u32`)
/// triggered inside `tiff::Decoder::new()` before `scour` can enforce `MAX_IMG_DIM`.
/// Inspects IFD0 tags 256 (`ImageWidth`) and 257 (`ImageLength`) in classic TIFFs (`II\x2a\0` /
/// `MM\0\x2a`) and rejects out-of-range dimensions (`0` or `> MAX_IMG_DIM`) upfront.
fn tiff_safe_for_decoder(data: &[u8]) -> bool {
    if data.len() < 8 {
        return true;
    }
    let le = match &data[..4] {
        [b'I', b'I', 42, 0] => true,
        [b'M', b'M', 0, 42] => false,
        _ => return true, // BigTIFF or non-classic header: let `tiff` + `catch_unwind` handle it
    };
    let rd16 = |o: usize| -> Option<u16> {
        let s = data.get(o..o.checked_add(2)?)?;
        Some(if le { u16::from_le_bytes([s[0], s[1]]) } else { u16::from_be_bytes([s[0], s[1]]) })
    };
    let rd32 = |o: usize| -> Option<u32> {
        let s = data.get(o..o.checked_add(4)?)?;
        Some(if le { u32::from_le_bytes([s[0], s[1], s[2], s[3]]) } else { u32::from_be_bytes([s[0], s[1], s[2], s[3]]) })
    };
    let Some(ifd) = rd32(4).map(|v| v as usize) else { return true };
    let Some(n) = rd16(ifd).map(|v| v as usize) else { return true };
    for i in 0..n.min(256) {
        let Some(e) = ifd.checked_add(2).and_then(|x| x.checked_add(i * 12)) else { break };
        let (Some(tag), Some(typ), Some(cnt)) = (rd16(e), rd16(e + 2), rd32(e + 4)) else { break };
        if matches!(tag, 256 | 257) && cnt == 1 {
            let dim = match typ {
                3 => rd16(e + 8).map(u32::from), // SHORT
                4 => rd32(e + 8),                // LONG
                _ => None,
            };
            if let Some(d) = dim && (d == 0 || d > MAX_IMG_DIM) {
                return false;
            }
        }
    }
    true
}

/// Guard against an upstream panic in `png 0.18.1` (`decoder/transform/palette.rs:74` slices
/// `&palette[idx*3 .. idx*3 + 3]` and panics when a malformed `PLTE` chunk length is not a
/// multiple of 3, e.g. 52 bytes -> `52 % 3 == 1`). By ISO 15948 §11.2.3, valid `PLTE` chunks
/// must have length in `3..=768` divisible by 3.
fn png_safe_for_decoder(data: &[u8]) -> bool {
    if data.len() < 8 || &data[..8] != b"\x89PNG\r\n\x1a\n" {
        return true;
    }
    let mut off = 8usize;
    for _ in 0..128 {
        if off + 12 > data.len() {
            break;
        }
        let len = u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        let kind = &data[off + 4..off + 8];
        if kind == b"PLTE" && (len == 0 || len > 768 || len % 3 != 0) {
            return false;
        }
        if kind == b"IDAT" || kind == b"IEND" {
            break;
        }
        let Some(next) = off.checked_add(12).and_then(|x| x.checked_add(len)) else { break };
        off = next;
    }
    true
}

/// Guard against an upstream panic in `zune-jpeg 0.5.15` (`upsample_hv_avx2` asserts
/// `input.len() * 2 <= scratch_space.len()`, while `finish_progressive_decoding` and
/// `finish_baseline_decoding` size `scratch_space` from `components[0].width_stride`).
/// Rejects malformed JPEGs whose later components have larger or non-halving sampling
/// factors than component 0, which cannot occur in valid YCbCr/RGB/CMYK JPEGs.
fn jpeg_safe_for_zune(data: &[u8]) -> bool {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return true;
    }
    let mut i = 2usize;
    while i + 1 < data.len() {
        while i < data.len() && data[i] != 0xFF {
            i += 1;
        }
        while i < data.len() && data[i] == 0xFF {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        let m = data[i];
        i += 1;
        if m == 0x00 || m == 0x01 || m == 0xD8 || (0xD0..=0xD7).contains(&m) {
            continue;
        }
        if m == 0xD9 || m == 0xDA {
            break;
        }
        if i + 2 > data.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > data.len() {
            break;
        }
        if matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) && seg_len >= 8 {
            let nf = data[i + 7] as usize;
            if nf == 0 || 8 + nf * 3 > seg_len {
                return false;
            }
            let f0 = data[i + 9];
            let (h0, v0) = (f0 >> 4, f0 & 0x0F);
            if h0 == 0 || v0 == 0 {
                return false;
            }
            for k in 1..nf {
                let fk = data[i + 8 + k * 3 + 1];
                let (hk, vk) = (fk >> 4, fk & 0x0F);
                if hk == 0 || vk == 0 || hk > h0 || vk > v0 {
                    return false;
                }
                if (hk != h0 && hk * 2 > h0) || (vk != v0 && vk * 2 > v0) {
                    return false;
                }
            }
        }
        i += seg_len;
    }
    true
}

/// Decoded pixels and how one pixel becomes its gray value: what the hash computed before as
/// `DynamicImage::into_rgb8` followed by BT.601 `(0.299 * R + 0.587 * G + 0.114 * B).round()`
/// (a `Luma8` image was used as it is). Read one row at a time, so no RGB or gray copy of the
/// whole image is made.
enum GraySrc<'a> {
    L8(&'a [u8]),
    Rgb8(&'a [u8]),
    /// `into_rgb8` drops alpha.
    Rgba8(&'a [u8]),
    /// `into_rgb8` maps each 16-bit sample to `(c + 128) / 257`.
    Rgb16(&'a [u16]),
    Rgba16(&'a [u16]),
    /// Luma with or without alpha: gray value per luma value from [`luma8_gray`] / [`luma16_gray`].
    Lut8 { px: &'a [u8], channels: usize, lut: &'static [u8; 256] },
    Lut16 { px: &'a [u16], channels: usize, lut: &'static [u8; 65536] },
}

/// Gray value of each 8-bit luma value of a `LumaA8` image, taken from `image`'s own
/// `into_rgb8` (which drops alpha and converts luma through `f32`) so it cannot drift from it.
fn luma8_gray() -> &'static [u8; 256] {
    static LUT: std::sync::OnceLock<[u8; 256]> = std::sync::OnceLock::new();
    LUT.get_or_init(|| {
        let src = ImageBuffer::from_fn(256, 1, |x, _| image::LumaA([x as u8, u8::MAX]));
        let rgb = DynamicImage::ImageLumaA8(src).into_rgb8().into_raw();
        std::array::from_fn(|i| bt601(f32::from(rgb[i * 3]), f32::from(rgb[i * 3 + 1]), f32::from(rgb[i * 3 + 2])) as u8)
    })
}

/// [`luma8_gray`] for 16-bit luma: `Luma16`, and `LumaA16`, whose alpha `into_rgb8` drops.
fn luma16_gray() -> &'static [u8; 65536] {
    static LUT: std::sync::OnceLock<Box<[u8; 65536]>> = std::sync::OnceLock::new();
    LUT.get_or_init(|| {
        let src = ImageBuffer::from_fn(256, 256, |x, y| image::Luma([(y * 256 + x) as u16]));
        let rgb = DynamicImage::ImageLuma16(src).into_rgb8().into_raw();
        let mut lut = Box::new([0u8; 65536]);
        for (v, p) in lut.iter_mut().zip(rgb.chunks_exact(3)) {
            *v = bt601(f32::from(p[0]), f32::from(p[1]), f32::from(p[2])) as u8;
        }
        lut
    })
}

/// `x.round()` (half away from zero) for `0 <= x < 2^23`, without a libm call: adding and
/// subtracting 2^23 rounds to the nearest integer with ties to even (exact in this range, which
/// also makes `x - r` exact), and a tie that went down to the even neighbour is moved up.
#[inline(always)]
fn round_nonneg(x: f32) -> f32 {
    const TWO23: f32 = 8_388_608.0;
    let r = (x + TWO23) - TWO23;
    r + if x - r == 0.5 { 1.0 } else { 0.0 }
}

/// BT.601 gray value of 8-bit R, G, B (given as `f32`): the same products and sums in the same
/// order as before, then `round().clamp(0.0, 255.0)` (the sum is never negative).
#[inline(always)]
fn bt601(r: f32, g: f32, b: f32) -> f32 {
    round_nonneg(0.299f32 * r + 0.587f32 * g + 0.114f32 * b).min(255.0)
}

/// `image`'s `FromPrimitive<u16> for u8`, as used by `into_rgb8` for 16-bit RGB(A).
#[inline(always)]
fn u16_to_u8(c: u16) -> f32 {
    ((u32::from(c) + 128) / 257) as f32
}

/// Gray values (as `f32`) of source row `y`.
#[inline(always)]
fn gray_row_impl(src: &GraySrc<'_>, y: usize, out: &mut [f32]) {
    let w = out.len();
    match *src {
        GraySrc::L8(px) => {
            for (o, &v) in out.iter_mut().zip(&px[y * w..(y + 1) * w]) {
                *o = f32::from(v);
            }
        }
        GraySrc::Rgb8(px) => {
            for (o, p) in out.iter_mut().zip(px[y * w * 3..(y + 1) * w * 3].chunks_exact(3)) {
                *o = bt601(f32::from(p[0]), f32::from(p[1]), f32::from(p[2]));
            }
        }
        GraySrc::Rgba8(px) => {
            for (o, p) in out.iter_mut().zip(px[y * w * 4..(y + 1) * w * 4].chunks_exact(4)) {
                *o = bt601(f32::from(p[0]), f32::from(p[1]), f32::from(p[2]));
            }
        }
        GraySrc::Rgb16(px) => {
            for (o, p) in out.iter_mut().zip(px[y * w * 3..(y + 1) * w * 3].chunks_exact(3)) {
                *o = bt601(u16_to_u8(p[0]), u16_to_u8(p[1]), u16_to_u8(p[2]));
            }
        }
        GraySrc::Rgba16(px) => {
            for (o, p) in out.iter_mut().zip(px[y * w * 4..(y + 1) * w * 4].chunks_exact(4)) {
                *o = bt601(u16_to_u8(p[0]), u16_to_u8(p[1]), u16_to_u8(p[2]));
            }
        }
        GraySrc::Lut8 { px, channels, lut } => {
            for (o, p) in out.iter_mut().zip(px[y * w * channels..(y + 1) * w * channels].chunks_exact(channels)) {
                *o = f32::from(lut[usize::from(p[0])]);
            }
        }
        GraySrc::Lut16 { px, channels, lut } => {
            for (o, p) in out.iter_mut().zip(px[y * w * channels..(y + 1) * w * channels].chunks_exact(channels)) {
                *o = f32::from(lut[usize::from(p[0])]);
            }
        }
    }
}

/// `acc[i] += src[i] * w`: one multiply and one add per element, in this order, as in `image`'s
/// resampling loops (`t += pixel * weight`). Elements are independent, so vectorising across
/// them does not change any result (no fused multiply-add: Rust never contracts, and no
/// variant below enables FMA).
#[inline(always)]
fn axpy_impl(acc: &mut [f32], src: &[f32], w: f32) {
    for (a, &s) in acc.iter_mut().zip(src) {
        *a += s * w;
    }
}

/// The two hot loops, compiled once per instruction set level from the same source. Each
/// variant is a separate out-of-line function called through a pointer, so its code does not
/// depend on where or how the hash is called. The variants differ only in vector width and
/// instruction selection; every element gets the same IEEE single-precision operations.
#[derive(Clone, Copy)]
struct Kernels {
    gray_row: fn(&GraySrc<'_>, usize, &mut [f32]),
    axpy: fn(&mut [f32], &[f32], f32),
}

#[inline(never)]
fn gray_row_base(src: &GraySrc<'_>, y: usize, out: &mut [f32]) {
    gray_row_impl(src, y, out)
}

#[inline(never)]
fn axpy_base(acc: &mut [f32], src: &[f32], w: f32) {
    axpy_impl(acc, src, w)
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::{axpy_impl, gray_row_impl, GraySrc};

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn gray_row_avx2(src: &GraySrc<'_>, y: usize, out: &mut [f32]) {
        gray_row_impl(src, y, out)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn axpy_avx2(acc: &mut [f32], src: &[f32], w: f32) {
        axpy_impl(acc, src, w)
    }

    #[target_feature(enable = "sse4.1")]
    pub(super) unsafe fn gray_row_sse41(src: &GraySrc<'_>, y: usize, out: &mut [f32]) {
        gray_row_impl(src, y, out)
    }

    #[target_feature(enable = "sse4.1")]
    pub(super) unsafe fn axpy_sse41(acc: &mut [f32], src: &[f32], w: f32) {
        axpy_impl(acc, src, w)
    }
}

impl Kernels {
    fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: each variant is selected only on a CPU with the features it was built for.
            if std::arch::is_x86_feature_detected!("avx2") {
                return Self { gray_row: |s, y, o| unsafe { x86::gray_row_avx2(s, y, o) }, axpy: |a, s, w| unsafe { x86::axpy_avx2(a, s, w) } };
            }
            if std::arch::is_x86_feature_detected!("sse4.1") {
                return Self { gray_row: |s, y, o| unsafe { x86::gray_row_sse41(s, y, o) }, axpy: |a, s, w| unsafe { x86::axpy_sse41(a, s, w) } };
            }
        }
        Self { gray_row: gray_row_base, axpy: axpy_base }
    }
}

/// Window and normalised weights of each of the 32 outputs of a Lanczos3 resampling of `len`
/// inputs. Adapted from `image` 0.25 `imageops::sample` (`lanczos3_kernel`, and the window and
/// weight computation of `vertical_sample` / `horizontal_sample`; MIT/Apache-2.0), with the same
/// `f32` operations in the same order.
struct Taps {
    left: [usize; 32],
    /// Weights of output `o` are `weights[start[o]..start[o + 1]]`, for inputs `left[o]..`.
    start: [usize; 33],
    weights: Vec<f32>,
}

impl Taps {
    fn new(len: usize) -> Self {
        fn sinc(t: f32) -> f32 {
            let a = t * std::f32::consts::PI;
            if t == 0.0 { 1.0 } else { a.sin() / a }
        }
        fn lanczos3(x: f32) -> f32 {
            if x.abs() < 3.0 { sinc(x) * sinc(x / 3.0) } else { 0.0 }
        }
        let (mut left, mut start, mut weights) = ([0usize; 32], [0usize; 33], Vec::new());
        let ratio = len as f32 / 32.0;
        let sratio = if ratio < 1.0 { 1.0 } else { ratio };
        let src_support = 3.0 * sratio;
        let last = len as i64 - 1;
        for o in 0..32 {
            let input = (o as f32 + 0.5) * ratio;
            let l = ((input - src_support).floor() as i64).clamp(0, last);
            let r = ((input + src_support).ceil() as i64).clamp(l + 1, last + 1);
            let input = input - 0.5;
            let mut sum = 0.0;
            for i in l..r {
                let w = lanczos3((i as f32 - input) / sratio);
                weights.push(w);
                sum += w;
            }
            for w in &mut weights[start[o]..] {
                *w /= sum;
            }
            left[o] = l as usize;
            start[o + 1] = weights.len();
        }
        Self { left, start, weights }
    }

    /// Weight of input `i` for output `o`, if `i` is in that output's window.
    fn weight(&self, o: usize, i: usize) -> Option<f32> {
        i.checked_sub(self.left[o]).and_then(|k| self.weights[self.start[o]..self.start[o + 1]].get(k).copied())
    }
}

/// Gray 32x32 thumbnail, bit for bit what the hash computed before as BT.601 gray conversion
/// (see [`GraySrc`]) followed by `image::imageops::resize(&gray, 32, 32, FilterType::Lanczos3)`:
/// a vertical pass into `f32` rows, a horizontal pass, then `clamp(0, 255)` and rounding.
/// Every output value gets the same `f32` operations in the same order as in `image`; only
/// the loop order differs (each source row is converted once and added to every output row
/// whose window contains it, in increasing row order, so each sum still runs over its inputs in
/// increasing order), and independent values are computed side by side.
#[inline(never)]
fn gray_resize_32(img: DynamicImage, k: Kernels) -> Option<[[u8; 32]; 32]> {
    // Float images (TIFF only) still go through `into_rgb8`.
    let img = match img {
        DynamicImage::ImageLuma8(_)
        | DynamicImage::ImageLumaA8(_)
        | DynamicImage::ImageRgb8(_)
        | DynamicImage::ImageRgba8(_)
        | DynamicImage::ImageLuma16(_)
        | DynamicImage::ImageLumaA16(_)
        | DynamicImage::ImageRgb16(_)
        | DynamicImage::ImageRgba16(_) => img,
        other => DynamicImage::ImageRgb8(other.into_rgb8()),
    };
    let (w, h) = (img.width() as usize, img.height() as usize);
    let src = match &img {
        DynamicImage::ImageLuma8(b) => GraySrc::L8(b.as_raw()),
        DynamicImage::ImageLumaA8(b) => GraySrc::Lut8 { px: b.as_raw(), channels: 2, lut: luma8_gray() },
        DynamicImage::ImageRgb8(b) => GraySrc::Rgb8(b.as_raw()),
        DynamicImage::ImageRgba8(b) => GraySrc::Rgba8(b.as_raw()),
        DynamicImage::ImageLuma16(b) => GraySrc::Lut16 { px: b.as_raw(), channels: 1, lut: luma16_gray() },
        DynamicImage::ImageLumaA16(b) => GraySrc::Lut16 { px: b.as_raw(), channels: 2, lut: luma16_gray() },
        DynamicImage::ImageRgb16(b) => GraySrc::Rgb16(b.as_raw()),
        DynamicImage::ImageRgba16(b) => GraySrc::Rgba16(b.as_raw()),
        _ => return None,
    };
    if w == 0 || h == 0 {
        return None;
    }
    let mut out = [[0u8; 32]; 32];
    let mut row = vec![0f32; w];
    if (w, h) == (32, 32) {
        // `resize` returns a copy of an image that already has the target size.
        for (y, o) in out.iter_mut().enumerate() {
            (k.gray_row)(&src, y, &mut row);
            for (o, &v) in o.iter_mut().zip(&row) {
                *o = v as u8;
            }
        }
        return Some(out);
    }

    // Vertical pass: `rows[o]` accumulates output row `o` (starting from 0.0 like `image`).
    let vt = Taps::new(h);
    let mut rows = vec![0f32; 32 * w];
    for y in 0..h {
        if !(0..32).any(|o| vt.weight(o, y).is_some()) {
            continue;
        }
        (k.gray_row)(&src, y, &mut row);
        for (o, acc) in rows.chunks_exact_mut(w).enumerate() {
            if let Some(wt) = vt.weight(o, y) {
                (k.axpy)(acc, &row, wt);
            }
        }
    }
    drop(row);
    drop(img);

    // Horizontal pass over the transposed rows, so the 32 values of one column are adjacent.
    let mut cols = vec![0f32; 32 * w];
    for (o, acc) in rows.chunks_exact(w).enumerate() {
        for (x, &v) in acc.iter().enumerate() {
            cols[x * 32 + o] = v;
        }
    }
    drop(rows);
    let ht = if w == h { vt } else { Taps::new(w) };
    for ox in 0..32 {
        let mut t = [0f32; 32];
        let ws = &ht.weights[ht.start[ox]..ht.start[ox + 1]];
        for (i, &wt) in ws.iter().enumerate() {
            let x = ht.left[ox] + i;
            (k.axpy)(&mut t, &cols[x * 32..x * 32 + 32], wt);
        }
        // `image`: `FloatNearest(clamp(t, 0.0, 255.0))` cast to `u8`, i.e. `t.round()`.
        for (o, &v) in out.iter_mut().zip(&t) {
            o[ox] = round_nonneg(v.clamp(0.0, 255.0)) as u8;
        }
    }
    Some(out)
}

type TiffDecoder<'a> = tiff::decoder::Decoder<Cursor<&'a [u8]>>;

/// `image` decodes a TIFF into a buffer of its own and then copies or converts it into the
/// output, so a TIFF needed about twice the memory of the other formats and failed
/// `MAX_IMG_ALLOC` at half their size (no hash for a 4000x3000 RGB TIFF). For interleaved TIFFs
/// that `image` copies verbatim (8/16-bit gray, gray+alpha, RGB, RGBA, 32-bit float RGB/RGBA) or
/// converts from CMYK, decode with the same `tiff` routine into one buffer that becomes the
/// output, under the limits the other formats get: that buffer counts against `MAX_IMG_ALLOC`
/// and the rest goes to the decoder's working buffers. Bilevel and planar TIFFs keep the `image`
/// path (`None`).
fn direct_tiff<'a>(data: &'a [u8], color: ColorType, original: ExtendedColorType, out_bytes: u64, limits: &ImgLimits) -> Option<TiffDecoder<'a>> {
    let cmyk = matches!(original, ExtendedColorType::Cmyk8 | ExtendedColorType::Cmyk16);
    if !cmyk && ExtendedColorType::from(color) != original {
        return None;
    }
    let mut dec = tiff::decoder::Decoder::new(Cursor::new(data)).ok()?;
    let layout = dec.image_buffer_layout().ok()?;
    if layout.planes != 1 {
        return None;
    }
    // `out_bytes` is already reserved; CMYK needs a fourth sample per pixel on top.
    let extra = (layout.complete_len as u64).checked_sub(out_bytes)?;
    let spare = usize::try_from(limits.max_alloc?.checked_sub(extra)?).ok()?;
    let mut tiff_limits = tiff::decoder::Limits::default();
    tiff_limits.decoding_buffer_size = layout.complete_len;
    tiff_limits.intermediate_buffer_size = spare;
    tiff_limits.ifd_value_size = spare;
    Some(dec.with_limits(tiff_limits))
}

fn read_direct_tiff(mut dec: TiffDecoder<'_>, color: ColorType, original: ExtendedColorType, w: u32, h: u32) -> Option<DynamicImage> {
    use tiff::decoder::DecodingResult as R;
    let mut buf = R::U8(Vec::new());
    dec.read_image_to_buffer(&mut buf).ok()?;
    Some(match (original, color, buf) {
        // CMYK to RGB in place, with `image`'s float formula and truncation.
        (ExtendedColorType::Cmyk8, ColorType::Rgb8, R::U8(mut v)) => {
            for i in 0..v.len() / 4 {
                let [c, m, y, k]: [f32; 4] = std::array::from_fn(|j| f32::from(v[i * 4 + j]));
                let kf = 1. - k / 255.;
                v[i * 3] = ((255. - c) * kf) as u8;
                v[i * 3 + 1] = ((255. - m) * kf) as u8;
                v[i * 3 + 2] = ((255. - y) * kf) as u8;
            }
            v.truncate(v.len() / 4 * 3);
            DynamicImage::ImageRgb8(ImageBuffer::from_raw(w, h, v)?)
        }
        (ExtendedColorType::Cmyk16, ColorType::Rgb16, R::U16(mut v)) => {
            for i in 0..v.len() / 4 {
                let [c, m, y, k]: [f32; 4] = std::array::from_fn(|j| f32::from(v[i * 4 + j]));
                let kf = 1. - k / 65535.;
                v[i * 3] = ((65535. - c) * kf) as u16;
                v[i * 3 + 1] = ((65535. - m) * kf) as u16;
                v[i * 3 + 2] = ((65535. - y) * kf) as u16;
            }
            v.truncate(v.len() / 4 * 3);
            DynamicImage::ImageRgb16(ImageBuffer::from_raw(w, h, v)?)
        }
        (ExtendedColorType::Cmyk8 | ExtendedColorType::Cmyk16, _, _) => return None,
        (_, ColorType::L8, R::U8(v)) => DynamicImage::ImageLuma8(ImageBuffer::from_raw(w, h, v)?),
        (_, ColorType::La8, R::U8(v)) => DynamicImage::ImageLumaA8(ImageBuffer::from_raw(w, h, v)?),
        (_, ColorType::Rgb8, R::U8(v)) => DynamicImage::ImageRgb8(ImageBuffer::from_raw(w, h, v)?),
        (_, ColorType::Rgba8, R::U8(v)) => DynamicImage::ImageRgba8(ImageBuffer::from_raw(w, h, v)?),
        (_, ColorType::L16, R::U16(v)) => DynamicImage::ImageLuma16(ImageBuffer::from_raw(w, h, v)?),
        (_, ColorType::La16, R::U16(v)) => DynamicImage::ImageLumaA16(ImageBuffer::from_raw(w, h, v)?),
        (_, ColorType::Rgb16, R::U16(v)) => DynamicImage::ImageRgb16(ImageBuffer::from_raw(w, h, v)?),
        (_, ColorType::Rgba16, R::U16(v)) => DynamicImage::ImageRgba16(ImageBuffer::from_raw(w, h, v)?),
        (_, ColorType::Rgb32F, R::F32(v)) => DynamicImage::ImageRgb32F(ImageBuffer::from_raw(w, h, v)?),
        (_, ColorType::Rgba32F, R::F32(v)) => DynamicImage::ImageRgba32F(ImageBuffer::from_raw(w, h, v)?),
        _ => return None,
    })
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
