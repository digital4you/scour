//! Measured false-match rates behind the default similarity thresholds.
//!
//! Unrelated pairs: all pairs of 136,030 clean files (`/usr` without `/usr/src` and
//! `/usr/local`, plus the tika, cpython and clamav corpora) whose files belong to different
//! upstream families (Debian source package with version and cross-build suffixes removed;
//! corpus name; directory for files no package owns), with different file names and different
//! contents. TLSH pairs need a digest on both sides; ssdeep pairs need first parts of at least
//! seven characters after run elimination on both sides (see [`super::ssdeep::comparable`]).
//! The README gives the full tables and what the closest pairs are.

/// Unrelated pairs with a TLSH digest on both sides.
pub const TLSH_PAIRS: u64 = 8730700887;
/// `TLSH_CUM[d]`: unrelated pairs at a TLSH distance of at most `d` (0 to 40).
pub const TLSH_CUM: [u32; 41] = [0, 0, 0, 1, 2, 5, 5, 7, 7, 9, 11, 15, 19, 20, 20, 23, 29, 29, 31, 33, 39, 41, 45, 54, 58, 65, 69, 75, 81, 89, 95, 102, 113, 122, 130, 144, 156, 178, 191, 207, 242];
/// Unrelated pairs with comparable ssdeep digests on both sides.
pub const SSDEEP_PAIRS: u64 = 8952387807;
/// `SSDEEP_CUM[i]`: unrelated pairs with an ssdeep score of at least `70 + i` (70 to 100).
pub const SSDEEP_CUM: [u32; 31] = [3543, 3543, 3068, 2521, 2521, 2058, 1511, 1509, 1098, 1096, 800, 488, 488, 268, 190, 173, 98, 67, 67, 51, 51, 35, 20, 20, 16, 10, 10, 8, 0, 0, 0];

/// Highest TLSH maximum the budget can choose.
pub const TLSH_CAP: u32 = 40;
/// Lowest ssdeep minimum the budget can choose.
pub const SSDEEP_FLOOR: u32 = 70;

/// Expected false TLSH matches per object against `entries` listed digests at maximum `d`
/// (`None` above the measured range).
pub fn tlsh_expected(d: u32, entries: u64) -> Option<f64> {
    TLSH_CUM.get(d as usize).map(|&c| c as f64 * entries as f64 / TLSH_PAIRS as f64)
}

/// Expected false ssdeep matches per object against `entries` listed digests at minimum `s`
/// (`None` below the measured range).
pub fn ssdeep_expected(s: u32, entries: u64) -> Option<f64> {
    s.checked_sub(SSDEEP_FLOOR).and_then(|i| SSDEEP_CUM.get(i as usize)).map(|&c| c as f64 * entries as f64 / SSDEEP_PAIRS as f64)
}

/// The largest TLSH maximum (at most [`TLSH_CAP`]) whose expected false matches stay within
/// `budget`; 0 (identical digests only) when none does.
pub fn tlsh_max_for(entries: u64, budget: f64) -> u32 {
    (0..=TLSH_CAP).rev().find(|&d| tlsh_expected(d, entries).is_some_and(|e| e <= budget)).unwrap_or(0)
}

/// The smallest ssdeep minimum (at least [`SSDEEP_FLOOR`]) whose expected false matches stay
/// within `budget`; 100 when none does.
pub fn ssdeep_min_for(entries: u64, budget: f64) -> u32 {
    (SSDEEP_FLOOR..=100).find(|&s| ssdeep_expected(s, entries).is_some_and(|e| e <= budget)).unwrap_or(100)
}
