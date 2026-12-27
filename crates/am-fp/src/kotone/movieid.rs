//! Pure-Rust port of Kotone's `KDGenMovieId` PRNG.
//!
//! The generator is an MT19937 variant (`N=624`, `M=397`,
//! `INIT_MULT=0x6C078965`, `MATRIX_A=0x9908B0DF`, standard tempering) that
//! performs a full 624-word twist **before every 32-bit word extraction**.
//! Each extracted word is split LSB→MSB into four bytes, each XORed with
//! `0x47`; zero bytes are discarded and resampling continues. Accepted bytes
//! fill the 64-bit result from byte 7 down to byte 0 (big-endian order), so a
//! valid movieId never contains a `0x00` byte.

use std::time::{SystemTime, UNIX_EPOCH};

const MT_N: usize = 624;
const MT_M: usize = 397;
const MT_MATRIX_A: u32 = 0x9908_B0DF;
const MT_UPPER_MASK: u32 = 0x8000_0000;
const MT_LOWER_MASK: u32 = 0x7FFF_FFFF;
const MT_INIT_MULT: u32 = 0x6C07_8965;
const MOVIE_ID_XOR: u8 = 0x47;
const ENTROPY_ACC_INIT: u32 = 0x811C_9DC5;
const GOLDEN_RATIO_32: u32 = 0x9E37_79B9;

/// Initialize a 624-word MT19937 state array from a 32-bit seed.
pub fn mt_init_state(seed: u32) -> [u32; MT_N] {
    let mut mt = [0u32; MT_N];
    mt[0] = seed;
    for i in 1..MT_N {
        let prev = mt[i - 1];
        mt[i] = MT_INIT_MULT
            .wrapping_mul(prev ^ (prev >> 30))
            .wrapping_add(i as u32);
    }
    mt
}

/// Perform the standard in-place 624-word MT19937 state twist.
pub fn mt_twist(state: &mut [u32; MT_N]) {
    for kk in 0..(MT_N - MT_M) {
        let y = (state[kk] & MT_UPPER_MASK) | (state[kk + 1] & MT_LOWER_MASK);
        state[kk] = state[kk + MT_M] ^ (y >> 1) ^ if y & 1 != 0 { MT_MATRIX_A } else { 0 };
    }
    for kk in (MT_N - MT_M)..(MT_N - 1) {
        let y = (state[kk] & MT_UPPER_MASK) | (state[kk + 1] & MT_LOWER_MASK);
        state[kk] = state[kk - (MT_N - MT_M)] ^ (y >> 1) ^ if y & 1 != 0 { MT_MATRIX_A } else { 0 };
    }
    let y = (state[MT_N - 1] & MT_UPPER_MASK) | (state[0] & MT_LOWER_MASK);
    state[MT_N - 1] = state[MT_M - 1] ^ (y >> 1) ^ if y & 1 != 0 { MT_MATRIX_A } else { 0 };
}

/// Apply the standard MT19937 32-bit tempering transform.
pub fn mt_temper(mut y: u32) -> u32 {
    y ^= y >> 11;
    y ^= (y << 7) & 0x9D2C_5680;
    y ^= (y << 15) & 0xEFC6_0000;
    y ^= y >> 18;
    y
}

/// Mix three 32-bit entropy words and two `(tv_sec, tv_usec)` timestamps into
/// a 32-bit MT seed, mirroring the reference arithmetic and masks.
pub fn mix_entropy_seed(arc4: &[u32; 3], gtod: &[(i64, i64); 2]) -> u32 {
    let mut words = [0u32; 9];
    words[0] = arc4[0];
    words[1] = arc4[1];
    words[2] = arc4[2];
    for (i, &(sec, usec)) in gtod.iter().enumerate() {
        let base = 3 + i * 3;
        words[base] = (sec & 0xFFFF_FFFF) as u32;
        words[base + 1] = ((sec >> 32) & 0xFFFF_FFFF) as u32;
        words[base + 2] = (usec & 0xFFFF_FFFF) as u32;
    }

    let mut acc = ENTROPY_ACC_INIT;
    for (idx, &w) in words.iter().enumerate() {
        let mixed = w.wrapping_add((idx as u32).wrapping_mul(GOLDEN_RATIO_32));
        acc ^= mixed;
        acc = acc.wrapping_mul(MT_INIT_MULT).wrapping_add(1);
    }
    acc
}

/// Collect three 32-bit OS random words (little-endian unpack) and two
/// `(tv_sec, tv_usec)` timestamp pairs, analogous to `collect_system_entropy`.
fn collect_system_entropy() -> ([u32; 3], [(i64, i64); 2]) {
    use rand::RngCore;

    let mut raw = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut raw);
    let arc4 = [
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
    ];
    let gtod = [current_time_pair(), current_time_pair()];
    (arc4, gtod)
}

fn current_time_pair() -> (i64, i64) {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    (
        (ns / 1_000_000_000) as i64,
        ((ns % 1_000_000_000) / 1000) as i64,
    )
}

/// Return `true` iff the 8 big-endian bytes of `movie_id` contain no `0x00`.
pub fn is_valid_movie_id(movie_id: u64) -> bool {
    movie_id.to_be_bytes().iter().all(|&byte| byte != 0)
}

/// Step-level telemetry for one generated movieId.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovieIdTrace {
    /// Generated 64-bit movieId.
    pub movie_id: u64,
    /// Lowercase hex representation formatted as `0x{movie_id:016x}`.
    pub movie_id_hex: String,
    /// Number of full MT twists performed while generating this value.
    pub twists: u64,
    /// Number of 32-bit tempered words extracted.
    pub words_extracted: u64,
    /// Number of candidate bytes discarded because `byte ^ 0x47 == 0`.
    pub rejected_zero_bytes: u64,
    /// Generator MT index after generating this value.
    pub mti_after: usize,
    /// Seed used to initialise the MT state (from explicit seed or entropy).
    pub initial_seed: Option<u32>,
}

/// Stateful per-word-twist MT19937 movieId generator.
#[derive(Clone)]
pub struct MovieIdGenerator {
    mt: [u32; MT_N],
    mti: usize,
    initial_seed: Option<u32>,
}

impl MovieIdGenerator {
    /// Create a generator from an explicit seed, or mix the supplied entropy
    /// inputs. When `seed` is `None` and either entropy input is missing, the
    /// missing values are collected from OS randomness and system time.
    pub fn new(
        seed: Option<u32>,
        arc4_words: Option<[u32; 3]>,
        gtod_pairs: Option<[(i64, i64); 2]>,
    ) -> Self {
        let initial_seed = match seed {
            Some(seed) => seed,
            None => {
                let (arc4, gtod) = match (arc4_words, gtod_pairs) {
                    (Some(arc4), Some(gtod)) => (arc4, gtod),
                    (arc4, gtod) => {
                        let (system_arc4, system_gtod) = collect_system_entropy();
                        (arc4.unwrap_or(system_arc4), gtod.unwrap_or(system_gtod))
                    }
                };
                mix_entropy_seed(&arc4, &gtod)
            }
        };
        Self {
            mt: mt_init_state(initial_seed),
            mti: 0,
            initial_seed: Some(initial_seed),
        }
    }

    /// Generate the next movieId without allocating telemetry strings.
    pub fn generate_movie_id(&mut self) -> u64 {
        self.next_internal().0
    }

    /// Generate the next movieId and return its step-level trace.
    pub fn with_trace(&mut self) -> (u64, MovieIdTrace) {
        let (movie_id, twists, words_extracted, rejected_zero_bytes) = self.next_internal();
        let movie_id_hex = format!("0x{movie_id:016x}");
        let trace = MovieIdTrace {
            movie_id,
            movie_id_hex,
            twists,
            words_extracted,
            rejected_zero_bytes,
            mti_after: self.mti,
            initial_seed: self.initial_seed,
        };
        (movie_id, trace)
    }

    fn next_internal(&mut self) -> (u64, u64, u64, u64) {
        let mut out = [0u8; 8];
        let mut pos: i32 = 7;
        let mut twists = 0u64;
        let mut words = 0u64;
        let mut rejected = 0u64;

        while pos >= 0 {
            mt_twist(&mut self.mt);
            twists += 1;
            if self.mti >= MT_N {
                self.mti = 0;
            }
            let w = mt_temper(self.mt[self.mti]);
            self.mti += 1;
            words += 1;

            for shift in [0u32, 8, 16, 24] {
                let byte = (((w >> shift) & 0xFF) as u8) ^ MOVIE_ID_XOR;
                if byte == 0 {
                    rejected += 1;
                    continue;
                }
                out[pos as usize] = byte;
                pos -= 1;
                if pos < 0 {
                    break;
                }
            }
        }

        (u64::from_be_bytes(out), twists, words, rejected)
    }
}

/// One-shot movieId generation with optional deterministic seed or entropy
/// injection.
pub fn generate_movie_id(
    seed: Option<u32>,
    arc4_words: Option<[u32; 3]>,
    gtod_pairs: Option<[(i64, i64); 2]>,
) -> u64 {
    MovieIdGenerator::new(seed, arc4_words, gtod_pairs).generate_movie_id()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_init_matches_standard_mt() {
        let state = mt_init_state(5489);
        assert_eq!(state.len(), MT_N);
        assert_eq!(state[0], 5489);
        let expected_1 = (1_812_433_253u32)
            .wrapping_mul(5489u32)
            .wrapping_add(1);
        assert_eq!(state[1], expected_1);
        assert_eq!(state[1], 1_301_868_182);
        assert_eq!(
            &state[..5],
            &[
                5489,
                1_301_868_182,
                2_938_499_221,
                2_950_281_878,
                1_875_628_136
            ]
        );
    }

    #[test]
    fn mt_twist_snapshot_matches_python() {
        let mut state = mt_init_state(5489);
        mt_twist(&mut state);
        assert_eq!(
            &state[..5],
            &[
                2_601_187_879,
                3_919_438_689,
                2_270_374_771,
                3_254_473_187,
                705_526_435
            ]
        );
        assert_eq!(state[MT_N - 1], 3_518_038_711);
    }

    #[test]
    fn mt_temper_matches_python() {
        assert_eq!(mt_temper(0), 0);
        assert_eq!(mt_temper(0x1234_5678), 0x2B7E_4A2D);
    }

    #[test]
    fn mix_entropy_seed_matches_python() {
        assert_eq!(
            mix_entropy_seed(&[1, 2, 3], &[(4, 5), (6, 7)]),
            1_032_514_126
        );
        assert_eq!(
            mix_entropy_seed(
                &[0xFFFF_FFFF, 0xDEAD_BEEF, 0x1234_5678],
                &[(0x1_0000_0002, 0xFFFF_FFFF), (0, 0x8000_0000)]
            ),
            2_872_008_426
        );
        assert_eq!(
            mix_entropy_seed(&[0, 0, 0], &[(-1, -2), (1i64 << 40, -(1i64 << 40))]),
            3_142_902_364
        );
    }

    #[test]
    fn deterministic_known_movie_ids() {
        let vectors = [
            (
                0u32,
                535_797_268_074_745_323u64,
                13_362_763_671_555_457_808u64,
            ),
            (1, 8_123_610_859_357_778_786, 7_100_240_490_275_391_888),
            (2, 8_953_805_647_931_644_911, 11_343_332_960_590_336_485),
            (7, 6_682_746_578_858_391_528, 4_888_841_495_089_852_856),
            (
                12_345,
                10_822_399_792_928_003_749,
                7_449_955_827_287_478_952,
            ),
            (5489, 7_146_965_796_593_794_075, 3_369_690_834_470_019_540),
            (
                0xFFFF_FFFF,
                6_951_029_297_414_483_684,
                3_947_607_894_857_202_635,
            ),
        ];

        for (seed, expected_first, expected_second) in vectors {
            assert_eq!(
                generate_movie_id(Some(seed), None, None),
                expected_first,
                "first movieId mismatch for seed {seed}"
            );
            let mut gen = MovieIdGenerator::new(Some(seed), None, None);
            assert_eq!(gen.generate_movie_id(), expected_first);
            assert_eq!(gen.generate_movie_id(), expected_second);
            assert!(is_valid_movie_id(expected_first));
            assert!(is_valid_movie_id(expected_second));
        }
    }

    #[test]
    fn trace_consistency_and_format() {
        let mut gen = MovieIdGenerator::new(Some(7), None, None);
        let (movie_id, trace) = gen.with_trace();
        assert_eq!(movie_id, 6_682_746_578_858_391_528);
        assert_eq!(trace.movie_id, movie_id);
        assert_eq!(trace.movie_id_hex, "0x5cbde29b54cfb7e8");
        assert_eq!(trace.twists, 2);
        assert_eq!(trace.words_extracted, trace.twists);
        assert_eq!(trace.rejected_zero_bytes, 0);
        assert_eq!(trace.mti_after, 2);
        assert_eq!(trace.initial_seed, Some(7));
        assert!(trace.mti_after < MT_N);
        assert!(is_valid_movie_id(movie_id));
    }

    #[test]
    fn zero_byte_rejection_is_counted() {
        let mut gen = MovieIdGenerator::new(Some(6), None, None);
        let (movie_id, trace) = gen.with_trace();
        assert_eq!(movie_id, 11_718_797_301_854_321_869);
        assert_eq!(trace.movie_id_hex, "0xa2a1880ea3d53ccd");
        assert_eq!(trace.twists, 3);
        assert_eq!(trace.words_extracted, 3);
        assert_eq!(trace.rejected_zero_bytes, 1);
        assert_eq!(trace.mti_after, 3);
        assert_eq!(trace.initial_seed, Some(6));
        assert!(is_valid_movie_id(movie_id));
        assert!(movie_id.to_be_bytes().iter().all(|&byte| byte != 0));
    }

    #[test]
    fn entropy_injection_is_deterministic() {
        let mut gen = MovieIdGenerator::new(None, Some([1, 2, 3]), Some([(4, 5), (6, 7)]));
        let (movie_id, trace) = gen.with_trace();
        assert_eq!(movie_id, 4_026_705_651_340_895_782);
        assert_eq!(trace.movie_id_hex, "0x37e1bb749b3b6626");
        assert_eq!(trace.twists, 2);
        assert_eq!(trace.words_extracted, 2);
        assert_eq!(trace.rejected_zero_bytes, 0);
        assert_eq!(trace.mti_after, 2);
        assert_eq!(trace.initial_seed, Some(1_032_514_126));
        assert!(is_valid_movie_id(movie_id));

        let mut seeded = MovieIdGenerator::new(Some(7), Some([1, 2, 3]), Some([(4, 5), (6, 7)]));
        assert_eq!(seeded.generate_movie_id(), 6_682_746_578_858_391_528);
    }

    #[test]
    fn system_entropy_produces_valid_trace() {
        let mut gen = MovieIdGenerator::new(None, None, None);
        let (movie_id, trace) = gen.with_trace();
        assert!(is_valid_movie_id(movie_id));
        assert_eq!(trace.movie_id, movie_id);
        assert_eq!(trace.movie_id_hex, format!("0x{movie_id:016x}"));
        assert!(trace.initial_seed.is_some());
        assert_eq!(trace.twists, trace.words_extracted);
        assert!(trace.twists >= 2);
        assert!(trace.mti_after < MT_N);
        assert!(is_valid_movie_id(generate_movie_id(None, None, None)));
    }

    #[test]
    fn movie_id_validity_edge_cases() {
        assert!(!is_valid_movie_id(0));
        assert!(!is_valid_movie_id(0x0001_0203_0405_0607));
        assert!(!is_valid_movie_id(0x0100_0000_0000_0000));
        assert!(!is_valid_movie_id(0x0102_0304_0506_0700));
        assert!(is_valid_movie_id(0x0102_0304_0506_0708));
        assert!(is_valid_movie_id(u64::MAX));
        assert!(is_valid_movie_id(0x0102_0304_0506_07FF));
    }

    #[test]
    fn distinct_seeds_differ() {
        assert_ne!(
            generate_movie_id(Some(1), None, None),
            generate_movie_id(Some(2), None, None)
        );
    }
}
