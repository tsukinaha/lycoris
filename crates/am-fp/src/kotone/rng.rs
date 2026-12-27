//! Random-byte sources used by the client key engine reference (`Kotone`).
//!
//! `PyRandom` reproduces CPython's `random.Random(seed)` for integer seeds,
//! including `randbytes(n)`. The key engine derives all deterministic test
//! vectors from `random.Random(seed ^ domain_constant)`, so byte-for-byte
//! parity with CPython is part of the portable contract.

use rand::RngCore;

/// Minimal byte-source contract shared by deterministic and OS generators.
pub trait RngLike {
    fn randbytes(&mut self, n: usize) -> Vec<u8>;
}

/// `os.urandom` / CPython's default unseeded `random.Random()` source.
#[derive(Default)]
pub struct OsRng;

impl RngLike for OsRng {
    fn randbytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = vec![0u8; n];
        rand::thread_rng().fill_bytes(&mut out);
        out
    }
}

/// The reference test helper `FixedByteRng`: returns queued byte strings
/// first, then fills the remainder with one fixed byte.
pub struct FixedByteRng {
    pub fixed_byte: u8,
    pub queue: Vec<Vec<u8>>,
}

impl FixedByteRng {
    pub fn new(fixed_byte: u8) -> Self {
        Self {
            fixed_byte,
            queue: Vec::new(),
        }
    }

    pub fn push(&mut self, bytes: impl Into<Vec<u8>>) {
        self.queue.push(bytes.into());
    }
}

impl RngLike for FixedByteRng {
    fn randbytes(&mut self, n: usize) -> Vec<u8> {
        if !self.queue.is_empty() {
            let mut out: Vec<u8> = self.queue.drain(..).flatten().collect();
            if out.len() < n {
                out.resize(n, self.fixed_byte);
            }
            out.truncate(n);
            return out;
        }
        vec![self.fixed_byte; n]
    }
}

const MT_N: usize = 624;
const MT_M: usize = 397;
const MT_MATRIX_A: u32 = 0x9908_B0DF;
const MT_UPPER_MASK: u32 = 0x8000_0000;
const MT_LOWER_MASK: u32 = 0x7FFF_FFFF;

/// CPython `random.Random(seed)` for non-negative integer seeds.
#[derive(Clone, Debug)]
pub struct PyRandom {
    mt: [u32; MT_N],
    index: usize,
}

impl PyRandom {
    pub fn new(seed: u64) -> Self {
        let mut rng = Self {
            mt: [0; MT_N],
            index: MT_N,
        };
        if seed <= u32::MAX as u64 {
            rng.init_by_array(&[seed as u32]);
        } else {
            rng.init_by_array(&[seed as u32, (seed >> 32) as u32]);
        }
        rng
    }

    fn init_genrand(&mut self, seed: u32) {
        self.mt[0] = seed;
        for i in 1..MT_N {
            let prev = self.mt[i - 1];
            self.mt[i] = 1_812_433_253u32
                .wrapping_mul(prev ^ (prev >> 30))
                .wrapping_add(i as u32);
        }
        self.index = MT_N;
    }

    fn init_by_array(&mut self, key: &[u32]) {
        self.init_genrand(19_650_218);
        let mut i = 1usize;
        let mut j = 0usize;
        let mut k = MT_N.max(key.len());
        while k > 0 {
            let prev = self.mt[i - 1];
            self.mt[i] = (self.mt[i]
                ^ (prev ^ (prev >> 30)).wrapping_mul(1_664_525))
            .wrapping_add(key[j])
            .wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= MT_N {
                self.mt[0] = self.mt[MT_N - 1];
                i = 1;
            }
            if j >= key.len() {
                j = 0;
            }
            k -= 1;
        }
        k = MT_N - 1;
        while k > 0 {
            let prev = self.mt[i - 1];
            self.mt[i] = (self.mt[i]
                ^ (prev ^ (prev >> 30)).wrapping_mul(1_566_083_941))
            .wrapping_sub(i as u32);
            i += 1;
            if i >= MT_N {
                self.mt[0] = self.mt[MT_N - 1];
                i = 1;
            }
            k -= 1;
        }
        self.mt[0] = 0x8000_0000;
        self.index = MT_N;
    }

    pub fn genrand_u32(&mut self) -> u32 {
        if self.index >= MT_N {
            for kk in 0..(MT_N - MT_M) {
                let y = (self.mt[kk] & MT_UPPER_MASK) | (self.mt[kk + 1] & MT_LOWER_MASK);
                self.mt[kk] =
                    self.mt[kk + MT_M] ^ (y >> 1) ^ if y & 1 != 0 { MT_MATRIX_A } else { 0 };
            }
            for kk in (MT_N - MT_M)..(MT_N - 1) {
                let y = (self.mt[kk] & MT_UPPER_MASK) | (self.mt[kk + 1] & MT_LOWER_MASK);
                self.mt[kk] =
                    self.mt[kk + MT_M - MT_N] ^ (y >> 1) ^ if y & 1 != 0 { MT_MATRIX_A } else { 0 };
            }
            let y = (self.mt[MT_N - 1] & MT_UPPER_MASK) | (self.mt[0] & MT_LOWER_MASK);
            self.mt[MT_N - 1] = self.mt[MT_M - 1] ^ (y >> 1) ^ if y & 1 != 0 { MT_MATRIX_A } else { 0 };
            self.index = 0;
        }
        let mut y = self.mt[self.index];
        self.index += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^= y >> 18;
        y
    }

    /// CPython `Random.getrandbits(k).to_bytes(ceil(k/8), "little")`
    /// for byte-aligned `k = 8 * n`.
    pub fn randbytes(&mut self, n: usize) -> Vec<u8> {
        if n == 0 {
            return Vec::new();
        }
        let k = n * 8;
        if k <= 32 {
            let value = self.genrand_u32() >> (32 - k);
            return value.to_le_bytes()[..n].to_vec();
        }
        let words = (k - 1) / 32 + 1;
        let rem = k % 32;
        let mut out = Vec::with_capacity(n);
        for i in 0..words {
            let mut w = self.genrand_u32();
            if i + 1 == words && rem != 0 {
                // CPython keeps the most significant `rem` bits of the
                // final 32-bit word for `getrandbits(k)`.
                w >>= 32 - rem;
            }
            let bytes = w.to_le_bytes();
            let take = (n - out.len()).min(4);
            out.extend_from_slice(&bytes[..take]);
        }
        out.truncate(n);
        out
    }
}

impl RngLike for PyRandom {
    fn randbytes(&mut self, n: usize) -> Vec<u8> {
        PyRandom::randbytes(self, n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn matches_cpython_random_randbytes() {
        let mut rng = PyRandom::new(7);
        assert_eq!(hex(&rng.randbytes(1)), "52");
        assert_eq!(hex(&rng.randbytes(1)), "f2");
        assert_eq!(hex(&rng.randbytes(2)), "9e26");
        assert_eq!(hex(&rng.randbytes(3)), "271365");
        assert_eq!(hex(&rng.randbytes(4)), "50a4a3a6");
        assert_eq!(hex(&rng.randbytes(8)), "d07f5c0c332f8b12");
        assert_eq!(
            hex(&rng.randbytes(16)),
            "24083fd22b902f8911e81818f8c99d5d"
        );
        assert_eq!(
            hex(&rng.randbytes(32)),
            "5d9831957504d90e945de2e8f54ee781cc75f636d85099095aa300165a67036f"
        );

        let mut rng = PyRandom::new(123);
        assert_eq!(hex(&rng.randbytes(16)), "66b3670db37d8644aedd51167c53dac4");
        let mut rng = PyRandom::new(0x544c4c56 ^ 123);
        assert_eq!(hex(&rng.randbytes(16)), "44b080317f88b26094dbe248481e2973");
    }

    #[test]
    fn fixed_byte_rng_drains_queue_then_pads() {
        let mut rng = FixedByteRng::new(0xAA);
        rng.push(vec![1, 2, 3]);
        assert_eq!(rng.randbytes(5), vec![1, 2, 3, 0xAA, 0xAA]);
        assert_eq!(rng.randbytes(3), vec![0xAA; 3]);
    }
}
