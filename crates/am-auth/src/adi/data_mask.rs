//! Ported from apple-auth src/data_mask.hpp (MIT).
//!
//! Storage encoding only: every masked table is restored once, before use,
//! by the same xorshift stream the C++ reference uses.

use crate::adi::{LinearByteMap, MatrixCodec};

/// xorshift32 stream (`data_mask::Stream`).
pub(crate) struct Stream {
    state: u32,
}

impl Stream {
    pub(crate) const fn new(seed: u32) -> Self {
        Self { state: seed }
    }

    pub(crate) const fn next(&mut self) -> u32 {
        let mut value = self.state;
        value ^= value << 13;
        value ^= value >> 17;
        value ^= value << 5;
        self.state = value;
        value
    }

    pub(crate) const fn apply_u8(&mut self, value: &mut u8) {
        *value ^= self.next() as u8;
    }

    pub(crate) const fn apply_u16(&mut self, value: &mut u16) {
        *value ^= self.next() as u16;
    }

    pub(crate) const fn apply_u32(&mut self, value: &mut u32) {
        *value ^= self.next();
    }

    /// `std::size_t` in the reference is 64-bit; the mask is zero-extended.
    pub(crate) const fn apply_usize(&mut self, value: &mut usize) {
        *value ^= self.next() as usize;
    }

    pub(crate) const fn apply_bytes<const N: usize>(&mut self, values: &mut [u8; N]) {
        let mut index = 0;
        while index < N {
            self.apply_u8(&mut values[index]);
            index += 1;
        }
    }

    pub(crate) const fn apply_words<const N: usize>(&mut self, values: &mut [u32; N]) {
        let mut index = 0;
        while index < N {
            self.apply_u32(&mut values[index]);
            index += 1;
        }
    }
}

/// Integer mask application, mirroring the generic `Stream::apply<T>`.
pub(crate) trait Maskable: Copy {
    fn mask(self, value: u32) -> Self;
}

impl Maskable for u8 {
    fn mask(self, value: u32) -> Self {
        self ^ value as u8
    }
}

impl Maskable for u16 {
    fn mask(self, value: u32) -> Self {
        self ^ value as u16
    }
}

impl Maskable for u32 {
    fn mask(self, value: u32) -> Self {
        self ^ value
    }
}

impl Maskable for usize {
    fn mask(self, value: u32) -> Self {
        self ^ value as usize
    }
}

/// `data_mask::decode` for an array of integers.
pub(crate) fn decode<T: Maskable, const N: usize>(mut values: [T; N], seed: u32) -> [T; N] {
    let mut stream = Stream::new(seed);
    let mut index = 0;
    while index < N {
        values[index] = values[index].mask(stream.next());
        index += 1;
    }
    values
}

/// `data_mask::decode` for byte arrays (const-evaluable for tables).
pub(crate) const fn decode_bytes<const N: usize>(mut values: [u8; N], seed: u32) -> [u8; N] {
    let mut stream = Stream::new(seed);
    stream.apply_bytes(&mut values);
    values
}

/// `data_mask::decode` for word arrays (const-evaluable for tables).
pub(crate) const fn decode_words<const N: usize>(mut values: [u32; N], seed: u32) -> [u32; N] {
    let mut stream = Stream::new(seed);
    stream.apply_words(&mut values);
    values
}

/// `data_mask::decode` for 16-bit position tables.
pub(crate) const fn decode_u16s<const N: usize>(mut values: [u16; N], seed: u32) -> [u16; N] {
    let mut stream = Stream::new(seed);
    let mut index = 0;
    while index < N {
        stream.apply_u16(&mut values[index]);
        index += 1;
    }
    values
}

/// `data_mask::decode` for row-major 16-bit tables (`key_sources`).
pub(crate) const fn decode_u16_rows<const R: usize, const C: usize>(
    mut values: [[u16; C]; R],
    seed: u32,
) -> [[u16; C]; R] {
    let mut stream = Stream::new(seed);
    let mut row = 0;
    while row < R {
        let mut column = 0;
        while column < C {
            stream.apply_u16(&mut values[row][column]);
            column += 1;
        }
        row += 1;
    }
    values
}

/// `data_mask::decode` for `std::size_t` position tables.
pub(crate) const fn decode_usizes<const N: usize>(mut values: [usize; N], seed: u32) -> [usize; N] {
    let mut stream = Stream::new(seed);
    let mut index = 0;
    while index < N {
        stream.apply_usize(&mut values[index]);
        index += 1;
    }
    values
}

/// `data_mask::decode_bytes` over an array of byte maps: the reference
/// reinterprets the aggregate as its unique byte representation.
pub(crate) const fn decode_byte_maps<const N: usize>(
    mut values: [LinearByteMap; N],
    seed: u32,
) -> [LinearByteMap; N] {
    let mut stream = Stream::new(seed);
    let mut index = 0;
    while index < N {
        stream.apply_bytes(&mut values[index].basis);
        index += 1;
    }
    values
}

/// The field visitor used by `matrix_codecs` in tables.hpp: offset, basis,
/// then (source_byte as size_t, row_mask, column basis) per column.
pub(crate) const fn decode_matrix_codecs(
    mut values: [MatrixCodec; 8],
    seed: u32,
) -> [MatrixCodec; 8] {
    let mut stream = Stream::new(seed);
    let mut index = 0;
    while index < 8 {
        stream.apply_u8(&mut values[index].offset);
        stream.apply_bytes(&mut values[index].basis_offset);
        let mut column = 0;
        while column < 8 {
            stream.apply_usize(&mut values[index].columns[column].source_byte);
            stream.apply_u8(&mut values[index].columns[column].row_mask);
            stream.apply_bytes(&mut values[index].columns[column].column_map.basis);
            column += 1;
        }
        index += 1;
    }
    values
}
