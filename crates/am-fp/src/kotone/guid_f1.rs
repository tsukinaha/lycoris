//! Pure-Rust port of the device key engine's GUID segment F1 digest.
//!
//! Ported line-for-line from the reference `kotone/_guid_f1.py`. Stage 1 maps
//! the ASCII android_id to an intermediate buffer of length
//! `N = 80 + (5 - sum(aid[i % len] for i in 0..371)) % 121`, and stage 2 maps
//! that buffer to a 20-byte digest whose first 18 bytes are F1.

#![allow(clippy::type_complexity)]

const K1_INIT: [u8; 64] = [
    0x9e, 0xfa, 0xd4, 0xbd, 0xc5, 0x0e, 0x2b, 0xf2, 0x73, 0x0d, 0x90, 0x99, 0x7a, 0x60, 0xaa, 0x38,
    0x7d, 0xb9, 0x58, 0xb4, 0x80, 0x71, 0x7c, 0x5e, 0x2d, 0xa8, 0x08, 0x7d, 0x79, 0xf0, 0x3e, 0x8f,
    0xee, 0x7b, 0xf2, 0x09, 0x56, 0xd4, 0xbd, 0xb8, 0x4d, 0xa5, 0x58, 0x4b, 0xbf, 0x38, 0x29, 0xae,
    0xfb, 0xb8, 0xcc, 0xd3, 0x9b, 0x5d, 0xfe, 0x87, 0xf3, 0xb6, 0x50, 0xa7, 0x3c, 0x7d, 0xd5, 0x5e,
];
const TBL1: [u8; 64] = [
    0xaa, 0x55, 0xa0, 0x33, 0xff, 0x98, 0xe7, 0xf1, 0x9a, 0xe0, 0x43, 0x81, 0x62, 0x3b, 0x1c, 0x90,
    0xb2, 0xe9, 0x11, 0xa8, 0xbc, 0x70, 0x5b, 0xe1, 0xae, 0xaf, 0x04, 0x25, 0xd6, 0x2a, 0x7d, 0x3d,
    0x67, 0x42, 0xdf, 0x1c, 0xd8, 0xf8, 0xd1, 0x1e, 0xc9, 0xd1, 0x23, 0xc7, 0xed, 0x0e, 0x18, 0x06,
    0xb6, 0x1d, 0x8b, 0x09, 0x14, 0xa1, 0xe3, 0x28, 0x91, 0x1a, 0x9c, 0xe8, 0x90, 0xe3, 0x71, 0x46,
];
const K2_INIT: [u8; 64] = [
    0xb7, 0x69, 0x22, 0x26, 0x93, 0x2f, 0xcb, 0x35, 0xbe, 0x34, 0xd7, 0x2f, 0x2b, 0x54, 0x27, 0x0e,
    0xd1, 0xf2, 0x07, 0xe6, 0x7b, 0x4e, 0xa1, 0x3a, 0xd1, 0x09, 0x79, 0xbc, 0xff, 0x90, 0x58, 0x25,
    0x63, 0x3f, 0xc6, 0xc1, 0x21, 0xe4, 0xd5, 0x9e, 0x81, 0xbb, 0xe5, 0x99, 0x96, 0x53, 0xb2, 0xf9,
    0x95, 0xf8, 0x9c, 0x45, 0xad, 0x5d, 0x2e, 0x99, 0xe5, 0x44, 0x75, 0xd0, 0xee, 0x9a, 0xb1, 0x66,
];
const TBL2: [u8; 64] = [
    0x5c, 0xa3, 0x85, 0xc6, 0x50, 0x29, 0xe7, 0x91, 0x5d, 0x93, 0x3b, 0xce, 0x7d, 0x2a, 0x85, 0x90,
    0xa4, 0xb8, 0x62, 0xa7, 0x3a, 0x54, 0x7d, 0x07, 0x70, 0xe5, 0x41, 0x3f, 0xe4, 0xdf, 0x19, 0xad,
    0xc9, 0xb7, 0xb8, 0x39, 0x74, 0xed, 0xdb, 0xef, 0x28, 0xcb, 0xbb, 0x62, 0xaa, 0xe9, 0x65, 0xe7,
    0x8c, 0x88, 0xb1, 0x7e, 0x8c, 0x7b, 0xde, 0x94, 0xfa, 0x15, 0x56, 0x7f, 0x28, 0x30, 0xe9, 0xf0,
];
const S1_INIT: [u8; 64] = [
    0x2a, 0x17, 0x80, 0x0c, 0x06, 0x9b, 0x21, 0x4f, 0x78, 0x17, 0x4e, 0x11, 0x97, 0x99, 0xab, 0x8b,
    0xd0, 0xda, 0x71, 0x80, 0xd2, 0xcf, 0xf7, 0x61, 0xe7, 0xac, 0x6c, 0x3e, 0x6c, 0xfc, 0x96, 0xdd,
    0x0f, 0x96, 0x54, 0xb6, 0x7f, 0x6d, 0x66, 0xd2, 0x67, 0x00, 0x2d, 0x1f, 0x98, 0xda, 0xc2, 0xfd,
    0x60, 0x8e, 0x38, 0xb6, 0x98, 0x65, 0xb9, 0xd2, 0xd4, 0x19, 0x35, 0x08, 0x56, 0xfc, 0x8f, 0x04,
];
const S2_INIT: [u8; 64] = [
    0x13, 0x11, 0x09, 0xfc, 0xd6, 0xee, 0x6e, 0x5a, 0xe5, 0xf8, 0x76, 0xc7, 0xce, 0x37, 0xb6, 0x03,
    0x1a, 0xe5, 0x05, 0x5d, 0xdf, 0xa3, 0x1c, 0xcc, 0xa2, 0xb4, 0x0e, 0x1a, 0xec, 0x33, 0xd6, 0x6a,
    0x40, 0x5e, 0xd5, 0x3f, 0xe9, 0xe8, 0x0d, 0xd0, 0xcd, 0x66, 0x40, 0x8e, 0x91, 0xc7, 0xba, 0x32,
    0x74, 0x7a, 0x0f, 0x44, 0xe9, 0xaf, 0xef, 0xf9, 0xa1, 0x0b, 0x5f, 0xe3, 0xe4, 0xfd, 0x0d, 0xc1,
];

const fn xor_const<const N: usize>(mut src: [u8; N], mask: u8) -> [u8; N] {
    let mut i = 0;
    while i < N {
        src[i] ^= mask;
        i += 1;
    }
    src
}

const K1_PLAIN: [u8; 64] = xor_const(K1_INIT, 0x54);
const T1_PLAIN: [u8; 64] = xor_const(TBL1, 0x54);
const S1_PLAIN: [u8; 64] = xor_const(S1_INIT, 0x54);
const K2_PLAIN: [u8; 64] = xor_const(K2_INIT, 0x47);
const T2_PLAIN: [u8; 64] = xor_const(TBL2, 0x47);
const S2_PLAIN: [u8; 64] = xor_const(S2_INIT, 0x47);

#[inline]
fn rol8(x: i32, r: i32) -> i32 {
    let r = r & 7;
    ((x << r) | (x >> ((8 - r) & 7))) & 0xFF
}

#[inline]
fn ror8(x: i32, r: i32) -> i32 {
    let r = r & 7;
    ((x >> r) | (x << ((8 - r) & 7))) & 0xFF
}

#[inline]
fn rol8_nz(x: i32, r: i32) -> i32 {
    let r = r & 7;
    if r != 0 {
        rol8(x, r)
    } else {
        0
    }
}

#[inline]
fn ror8_nz(x: i32, r: i32) -> i32 {
    let r = r & 7;
    if r != 0 {
        ror8(x, r)
    } else {
        0
    }
}

#[inline]
fn maj(a: i32, b: i32, c: i32) -> i32 {
    (a & b) | (c & (a | b))
}

#[inline]
fn mux(sel: i32, a: i32, b: i32) -> i32 {
    (sel & a) | ((!sel) & b)
}

fn calc_n(aid_bytes: &[u8]) -> usize {
    let mut total = 0i32;
    for i in 0..371 {
        total += aid_bytes[i % aid_bytes.len()] as i32;
    }
    let rem = (5 - total).rem_euclid(121);
    (80 + rem) as usize
}

fn mix_1312(inp: &[u8], xor_mask: u8) -> Vec<u8> {
    let n = inp.len();
    let mut b = vec![0u8; 328];
    for i in 0..328 {
        b[i] = inp[i % n];
    }
    for i in 0..1312 {
        let idx = i % 328;
        let a = rol8(b[(idx + 315) % 328] as i32, 3);
        let c = rol8(b[(idx + 271) % 328] as i32, 5);
        let d = ror8(b[(idx + 173) % 328] as i32, 1);
        b[idx] = (((a ^ b[idx] as i32) + c - d) & 0xFF) as u8;
    }
    if xor_mask != 0 {
        for v in &mut b {
            *v ^= xor_mask;
        }
    }
    b
}

fn absorb_xor(out: &mut [u8], s: &[u8], k: &[u8], b: &[u8], mask: u8) {
    let n = out.len();
    for arr in [s, k, b] {
        for (i, &v) in arr.iter().enumerate() {
            out[i % n] ^= if mask != 0 { v ^ mask } else { v };
        }
    }
}

fn diffuse_256_stage1(m_in: &[u8]) -> Vec<u8> {
    let n = m_in.len();
    let mut m = m_in.to_vec();
    for i in 0..256 {
        let j = i % n;
        let a = rol8(m[(i + n - (7 % n)) % n] as i32, 1);
        let b = rol8(m[(i + n - (37 % n)) % n] as i32, 6);
        let c = rol8(m[(i + n - (177 % n)) % n] as i32, 5);
        m[j] ^= (a ^ b ^ c) as u8;
    }
    m
}

fn diffuse_256_stage2(out: &mut [u8]) -> Vec<u8> {
    for i in 0..256 {
        let j = i % 20;
        let c = 20 + i as u32;
        let a = rol8(out[((c.wrapping_sub(7)) % 20) as usize] as i32, 1);
        let b = rol8(out[((c.wrapping_sub(37)) % 20) as usize] as i32, 6);
        let d = rol8(out[((c.wrapping_sub(177)) % 20) as usize] as i32, 5);
        out[j] ^= (a ^ b ^ d) as u8;
    }
    out.to_vec()
}

fn stage1_core(
    b328: &[u8],
    n_out: usize,
    k64: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>), String> {
    if b328.len() != 328 || k64.len() != 64 || !(80..=200).contains(&n_out) {
        return Err("expected b328(328B), k64(64B), n_out in [80, 200]".to_string());
    }
    let mut bb = b328.to_vec();
    let mut kk = k64.to_vec();
    let mut ss = S1_PLAIN.to_vec();
    let mut mm = vec![0x35u8; n_out];

    let lk_0 = ss[(b328[63] & 0x3F) as usize] as i32;
    bb[69] = 0xB4;
    let lk_1 = kk[(b328[114] & 0x3F) as usize] as i32;
    ss[58] = (((b328[92] as i32 >> 1) ^ ((lk_1 * 3) & 0xFF) ^ 0x61) & 0xFF) as u8;
    let lk_2 = ss[(b328[247] & 0x3F) as usize] as i32;
    kk[30] = ((k64[30] as i32) ^ ((lk_2 * lk_2 * lk_2 * k64[40] as i32) & 0xFF)) as u8;
    let lk_3 = T1_PLAIN[(b328[17] & 0x3F) as usize] as i32;
    let t_18 = (((k64[34] as i32) & 0xCF).pow(2)) & 0xFF;
    let sc_0 = (0x36 - t_18) & 0xFF;
    let lk_4 = T1_PLAIN[(b328[235] & 0x3F) as usize] as i32;
    kk[4] = (((k64[4] as i32) + mux((t_18 + 0xC9) & 0xFF, k64[20] as i32 / 3, 0xAC)) & 0xFF) as u8;
    let t_25 = ((lk_4 / 5)
        + (((((k64[3] as i32) ^ 0x0C) & ((k64[6] as i32) ^ 0x60)) ^ 0x0C)
            ^ ((((k64[3] as i32) ^ (k64[6] as i32)) & lk_3) & 3)))
        & 0xFF;
    let lk_5 = ss[(t_25 & 0x3F) as usize] as i32;
    let lk_6 = ss[(b328[78] & 0x3F) as usize] as i32;
    let v_15 = (0xB7
        - maj(
            ((k64[3] as i32) & 0xB3) | 4,
            k64[42] as i32,
            rol8(b328[106] as i32, 6),
        ))
        & 0xFF;
    let lk_7 = T1_PLAIN[(v_15 & 0x3F) as usize] as i32;
    let lk_8 = kk[(b328[147] & 0x3F) as usize] as i32;
    let lk_9 = T1_PLAIN[(b328[138] & 0x3F) as usize] as i32;
    kk[21] = (((lk_8 & 0x42) ^ ((lk_9 * 0x67) & 0xB1)) & 0xFF) as u8;
    let lk_10 = ss[(b328[92] & 0x3F) as usize] as i32;
    let lk_11 = T1_PLAIN[(b328[208] & 0x3F) as usize] as i32;
    ss[60] = (rol8_nz(ror8_nz(0xCE, lk_10), lk_11) ^ 2) as u8;
    let lk_12 = kk[(b328[43] & 0x3F) as usize] as i32;
    let lk_13 = ss[(b328[59] & 0x3F) as usize] as i32;
    let lk_14 = T1_PLAIN[(b328[176] & 0x3F) as usize] as i32;
    ss[26] = ((((mux(0x8E, lk_13, lk_14) ^ 0xD4)
        & (((k64[43] as i32) & (lk_12 ^ 0x42)) ^ 0x96))
        ^ 0x2B)
        + 0x39)
        as u8;
    bb[105] = (((b328[105] as i32) + 0xC0 - ((b328[44] & 0x0B) as i32)) & 0xFF) as u8;
    bb[109] = (((b328[109] as i32) - (b328[160] as i32)) & 0xFF) as u8;
    ss[48] = 0x00;
    let lk_15 = kk[(b328[247] & 0x3F) as usize] as i32;
    let v119 = (b328[223] as i32) | lk_15;
    bb[119] = (((b328[119] as i32) + v119 * v119 * v119) & 0xFF) as u8;
    let lk_16 = kk[(b328[219] & 0x3F) as usize] as i32;
    ss[21] = ((T1_PLAIN[(lk_16 & 0x17) as usize] as i32 ^ 0x9B) & 0xFF) as u8;
    let lk_18 = kk[(v_15 & 0x3F) as usize] as i32;
    ss[25] = ((((b328[176] as i32) & 0xF4) - lk_18 + 2) & 0xFF) as u8;
    bb[248] = 0x49;
    let lk_19 = T1_PLAIN[(sc_0 & 0x3F) as usize] as i32;
    bb[149] = (((b328[149] as i32) + lk_19 + 1) & 0xFF) as u8;
    let lk_20 = T1_PLAIN[(b328[158] & 0x3F) as usize] as i32;
    ss[18] = maj(lk_20, (kk[21] as i32) >> 1, v_15) as u8;
    let lk_21 = kk[(b328[120] & 0x3F) as usize] as i32;
    bb[108] = (((b328[108] as i32)
        ^ rol8(maj(k64[43] as i32, lk_21, 0x26), 1))
        & 0xFF) as u8;
    let lk_22 = ss[(b328[168] & 0x3F) as usize] as i32;
    let lk_23 = ss[(v_15 & 0x3F) as usize] as i32;
    let sc_4 = (0xBC
        - maj(
            (k64[32] as i32) ^ 0x8D,
            maj(k64[54] as i32, lk_0, 0xB8),
            0x72,
        ))
        & 0xFF;
    let lk_24 = kk[(b328[184] & 0x3F) as usize] as i32;
    bb[180] = (((b328[180] as i32) - mux(v_15, 0xC2, lk_23 >> 1)) & 0xFF) as u8;
    kk[45] = ((k64[45] as i32) ^ (T1_PLAIN[(b328[32] & 0x3F) as usize] as i32)) as u8;
    bb[222] = T1_PLAIN[(b328[187] & 0x2B) as usize];
    ss[63] = 0xD6;
    let lk_27 = T1_PLAIN[(b328[63] & 0x3F) as usize] as i32;
    let c_9 = (0x62 - ((sc_4 * sc_4 * sc_4) >> 1)) & 0xFF;
    kk[10] = (((k64[10] as i32) + (mux(0xC4, lk_19, lk_27) ^ (c_9 ^ 0xFF)) + 1) & 0xFF) as u8;
    bb[177] = ss[(b328[130] & 0x3F) as usize];
    let u_29 = maj(k64[17] as i32, (lk_5 & 0x8E) | 0x11, (lk_7 * lk_6) & 0xFF) ^ 0x75;
    let lk_29 = T1_PLAIN[(u_29 & 0x3F) as usize] as i32;
    kk[36] = ((lk_29 ^ 0xFF) & 0xFF) as u8;
    let lk_30 = T1_PLAIN[(b328[73] & 0x3F) as usize] as i32;
    let lk_31 = kk[(b328[147] & 0x3F) as usize] as i32;
    ss[53] = ((((lk_31 / 5) & 0x0C) + (lk_30 & 0x33) + 0x31) & 0xFF) as u8;
    let lk_32 = kk[(b328[241] & 0x3F) as usize] as i32;
    let lk_33 = T1_PLAIN[(maj(lk_32, sc_4, 3) & 0x3F) as usize] as i32;
    kk[0] = ((k64[0] as i32) ^ ((k64[56] as i32) & 0xC8) ^ (lk_7 & 0x37)) as u8;
    kk[62] = lk_29 as u8;
    kk[20] = (bb[109] as i32 ^ k64[20] as i32) as u8;
    let lk_34 = kk[(b328[94] & 0x3F) as usize] as i32;
    let r34 = rol8(lk_34, 6);
    bb[238] = ((r34 * r34 * r34) & 0xFF) as u8;
    let lk_35 = kk[(b328[192] & 0x3F) as usize] as i32;
    let lk_36 = ss[(sc_0 & 0x3F) as usize] as i32;
    ss[21] = (((ss[21] as i32) + maj(bb[149] as i32, k64[57] as i32, lk_36)) & 0xFF) as u8;
    bb[234] = ((b328[234] as i32) ^ (ss[(b328[46] & 0x3F) as usize] as i32)) as u8;
    kk[27] = (((k64[27] as i32)
        + maj((lk_35 << 1) & 0xFF, k64[55] as i32, 0x42))
        & 0xFF) as u8;
    let lk_39 = ss[(b328[221] & 0x3F) as usize] as i32;
    let lk_40 = kk[(b328[224] & 0x3F) as usize] as i32;
    let lk_41 = T1_PLAIN[(b328[104] & 0x3F) as usize] as i32;
    let sc_12 = lk_24 ^ 0x0D;
    let t_24 = mux(k64[63] as i32, ((b328[41] as i32) + lk_41) & 0xFF, sc_12);
    let lk_42 = T1_PLAIN[(b328[113] & 0x3F) as usize] as i32;
    ss[31] = ((0x89 - ror8(lk_42 ^ sc_0, 4 + ((b328[103] & 3) as i32))) & 0xFF) as u8;
    let lk_43 = T1_PLAIN[(b328[12] & 0x3F) as usize] as i32;
    let lk_44 = kk[(b328[33] & 0x3F) as usize] as i32;
    let lk_45 = T1_PLAIN[(b328[162] & 0x3F) as usize] as i32;
    let lk_46 = kk[((lk_24 & 0x3F) ^ 0x0D) as usize] as i32;
    let sc_15 = (lk_43 + 0x8C) & 0xFF;
    kk[31] = (((k64[31] as i32) + (maj(sc_15, t_25, 0x70) ^ 0x50) + 1) & 0xFF) as u8;
    bb[115] = (((k64[60] as i32) & 0xC8) | 0x17) as u8;
    let lk_47 = kk[(b328[171] & 0x3F) as usize] as i32;
    let k31 = kk[31] as i32;
    kk[26] = ((4 * k31 * k31) & 0xFF) as u8;
    let lk_48 = kk[((lk_24 & 0x3F) ^ 0x0D) as usize] as i32;
    let lk_49 = kk[(b328[23] & 0x3F) as usize] as i32;
    let t_26 = ((lk_45 * (k64[31] as i32)) & 0x33)
        | (((k64[7] as i32) | lk_44) & 0xC8)
        | ((!(k64[7] as i32) & lk_44) & 4);
    bb[200] = (((b328[200] as i32)
        ^ mux(
            k64[17] as i32,
            (lk_48 * 0x79) & 0xFF,
            (lk_49 * lk_49) & 0xFF,
        ))
        & 0xFF) as u8;
    kk[5] = (((b328[81] as i32) + (k64[5] as i32)) & 0xFF) as u8;

    mm[0] = 0xB8;
    mm[1] = ((sc_15 + 0x35) & 0xFF) as u8;
    mm[2] = 0x6C;
    mm[3] = 0x49;
    mm[4] = ((sc_12 + 0x35) & 0xFF) as u8;
    mm[5] = ((sc_0 + 0x35) & 0xFF) as u8;
    mm[6] = ((lk_46 + 0x35) & 0xFF) as u8;
    mm[7] = ((t_25 + 0x35) & 0xFF) as u8;
    mm[8] = ((maj(bb[238] as i32, k64[16] as i32, 0x18) * (lk_47 & 0xB3) + 0x35) & 0xFF) as u8;
    mm[9] = ((c_9 + 0x35) & 0xFF) as u8;
    mm[10] = 0xA1;
    mm[11] = 0xED;
    mm[12] = (((lk_33 ^ 0x78) + 0x35) & 0xFF) as u8;
    mm[13] = 0xDD;
    mm[14] = 0xBA;
    mm[15] = ((((k64[55] as i32) / 15) + 0x35) & 0xFF) as u8;
    mm[16] = 0x57;
    mm[17] = 0x19;
    let nlk22 = !lk_22;
    mm[18] = ((nlk22 * nlk22 * nlk22 + 0xEE) & 0xFF) as u8;
    mm[19] = ((((bb[105] as i32) ^ sc_4)
        - mux(
            0x39,
            b328[58] as i32,
            maj(k64[57] as i32, lk_39, lk_40),
        )
        + 0x4B)
        & 0xFF) as u8;
    mm[20] = ((t_26 + 0x35) & 0xFF) as u8;
    mm[21] = ((sc_4 + 0x35) & 0xFF) as u8;
    mm[22] = 0x54;
    mm[23] = 0x98;
    mm[24] = 0xA6;
    mm[25] = ((v_15 + 0x35) & 0xFF) as u8;
    mm[26] = 0x33;
    mm[27] = 0x4D;
    mm[28] = 0x05;
    mm[29] = (((((b328[171] as i32) >> 1) ^ 0x57)
        + ((b328[171] as i32) & 0xAE)
        + 0xF3)
        & 0xFF) as u8;
    mm[30] = ((0xBB - t_24) & 0xFF) as u8;
    mm[31] = ((u_29 + 0x35) & 0xFF) as u8;

    Ok((bb, kk, ss, mm))
}

fn stage2_core(
    b328: &[u8],
    k64: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, [u8; 20]), String> {
    if b328.len() != 328 || k64.len() != 64 {
        return Err("expected b328(328B), k64(64B)".to_string());
    }
    let mut bb = b328.to_vec();
    let mut kk = k64.to_vec();
    let mut ss = S2_PLAIN.to_vec();

    let lk_0 = T2_PLAIN[(b328[250] & 0x3F) as usize] as i32;
    let lk_1 = T2_PLAIN[(lk_0 & 0x3F) as usize] as i32;
    bb[233] = (((b328[233] as i32)
        + mux(
            k64[49] as i32,
            lk_1,
            maj(b328[249] as i32, (k64[0] as i32) ^ 0x51, 0x51),
        ))
        & 0xFF) as u8;
    let lk_2 = T2_PLAIN[(b328[168] & 0x3F) as usize] as i32;
    let lk_3 = T2_PLAIN[(b328[38] & 0x3F) as usize] as i32;
    bb[103] = (((b328[103] as i32)
        ^ (((lk_2 & 0xBE) + ((lk_2 >> 1) ^ 0x5F) - lk_3 + 0xA0) & 0xFF))
        & 0xFF) as u8;
    kk[58] = (((k64[58] as i32) + 0x99) & 0xFF) as u8;
    let lk_4 = kk[(b328[46] & 0x3F) as usize] as i32;
    let lk_5 = ss[(b328[153] & 0x3F) as usize] as i32;
    let lk_6 = T2_PLAIN[(b328[151] & 0x3F) as usize] as i32;
    bb[154] = (((b328[154] as i32) ^ (T2_PLAIN[(!b328[251] & 0x3F) as usize] as i32)) & 0xFF) as u8;
    let lk_8 = ss[(b328[114] & 0x3F) as usize] as i32;
    bb[34] = lk_8 as u8;
    kk[8] = ((k64[8] as i32) ^ 0x42) as u8;
    let lk_9 = ss[(lk_8 & 0x3F) as usize] as i32;
    let lk_10 = T2_PLAIN[(b328[108] & 0x3F) as usize] as i32;
    kk[28] = (((k64[28] as i32)
        + (maj(k64[34] as i32, lk_10, lk_9) & 0x10)
        + 0xAF)
        & 0xFF) as u8;
    kk[61] = ((k64[23] as i32) ^ (k64[61] as i32)) as u8;
    let sc_0 = (((lk_5 ^ 1) & (lk_6 ^ 1)) & 0x11) ^ 0x19;
    ss[49] = ((((b328[124] as i32) & sc_0) ^ 0x3D) & 0xFF) as u8;
    let lk_11 = T2_PLAIN[(b328[61] & 0x3F) as usize] as i32;
    bb[3] = (((b328[3] as i32)
        - maj(
            (k64[31] as i32) & 0xBD,
            (lk_11 * 0xD5) & 0xFF,
            0x33,
        ))
        & 0xFF) as u8;
    let lk_12 = kk[(b328[164] & 0x3F) as usize] as i32;
    bb[107] = (((b328[107] as i32)
        - (mux(k64[31] as i32, lk_12, b328[71] as i32) & 0x2F)
        - 0x40)
        & 0xFF) as u8;
    bb[214] = ((((b328[111] as i32) & 0x5D) ^ 0xA2 ^ (b328[214] as i32)) & 0xFF) as u8;
    kk[16] = (((k64[16] as i32) + (T2_PLAIN[sc_0 as usize] as i32)) & 0xFF) as u8;
    let lk_14 = ss[(b328[70] & 0x3F) as usize] as i32;
    let lk_15 = ss[(b328[7] & 0x3F) as usize] as i32;
    kk[4] = T2_PLAIN[(b328[75] & 0x3F) as usize];
    kk[40] = (((k64[40] as i32)
        + ror8_nz((lk_14 & 0xAD) ^ 0x42, lk_15 & 3))
        & 0xFF) as u8;
    kk[35] = (((k64[35] as i32) - (T2_PLAIN[(b328[111] & 0x3F) as usize] as i32 & 0x6B) + 0x80)
        & 0xFF) as u8;
    let lk_18 = ss[(b328[202] & 0x3F) as usize] as i32;
    kk[11] = (((k64[11] as i32)
        - ((mux(k64[39] as i32, lk_18 ^ 0x2A, 0x67) & (k64[54] as i32)) ^ 0x2A))
        & 0xFF) as u8;
    let sc_1 = (((((b328[131] as i32) & 0x84)
        | (((b328[131] as i32) >> 1) & 0x62))
        ^ 0x24)
        + 0xE6)
        & 0xFF;
    let lk_19 = ss[(b328[101] & 0x3F) as usize] as i32;
    let lk_20 = kk[(b328[164] & 0x3F) as usize] as i32;
    kk[21] = b328[102];
    let lk_21 = kk[(b328[83] & 0x3F) as usize] as i32;
    ss[51] = ((0x59 - (lk_21 & 0x55)) & 0xFF) as u8;
    kk[12] = (((k64[12] as i32) + (ss[(b328[188] & 0x3F) as usize] as i32)) & 0xFF) as u8;
    bb[17] = (((b328[148] as i32) + (b328[17] as i32)) & 0xFF) as u8;
    let lk_23 = kk[(b328[243] & 0x3F) as usize] as i32;
    let r42 = k64[42] as i32;
    ss[6] = rol8_nz((r42 * r42 * r42) & 0xFF, lk_23 / 3) as u8;
    bb[142] = ((b328[142] as i32) ^ 0xF7) as u8;
    let lk_24 = kk[(b328[23] & 0x3F) as usize] as i32;
    bb[176] = (((b328[176] as i32) + 0xAC - (lk_24 & 0x28)) & 0xFF) as u8;
    bb[147] = 0x18;
    let lk_25 = T2_PLAIN[((((((lk_19 >> 1) ^ 0x3B) & (lk_20 ^ 0x3B)) ^ 0x24) + 0x36) & 0x3F) as usize] as i32;
    bb[242] = 0x2D;
    let lk_26 = T2_PLAIN[(bb[103] & 0x3F) as usize] as i32;
    kk[59] = (((k64[59] as i32) + ((lk_25 * 0x6E) & 0x9E) + 0x61) & 0xFF) as u8;
    kk[57] = (((k64[57] as i32)
        + ror8_nz(0xAF, ror8_nz(lk_26, b328[115] as i32) & 7)
        + 0x10)
        & 0xFF) as u8;
    ss[15] = ((ss[(b328[151] & 0x3F) as usize] as i32) ^ 0x44) as u8;
    kk[17] = (((k64[17] as i32) + 0xD3) & 0xFF) as u8;
    kk[15] = (((k64[15] as i32) - (b328[173] as i32) * (b328[173] as i32)) & 0xFF) as u8;
    let lk_28 = ss[(b328[67] & 0x3F) as usize] as i32;
    bb[119] = ((b328[119] as i32) ^ (T2_PLAIN[(b328[0] & 0x3F) as usize] as i32)) as u8;
    let sc_4 = (((((k64[42] as i32) << 1) & 0x74) | ((lk_28 << 1) & 0x8A)) + 0x3B) & 0xFF;
    kk[46] = ((k64[46] as i32)
        ^ maj(
            (b328[125] as i32) & 0xF7,
            k64[54] as i32,
            0xCE,
        )) as u8;
    bb[171] = 0xA2;
    kk[40] = (((kk[40] as i32) ^ (T2_PLAIN[((sc_4 + 0x17) & 0x3E) as usize] as i32)) & 0xFF) as u8;
    let lk_31 = kk[((sc_1 + 0x3A) & 0x26) as usize] as i32;
    kk[29] = (((k64[29] as i32) + lk_31 * 2) & 0xFF) as u8;
    let lk_32 = T2_PLAIN[(b328[51] & 0x3F) as usize] as i32;
    kk[15] = (((kk[15] as i32)
        + ((lk_10 / 3) & mux(0x19, b328[61] as i32, lk_32)))
        & 0xFF) as u8;
    kk[41] = (((k64[41] as i32) - (k64[23] as i32)) & 0xFF) as u8;
    let lk_34 = kk[(b328[45] & 0x3F) as usize] as i32;
    let lk_35 = kk[(b328[46] & 0x3F) as usize] as i32;
    kk[5] = (((lk_34 + 0xE7) * (lk_35 >> 1)) & 0xFF) as u8;
    let lk_36 = kk[(b328[193] & 0x3F) as usize] as i32;
    let sc_5 = maj(
        (0x19 - lk_36) & 0xFF,
        mux(6, kk[40] as i32, k64[6] as i32),
        0xF6,
    ) ^ 0x3D;
    kk[36] = ((((k64[31] as i32) & 3) ^ (sc_5 & 0x78) ^ 0xEC) & 0xFF) as u8;
    let s97 = ss[(b328[97] & 0x3F) as usize] as i32;
    bb[73] = ((-((s97 / 3) * 4)) & 0xFF) as u8;
    ss[59] = b328[32];
    let lk_38 = T2_PLAIN[(b328[100] & 0x3F) as usize] as i32;
    ss[50] = ((0xC2
        - ((((b328[248] as i32) & 1) ^ 0x68) & ror8_nz(b328[29] as i32, lk_38)))
        & 0xFF) as u8;
    kk[39] = ((k64[39] as i32) ^ (T2_PLAIN[(b328[229] & 0x3F) as usize] as i32)) as u8;
    let lk_40 = ss[(b328[237] & 0x3F) as usize] as i32;
    let lk_41 = ss[(b328[35] & 0x3F) as usize] as i32;
    bb[61] = (((b328[61] as i32) ^ (maj(lk_40, lk_41 | 6, 0x18) | 0x60)) & 0xFF) as u8;
    ss[8] = 0x6A;
    let rot_a9 = ror8_nz(0xA9, lk_4 / 5);
    let sc_7 = rot_a9 ^ 0xDA;
    kk[6] = (((k64[6] as i32) + (((rot_a9 & 0x52) ^ 0xFF) * 0x91)) & 0xFF) as u8;
    let lk_42 = ss[((b328[248] & 0x11) ^ 0x0A) as usize] as i32;
    let lk_43 = T2_PLAIN[(b328[120] & 0x3F) as usize] as i32;
    ss[52] = ((0xAE
        - mux(
            k64[23] as i32,
            (lk_42 - (b328[88] as i32)) & 0xFF,
            mux(k64[33] as i32, lk_43, b328[63] as i32),
        ))
        & 0xFF) as u8;
    kk[43] = (((b328[27] as i32) & 0x10) | 0xC0) as u8;

    let out = [
        ((((sc_7 - (b328[6] as i32)).pow(3)) + 0x57) & 0xFF) as u8,
        0xE0,
        ((sc_7 + 0x33) & 0xFF) as u8,
        0x3F,
        0xC7,
        ((((b328[248] as i32) & 0x51) + 0x7F) & 0xFF) as u8,
        0xD6,
        0xB1,
        ((sc_1 - ((b328[226] as i32) & 0x1B) + 0x19) & 0xFF) as u8,
        ((sc_4 + 0xC6) & 0xFF) as u8,
        (((sc_5 ^ 0x6A) - 1) & 0xFF) as u8,
        ((sc_0 + 0x2D) & 0xFF) as u8,
        0x98,
        0xDE,
        0xBE,
        0x59,
        0xC1,
        0x08,
        0xB9,
        0x24,
    ];
    Ok((bb, kk, ss, out))
}

/// Compute the full 20-byte digest produced by the key engine routine for an
/// android_id. The reference accepts any non-empty ASCII string; `build_guid`
/// additionally enforces the 16-hex-character android_id form.
pub fn f1_digest20(android_id: &str) -> Result<[u8; 20], String> {
    if android_id.is_empty() {
        return Err("android_id must be a non-empty ASCII string".to_string());
    }
    if !android_id.is_ascii() {
        return Err("android_id must be a non-empty ASCII string".to_string());
    }
    let aid_bytes = android_id.as_bytes();

    let n_out = calc_n(aid_bytes);
    let b1_in = mix_1312(aid_bytes, 0);
    let (b1, k1, s1, m_raw) = stage1_core(&b1_in, n_out, &K1_PLAIN)?;
    let mut m = m_raw;
    absorb_xor(&mut m, &s1, &k1, &b1, 0);
    let m_plain = diffuse_256_stage1(&m);

    let b2_in = mix_1312(&m_plain, 0);
    let (b2, k2, s2, out_raw) = stage2_core(&b2_in, &K2_PLAIN)?;
    let mut out = out_raw.to_vec();
    absorb_xor(&mut out, &s2, &k2, &b2, 0);
    let digest = diffuse_256_stage2(&mut out);
    let mut result = [0u8; 20];
    result.copy_from_slice(&digest);
    Ok(result)
}

/// Return the 18-byte F1 (GUID segment 1) for an android_id.
pub fn f1(android_id: &str) -> Result<[u8; 18], String> {
    let digest = f1_digest20(android_id)?;
    let mut out = [0u8; 18];
    out.copy_from_slice(&digest[..18]);
    Ok(out)
}
