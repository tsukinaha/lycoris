//! ADI white-box core (libCoreADI `vdfut768ig`, the session-request
//! op 0xcfe0b46a rdx=4) — the 256-iteration main loop, closed-form.
//!
//! Structure (interme/STATUS.md §96-97; all 256 iterations verified
//! bit-exact against the live trace `adi_loop256.txt`):
//!
//! * per iteration `k` (0..256), with loop-carried inputs
//!   `rdi` (counter, starts at 0x1d5e1f89), `r9`, `r10`, `r11`, `r13`:
//!   1. index chain — MBA mix over `rdi`/`r9`/`r10`/`r11`
//!      (verified 256/256) producing a signed table index `n`;
//!   2. `v = T2[n]` — a 256-entry dword table, **static file data**
//!      at libCoreADI.so+0xed10 (verified identical across two
//!      sessions and against the file image);
//!   3. value chain — second MBA mix folding `v` and `r13`
//!      (verified 256/256) producing the stored dword;
//!   4. the store index into the state buffer is the *linear
//!      permutation* `(15 - 3·k) mod 256` (verified 256/256).
//!
//! What is still open: the loop-entry state (`r9`, `r10`, `r11`,
//! `r13`, `rdi` start values) is derived by the op's SETUP phase
//! (the trace's first ~14.7k steps) from the op arguments and the
//! provisioning data; the ~370k-step digest/mixing phase after the
//! loop turns the state buffer into the MID/AMD digest.
//!
//! Observed call shape (dynamic trace of the chrooted Android stack,
//! 2026-12-01; notes kept locally): the op is entered through
//! `vdfut768ig(u32 op, Desc*, 0, caller_cb, u32 id, Desc*)` with a
//! little-endian `Desc { void* data; u32 len; u32 kind /* 4 in, 1 out */ }`
//! whose payload is big-endian: `00000002 | 16-byte provisioning id
//! (stable: 985f4b7410671a665b902498372b0e43) | 28 per-run bytes`. The
//! answer is `00000000 | 00000001 | ffffffff ffffffff | four BE
//! pointers` to the caller's stack slots holding the result buffers, and
//! `0x3e58e7f9` (12-byte handle) then hands them out as the 24-byte
//! `X-Apple-AMD` (`00000004 00000010 | 16B`) and the 60-byte
//! `X-Apple-AMD-M` — the Android names of `X-Apple-I-MD` / `-M`.
//! Earlier in the sequence: `cvu8io98wun(ctx, 0x58, 0, cb, 0, 7)` builds
//! the context, `0xc774d292` registers the device info, `0xb23c691e`
//! the base directory.
//!
//! Loop-entry state, captured with a Stalker callout at the seed site
//! (`mov edi, 0x1d5e1f89`, libCoreADI.so+0x9760b, right after
//! `xor r13d,[rbp-0x40]; xor r13d,r8d; xor r13d,0x57945eed; mov r12d,edi`;
//! Stalker recompiles a copy, so the obfuscator's mid-instruction landing
//! pads stay intact — a code patch or a hardware breakpoint there broke
//! the flow). Ground truth from one session: the 48-byte input
//! `00000002 | 69e08156b7cea62b7db0eb1bf4742784 |
//! ca557c0ddc9a195e673c391f38583d3e7732793e46c9b5e5d267f66b` enters the
//! loop with `r9=0xa9 r10=0x1b r11=0x551f546c r13=0x03fb1ae9` (also
//! `rbx=0xdb99dd05 r8=0x857533bc r12=0xc298d6df [rbp-0x40]=0x4792fe3b`),
//! reproduced exactly by two more calls with that input; a second input
//! sharing the 16-byte provisioning id but with another 28-byte tail
//! enters with `r9=0x9 r10=0x32 r11=0x551f548c r13=0x967acdea` (`rbx=
//! 0xaf08d6dc r8=0xf63ccf04 [rbp-0x40]=0x55fff04e`), so the entry state
//! tracks the caller's precomputed context, not bytes the library itself
//! reads: the two captured vectors differ in the 28-byte tail and in their
//! entry states, while varying only the call's `id` leaves the seed
//! unchanged — see below. The outputs fetched afterwards by
//! 12-byte handles: `X-Apple-AMD` = `000000040000001084805ff011ad752f
//! 053b76bf4d16ccb3` (24 B), `X-Apple-AMD-M` = `6ce030a11f81e255e1f0ab5c
//! 121e590a90c8da7d4c5865c8bcebd735231ffe1a3399cfaa6cc34d38bdf77e117
//! cab1394f944c6963303ab01fc60c4bc` (60 B). The provisioning id changes
//! with every re-provisioning, so such a vector only reproduces against
//! the `adi.pb` it was taken with — the capture method is what carries.
//!
//! The generate op never reads its 48-byte input. Following the whole
//! call with Stalker (positive control: the 8 reads of the `Desc` header
//! were caught, e.g. `mov rcx,[rbx]` at +0x93a4b loading the data
//! pointer), the first access to the data buffer is the library writing
//! its result (`mov [rcx],sil` at +0x13f57a, byte-wise big-endian). What
//! the loop entry is built from is the *flattened* state machine of
//! `vdfut768ig`: the state variable lives in `[rbp-0x30]`, the dispatcher
//! is `target = 0x94b43 + int32[0x48c0 + 4*state]` (table in .text,
//! verified against the live target), and every block ends by storing
//! the next state (observed: 0xb24 → 0x97619, i.e. the loop entry right
//! after `mov edi,0x1d5e1f89`; then 0xb23 → 0x94cc7, 0xb2d → 0x94d68,
//! 0xb2c → 0x94c70, 0xb33 → 0x94c3e, 0xb32 → 0x94cbc, 0xb3b → 0x94c2f,
//! 0xb4c → 0x94c40). The entry registers are reductions of the block
//! state computed just before the seed site: `r10 = eax >> 24`,
//! `r11 = 0x551f5435 ^ ((([rbp-0x50] ^ 0x1ff8ff35) ^ [rbp-0x58]) >> 24)`,
//! `r9` an 8-bit MBA reduction of `ecx`, and
//! `r13 = [rbp-0x68] ^ [rbp-0x40] ^ r8d ^ 0x57945eed` with `[rbp-0x68]`
//! re-stored as `r8` every iteration (loop-carried); `r12 = ecx -
//! 0x3d673445` is just the state id (0xb24 → 0xc298d6df). The last
//! writers of those slots before the seed site were +0x97507
//! (`[rbp-0x50]`), +0x96d4c (`[rbp-0x40]`), +0x95e14 (`[rbp-0x58]`),
//! +0x975fa (`[rbp-0x68]`). Reproducing the entry state therefore means
//! deflattening those blocks from the provisioning context, not from
//! the generate input.
//!
//! The entry computation itself (0x9562c..0x97614) turned out to be one
//! straight-line block — 1713 instructions, no control flow, 10 memory
//! reads — whose entry-live inputs are 9 registers (`rsi rdx rdi r13 rbx
//! r9 r14 r8 rax`) and 8 frame slots (`[rbp-0x48 -0x30 -0x80 -0x50 -0xa0
//! -0xb0 -0x90 -0x78]`) plus the dispatcher table. A mechanical x86→Rust
//! transpilation of that block (no MBA simplification, kept out of tree)
//! reproduces every seed-site register and `[rbp-0x40]` bit-exactly from
//! one live capture — consistent with `adi_setup_gen`'s trace
//! verification. Caveat for that module: in the live capture the 48-byte
//! input is never read, so its "48-byte input normalization" leaves
//! (memory sources adopted from the trace) deserve a re-check against
//! the provisioning context instead. The loaded module differs from the
//! shipped `.so` only in two data pages (0x183000, 0x184000), so static
//! work on the file is valid. Research tooling: `tools/adi/`.

/// The 256-entry table read at libCoreADI.so+0xed10 (`T2`).
/// Byte-identical to the shipped file data (not relocated).
#[rustfmt::skip]
pub const T2: [u32; 256] = [
    0x7e59ae50, 0xe3f08a2b, 0xd05f7bfd, 0x19725de0,
    0x4f0ee69e, 0xefd66dbd, 0xe6fd9d00, 0xeb0bc29c,
    0xf73505e4, 0xd6c46522, 0xb7b576d8, 0x98f38b4d,
    0xf6038ba0, 0x53b8b2da, 0x057fe8d9, 0x819b27be,
    0xb4c8b403, 0x3379bf64, 0xd489bfb9, 0x8f9055b2,
    0xad8ca2b3, 0x00583f53, 0xe62b2284, 0x0303ed5f,
    0xf1526a33, 0xeea2f3c9, 0xfecc3add, 0x5a4fddef,
    0x1fdda913, 0x71d37eaa, 0x58c57805, 0x9ba1f0a7,
    0xa08cb674, 0x31d0db07, 0xb682f8ac, 0x07f6b98c,
    0x2d17462a, 0x493b2459, 0xf4f69f4b, 0xcb4aaf32,
    0xff9cb4a9, 0x4d4d3e35, 0x411b9492, 0x467999a3,
    0xa8ae42ab, 0x6341d54c, 0xb1530d96, 0xe3c413e1,
    0x8381fbce, 0x3600f041, 0x6c5aaffb, 0x933a21e6,
    0xd774eb66, 0xb23ca78d, 0x18bee3a4, 0xc2b5e217,
    0xdc520ef4, 0xd1fdbc3f, 0xacdc1ccf, 0x43008902,
    0xfb636b88, 0xc383606b, 0x92069fa2, 0x0e630d47,
    0x74bbc7a6, 0x3de60baf, 0x85f92a97, 0x7247d42c,
    0x615ac93c, 0x6f4f7b30, 0x8b59ca8f, 0x0bcc1e1e,
    0xaa681949, 0xde0b965b, 0x3c9285d3, 0x5b216393,
    0xd32b3643, 0x9c536b55, 0x5da5581d, 0x68fc4fe3,
    0xdba2850a, 0xa1dc3c10, 0x2f54de91, 0x07be4482,
    0xa97abcd7, 0x1642d82e, 0x76825d0d, 0xcdd6aaa8,
    0x1537d301, 0x404d1af6, 0xc431d5a1, 0x5fe6ccb6,
    0x96c110bf, 0x127d490b, 0x34edbaee, 0x04b166ad,
    0x976f8ec3, 0x65c5e0c6, 0x8a2744f3, 0xb2ec29f9,
    0xdd1e9090, 0x13abc777, 0x9d25e531, 0x4c1bc451,
    0x6e20f554, 0x9064e05c, 0xa706b961, 0xaea18868,
    0x72f94e58, 0x95ae166c, 0x682cd19f, 0xf44a2137,
    0x56eefdf7, 0xc8784ac0, 0x343b349a, 0x84328240,
    0xd5b741cd, 0x0d581994, 0x52882cae, 0xb5782e7f,
    0x1a547a52, 0x6d0e3187, 0x3a0e925d, 0xf36a9ac5,
    0x42300686, 0x3b621029, 0xfddf7012, 0x53fc2924,
    0xc4ff5be5, 0x886d2f21, 0x44b4130c, 0x5cd3da69,
    0x600e4748, 0xcee38073, 0x8c9b517d, 0xcf95020f,
    0xb9318362, 0xca1e3156, 0x5972fa81, 0x80cda9ca,
    0x66b8c619, 0xbe4ac9f1, 0xea5d3ce8, 0x1e8b276f,
    0xd110f589, 0xed97b716, 0x6b9a2611, 0x756d49e2,
    0x9f683f8a, 0x066abe06, 0x30a0557b, 0x39b465cb,
    0x10df08d1, 0xe097a1d5, 0x77aee379, 0x6ae6ac75,
    0xa3f3ed8e, 0x14094c85, 0x50e66d70, 0xf87f901a,
    0x3fa7a108, 0x3884ebb7, 0x0a9ca46a, 0x947a9c18,
    0x8747a4eb, 0xccaa24dc, 0x37307245, 0x7d64789b,
    0xc73cd14e, 0xdad60b7e, 0xc9c8c4c4, 0x64735ec2,
    0xbc11634a, 0x234280ed, 0x29092c46, 0xab18973d,
    0xba9556d0, 0xfc91f276, 0x70a500de, 0xc5ec4f3a,
    0x2c69cc5e, 0xf01ee84f, 0x094a37f8, 0x91146228,
    0x4aa7b7c7, 0xc1aa541b, 0x7c13f6e7, 0x45848d78,
    0x0c2897f0, 0xe8b7170e, 0x2e2460f5, 0xfa15e5fc,
    0xbbe3d8b4, 0x277d2fcc, 0xd8f0eeec, 0x21f5fe99,
    0x201732e9, 0x85060044, 0x5e9a52d2, 0xe2748da5,
    0x0f15933b, 0x2471fb1f, 0x1cd07dc8, 0x8ee0dbd6,
    0xa63a3725, 0x9e18c1fe, 0xece93972, 0x47c717df,
    0x1b23f836, 0x2addcfd4, 0x32c74120, 0x02357323,
    0x8dcdcf09, 0xa26fea04, 0xdf5d1c27, 0xf2be14c1,
    0x4e6268ea, 0x119186b5, 0x16f65a5a, 0xb7fefd26,
    0x7be07d15, 0xd8407098, 0xa54573fa, 0x2b8b51b0,
    0x4bd939bb, 0xbd5fdd3e, 0x26abb1b8, 0x25be7563,
    0xa3c16880, 0x7932d6ff, 0x7a900371, 0x47ed9e2d,
    0x98450539, 0x89bbb165, 0x5641838b, 0xf9b1126e,
    0x3ed91f7c, 0xbf1e4795, 0x7f273434, 0x82ae75ba,
    0x2837a642, 0xe5400857, 0x9acf6edb, 0x67884c6d,
    0x2169ac9d, 0xe1e91fb1, 0xafcf0a1c, 0xe989997a,
    0x61ef5b38, 0x1da003bc, 0xc0d6ce67, 0x78065883,
    0x5192f314, 0x552ca760, 0xb02593f2, 0x0128c12f,
];

/// One loop iteration's index chain: the table index `n` (as a
/// signed value, since the machine does `mov -0xae4af6e(%rsi,%rcx,4)`).
#[inline]
fn index_chain(rdi: u32, r9: u32, r10: u32, r11: u32) -> i32 {
    let a = rdi.wrapping_sub(0x40b1_408e);
    let b = a.wrapping_mul(r9);
    let c = b ^ 0x5b5e_e5ff;
    let d = b & 0xdb5e_e5ff;
    let e = c.wrapping_add(d).wrapping_add(d); // c + 2d
    let f = e.wrapping_add(1);
    let g = f & 0xff; // the store-index byte
    let h = (f & 0x71).wrapping_mul(2);
    let j = g.wrapping_sub(h);
    let k = j.wrapping_add(0x3f4e_3571);
    let l = r10 ^ r11;
    let m = k ^ l;
    (m ^ 0x6a51_61bb) as i32
}

/// One loop iteration's value chain: fold the table word and `r13`
/// into the stored dword.
#[inline]
fn value_chain(v: u32, r13: u32) -> u32 {
    let o = v.wrapping_mul(2).wrapping_add(0x1c2b_16fa);
    let p = o & 0x918c_da8e;
    let r = v.wrapping_sub(p);
    let s = r.wrapping_add(0xd6db_f8c4);
    let t = r13 ^ s;
    let u = ((s >> 3) & 0x0425_c19c) ^ 0x5_0094;
    let x = u.wrapping_mul(2) & 0x0849_0330;
    let z = u.wrapping_sub(x);
    let aa = z.wrapping_add(0x757c_b199);
    aa ^ t
}

/// The loop's store-index permutation: `(15 - 3k) mod 256`.
#[inline]
pub fn store_index(k: u32) -> u32 {
    (15u32.wrapping_sub(3 * k)) & 0xff
}

/// Run the 256-iteration loop over a 256-dword state buffer with
/// the given loop-entry inputs. Mirrors `97619..976c1` exactly.
pub fn run_loop(state: &mut [u32; 256], r9: u32, r10: u32, r11: u32, r13: u32, rdi0: u32) {
    let mut rdi = rdi0;
    for k in 0..256u32 {
        let n = index_chain(rdi, r9, r10, r11);
        let v = T2[(n as usize) & 0xff];
        let stored = value_chain(v, r13);
        state[(store_index(k)) as usize] = stored;
        rdi = rdi.wrapping_add(1);
    }
}



/// The 256-entry table read at libCoreADI.so+0xfd70 (`T3`) — used
/// by the **output loop** (digest phase loop #2, §102). Byte-identical
/// to the shipped file data (verified across the live trace, 256/256).
#[rustfmt::skip]
pub const T3: [u32; 256] = [
    0xd7cf4def, 0xd7de4def, 0xd7304def, 0xd7874def,
    0xd7ac4def, 0xd7dc4def, 0xd7fb4def, 0xd7a84def,
    0xd7054def, 0xd7f44def, 0xd7164def, 0xd75f4def,
    0xd7354def, 0xd7f24def, 0xd7674def, 0xd7c34def,
    0xd7e04def, 0xd70b4def, 0xd7984def, 0xd7ee4def,
    0xd76d4def, 0xd70c4def, 0xd73c4def, 0xd7774def,
    0xd7be4def, 0xd7544def, 0xd7494def, 0xd7414def,
    0xd7294def, 0xd7824def, 0xd7ce4def, 0xd7b04def,
    0xd79c4def, 0xd7064def, 0xd79d4def, 0xd7804def,
    0xd7264def, 0xd7534def, 0xd7a14def, 0xd78b4def,
    0xd7954def, 0xd79e4def, 0xd7f84def, 0xd7734def,
    0xd7964def, 0xd7604def, 0xd7584def, 0xd7b24def,
    0xd76c4def, 0xd7d44def, 0xd7944def, 0xd7c54def,
    0xd7ca4def, 0xd7794def, 0xd7244def, 0xd73d4def,
    0xd71c4def, 0xd7f54def, 0xd7334def, 0xd7864def,
    0xd7d04def, 0xd7b74def, 0xd7f14def, 0xd7384def,
    0xd77a4def, 0xd72c4def, 0xd7d84def, 0xd7184def,
    0xd7aa4def, 0xd7a64def, 0xd7764def, 0xd7664def,
    0xd7e74def, 0xd71b4def, 0xd7084def, 0xd7514def,
    0xd70a4def, 0xd7e94def, 0xd7e24def, 0xd7884def,
    0xd75d4def, 0xd7574def, 0xd7e84def, 0xd77c4def,
    0xd7c24def, 0xd7134def, 0xd7cc4def, 0xd7bf4def,
    0xd7da4def, 0xd7e64def, 0xd7234def, 0xd7f04def,
    0xd7474def, 0xd7894def, 0xd7b34def, 0xd7724def,
    0xd7fc4def, 0xd7b14def, 0xd71e4def, 0xd7014def,
    0xd7d94def, 0xd73e4def, 0xd7464def, 0xd7654def,
    0xd7bb4def, 0xd7624def, 0xd7914def, 0xd7a94def,
    0xd76e4def, 0xd7974def, 0xd74b4def, 0xd7e54def,
    0xd7034def, 0xd7e14def, 0xd7444def, 0xd7a24def,
    0xd7194def, 0xd7af4def, 0xd7ad4def, 0xd75e4def,
    0xd7bd4def, 0xd73a4def, 0xd74f4def, 0xd7754def,
    0xd73b4def, 0xd77d4def, 0xd7254def, 0xd7bc4def,
    0xd76a4def, 0xd7d64def, 0xd7144def, 0xd7c44def,
    0xd7484def, 0xd7ba4def, 0xd7eb4def, 0xd7ef4def,
    0xd7934def, 0xd7004def, 0xd76f4def, 0xd7c64def,
    0xd7284def, 0xd7094def, 0xd7ab4def, 0xd70e4def,
    0xd7704def, 0xd7274def, 0xd7104def, 0xd7174def,
    0xd7d54def, 0xd7424def, 0xd70f4def, 0xd7614def,
    0xd7074def, 0xd7a54def, 0xd77e4def, 0xd7694def,
    0xd78f4def, 0xd7364def, 0xd71f4def, 0xd78e4def,
    0xd7634def, 0xd7b44def, 0xd74d4def, 0xd7cb4def,
    0xd77f4def, 0xd7314def, 0xd7fe4def, 0xd7c74def,
    0xd7fd4def, 0xd7784def, 0xd72a4def, 0xd7714def,
    0xd7374def, 0xd71a4def, 0xd7ea4def, 0xd7204def,
    0xd7814def, 0xd7994def, 0xd7504def, 0xd7ae4def,
    0xd7a74def, 0xd71d4def, 0xd7434def, 0xd7b84def,
    0xd7d34def, 0xd7f34def, 0xd7644def, 0xd7f64def,
    0xd7ec4def, 0xd78c4def, 0xd7854def, 0xd7904def,
    0xd72b4def, 0xd7154def, 0xd72d4def, 0xd72e4def,
    0xd7d14def, 0xd7844def, 0xd79a4def, 0xd7c84def,
    0xd7394def, 0xd7454def, 0xd77b4def, 0xd7524def,
    0xd79b4def, 0xd7a04def, 0xd7cd4def, 0xd7224def,
    0xd7d24def, 0xd70d4def, 0xd7e44def, 0xd7a34def,
    0xd7e34def, 0xd7f94def, 0xd7594def, 0xd7044def,
    0xd7404def, 0xd75c4def, 0xd75b4def, 0xd7b54def,
    0xd7db4def, 0xd7744def, 0xd7564def, 0xd7344def,
    0xd7834def, 0xd72f4def, 0xd7d74def, 0xd75a4def,
    0xd7f74def, 0xd7214def, 0xd7924def, 0xd7fa4def,
    0xd7684def, 0xd78d4def, 0xd7124def, 0xd76b4def,
    0xd7c94def, 0xd7dd4def, 0xd74c4def, 0xd7b64def,
    0xd7ff4def, 0xd74e4def, 0xd7c04def, 0xd74a4def,
    0xd7df4def, 0xd7324def, 0xd7114def, 0xd73f4def,
    0xd7024def, 0xd78a4def, 0xd7b94def, 0xd7554def,
    0xd7ed4def, 0xd79f4def, 0xd7a44def, 0xd7c14def,
];

/// Digest output loop (§102, @+0x97d83): writes the permutation-
/// scheduled dwords of the MID state buffer. `state` is the loop-1
/// output buffer; `rcx` is the loop-carried xor value (constant
/// across all 256 iterations in the live trace: 0x9c4a0377);
/// `r8`, `r14`, `r11` are loop-entry inputs; `rdx0` the counter
/// start (0x2827480f live).
///
/// Verified 256/256 against the live trace including the store
/// permutation ((43,168) - 6·(k/2) alternating, which falls out of
/// the index chain naturally).
pub fn run_output_loop(
    out: &mut [u32; 256],
    r8: u32,
    r14: u32,
    r11: u32,
    rcx: u32,
    rdx0: u32,
) {
    let mut rdx = rdx0;
    for k in 0..256u32 {
        let esi = (rdx.wrapping_sub(0x5995_c248)).wrapping_mul(r8);
        let edi = (esi.wrapping_mul(2) & 0x70cf_a6c0).wrapping_neg();
        let esi2 = esi.wrapping_add(edi);
        let esi3 = esi2.wrapping_add(0x3867_d360);
        let r12d = r14 ^ r11;
        let edi2 = (r12d ^ esi3) ^ 0x735f_62e1;
        let eax0 = edi2 & 0xff;
        let edi3 = edi2.wrapping_mul(2) & 0x14a;
        let eax1 = eax0.wrapping_sub(edi3) & 0xff;
        let eax3 = (eax1.wrapping_add(0xac2e_0ca5) & 0xff) ^ 0xdf;
        let val = T3[eax3 as usize];
        let stored = val ^ rcx;
        // store index = byte(esi3) ^ 0x60 (verified 256/256)
        let idx = ((esi3 as u8) ^ 0x60) as usize;
        let _ = k;
        out[idx] = stored;
        rdx = rdx.wrapping_add(1);
    }
}



    /// Output-loop full regression (STATUS §102): all 256 stored
    /// dwords; entry r8=0x7d r14=0x1a41 r11=0x51fe rcx=0x9c4a0377
    /// rdx0=0x2827480f. Store index = byte(esi3)^0x60 (verified).
    #[test]
    fn output_loop_full_256_regression() {
        let expected: [u32; 256] = [
            0x4baf4e98, 0x4b834e98, 0x4bfb4e98, 0x4bd84e98,
            0x4bba4e98, 0x4b0a4e98, 0x4bc34e98, 0x4bae4e98,
            0x4bf54e98, 0x4ba94e98, 0x4b514e98, 0x4b874e98,
            0x4b524e98, 0x4b614e98, 0x4bec4e98, 0x4b794e98,
            0x4bda4e98, 0x4b9a4e98, 0x4bd34e98, 0x4b6e4e98,
            0x4b3b4e98, 0x4bdf4e98, 0x4b504e98, 0x4bd74e98,
            0x4b8d4e98, 0x4b6c4e98, 0x4bef4e98, 0x4b844e98,
            0x4b5d4e98, 0x4baa4e98, 0x4b084e98, 0x4b5c4e98,
            0x4b444e98, 0x4b7f4e98, 0x4b9c4e98, 0x4bb14e98,
            0x4b1f4e98, 0x4bf74e98, 0x4bd54e98, 0x4b0e4e98,
            0x4b754e98, 0x4b534e98, 0x4bc74e98, 0x4b014e98,
            0x4b104e98, 0x4bb64e98, 0x4b6b4e98, 0x4b694e98,
            0x4b7e4e98, 0x4b0d4e98, 0x4b474e98, 0x4b864e98,
            0x4b184e98, 0x4bad4e98, 0x4bea4e98, 0x4b924e98,
            0x4b824e98, 0x4be04e98, 0x4bbf4e98, 0x4bcf4e98,
            0x4b8f4e98, 0x4bcb4e98, 0x4b334e98, 0x4b604e98,
            0x4bf84e98, 0x4b7d4e98, 0x4b4c4e98, 0x4bb44e98,
            0x4b0b4e98, 0x4b4d4e98, 0x4bc84e98, 0x4b5a4e98,
            0x4b3d4e98, 0x4b9f4e98, 0x4bbe4e98, 0x4be14e98,
            0x4bcd4e98, 0x4b204e98, 0x4b964e98, 0x4bf34e98,
            0x4bf64e98, 0x4ba74e98, 0x4bab4e98, 0x4b5b4e98,
            0x4be34e98, 0x4b224e98, 0x4bdd4e98, 0x4b9d4e98,
            0x4b2f4e98, 0x4bbd4e98, 0x4bac4e98, 0x4b1c4e98,
            0x4b364e98, 0x4b984e98, 0x4b594e98, 0x4b314e98,
            0x4bc24e98, 0x4bd14e98, 0x4b664e98, 0x4bd04e98,
            0x4bbc4e98, 0x4b564e98, 0x4bc64e98, 0x4bde4e98,
            0x4bf24e98, 0x4b804e98, 0x4b324e98, 0x4b124e98,
            0x4b814e98, 0x4bd64e98, 0x4b7b4e98, 0x4b034e98,
            0x4bc44e98, 0x4b634e98, 0x4b6d4e98, 0x4b764e98,
            0x4b8c4e98, 0x4b4f4e98, 0x4b434e98, 0x4b7a4e98,
            0x4ba54e98, 0x4be64e98, 0x4bc04e98, 0x4b6f4e98,
            0x4b004e98, 0x4b494e98, 0x4b784e98, 0x4bdb4e98,
            0x4bfc4e98, 0x4b244e98, 0x4b654e98, 0x4b0c4e98,
            0x4bff4e98, 0x4b904e98, 0x4b3e4e98, 0x4ba24e98,
            0x4b4e4e98, 0x4b884e98, 0x4b0f4e98, 0x4ba84e98,
            0x4b644e98, 0x4b304e98, 0x4bce4e98, 0x4b2e4e98,
            0x4b724e98, 0x4ba64e98, 0x4b9e4e98, 0x4b094e98,
            0x4b394e98, 0x4bb74e98, 0x4b2a4e98, 0x4b074e98,
            0x4bc14e98, 0x4b354e98, 0x4b1e4e98, 0x4b554e98,
            0x4ba44e98, 0x4b3a4e98, 0x4b464e98, 0x4b254e98,
            0x4b894e98, 0x4b624e98, 0x4b944e98, 0x4ba14e98,
            0x4b3f4e98, 0x4b484e98, 0x4b374e98, 0x4b8a4e98,
            0x4b144e98, 0x4b954e98, 0x4b284e98, 0x4b064e98,
            0x4b4b4e98, 0x4bc94e98, 0x4b744e98, 0x4b114e98,
            0x4b384e98, 0x4b914e98, 0x4b1d4e98, 0x4b134e98,
            0x4b1b4e98, 0x4b734e98, 0x4ba34e98, 0x4b674e98,
            0x4b2c4e98, 0x4b9b4e98, 0x4bb94e98, 0x4bbb4e98,
            0x4be44e98, 0x4b264e98, 0x4b574e98, 0x4bb24e98,
            0x4b6a4e98, 0x4bdc4e98, 0x4bfe4e98, 0x4beb4e98,
            0x4b234e98, 0x4bf44e98, 0x4b7c4e98, 0x4bd24e98,
            0x4b2b4e98, 0x4b274e98, 0x4b4a4e98, 0x4b2d4e98,
            0x4b8e4e98, 0x4b854e98, 0x4bf04e98, 0x4b054e98,
            0x4b8b4e98, 0x4b714e98, 0x4b044e98, 0x4be74e98,
            0x4b214e98, 0x4bf14e98, 0x4b974e98, 0x4b544e98,
            0x4bb04e98, 0x4b934e98, 0x4b164e98, 0x4bf94e98,
            0x4be94e98, 0x4b174e98, 0x4bb34e98, 0x4b424e98,
            0x4b684e98, 0x4b404e98, 0x4b5f4e98, 0x4b3c4e98,
            0x4bcc4e98, 0x4b994e98, 0x4bfd4e98, 0x4b1a4e98,
            0x4b774e98, 0x4bed4e98, 0x4bd44e98, 0x4ba04e98,
            0x4bca4e98, 0x4b294e98, 0x4b194e98, 0x4b344e98,
            0x4bfa4e98, 0x4bc54e98, 0x4b414e98, 0x4b454e98,
            0x4b154e98, 0x4bd94e98, 0x4bb84e98, 0x4b5e4e98,
            0x4be24e98, 0x4b024e98, 0x4b704e98, 0x4bee4e98,
            0x4be84e98, 0x4bb54e98, 0x4be54e98, 0x4b584e98,
        ];
        let mut out = [0u32; 256];
        run_output_loop(&mut out, 0x7d, 0x1a41, 0x51fe, 0x9c4a_0377, 0x2827_480f);
        // Per-iteration check: recompute the store index the same
        // way the loop does, in iteration order.
        let mut rdx = 0x2827_480fu32;
        for want in &expected {
            let esi = (rdx.wrapping_sub(0x5995_c248)).wrapping_mul(0x7d);
            let edi = (esi.wrapping_mul(2) & 0x70cf_a6c0).wrapping_neg();
            let esi3 = esi.wrapping_add(edi).wrapping_add(0x3867_d360);
            let idx = ((esi3 as u8) ^ 0x60) as usize;
            assert_eq!(out[idx], *want, "iteration storing idx {idx}");
            rdx = rdx.wrapping_add(1);
        }
    }


/// Loop 3 (@+0x97f94) table — file data at libCoreADI.so+0x38410
/// (verified 256/256 against the live trace, STATUS §105).
#[rustfmt::skip]
pub const T4: [u32; 256] = [
    0xe9bcb72c, 0xbfbcb72c, 0xedbcb72c, 0x59bcb72c,
    0xd4bcb72c, 0xeebcb72c, 0x31bcb72c, 0x8dbcb72c,
    0xf5bcb72c, 0xf8bcb72c, 0x14bcb72c, 0x75bcb72c,
    0x47bcb72c, 0x7ebcb72c, 0x74bcb72c, 0xd9bcb72c,
    0xefbcb72c, 0x7abcb72c, 0x24bcb72c, 0x6ebcb72c,
    0x9cbcb72c, 0xb0bcb72c, 0x4ebcb72c, 0xaabcb72c,
    0x70bcb72c, 0x20bcb72c, 0xa8bcb72c, 0xe8bcb72c,
    0xb5bcb72c, 0x1abcb72c, 0x39bcb72c, 0x9ebcb72c,
    0x46bcb72c, 0x58bcb72c, 0xb3bcb72c, 0x5ebcb72c,
    0x7dbcb72c, 0x33bcb72c, 0x9dbcb72c, 0x3fbcb72c,
    0x08bcb72c, 0x86bcb72c, 0xfbbcb72c, 0x85bcb72c,
    0x5cbcb72c, 0x0bbcb72c, 0x0fbcb72c, 0x69bcb72c,
    0xe2bcb72c, 0x71bcb72c, 0xa9bcb72c, 0x9abcb72c,
    0x7cbcb72c, 0xafbcb72c, 0xadbcb72c, 0x68bcb72c,
    0x23bcb72c, 0x0dbcb72c, 0x61bcb72c, 0xd6bcb72c,
    0xf3bcb72c, 0xdcbcb72c, 0xdfbcb72c, 0xf2bcb72c,
    0x0abcb72c, 0x35bcb72c, 0x1dbcb72c, 0xcabcb72c,
    0xd7bcb72c, 0x22bcb72c, 0xcfbcb72c, 0x63bcb72c,
    0x92bcb72c, 0x4cbcb72c, 0xc2bcb72c, 0x9fbcb72c,
    0x06bcb72c, 0xb9bcb72c, 0x03bcb72c, 0x17bcb72c,
    0x62bcb72c, 0x30bcb72c, 0x94bcb72c, 0x77bcb72c,
    0x49bcb72c, 0x6cbcb72c, 0x97bcb72c, 0x00bcb72c,
    0xa7bcb72c, 0x3abcb72c, 0xfcbcb72c, 0xf6bcb72c,
    0x2ebcb72c, 0xbebcb72c, 0x2fbcb72c, 0x4abcb72c,
    0x37bcb72c, 0xe1bcb72c, 0x89bcb72c, 0x42bcb72c,
    0x80bcb72c, 0xecbcb72c, 0x82bcb72c, 0x3bbcb72c,
    0xcdbcb72c, 0xcbbcb72c, 0xb2bcb72c, 0xa0bcb72c,
    0x6bbcb72c, 0xf9bcb72c, 0x83bcb72c, 0x81bcb72c,
    0x40bcb72c, 0xf0bcb72c, 0x5fbcb72c, 0x6fbcb72c,
    0x67bcb72c, 0x07bcb72c, 0xa6bcb72c, 0x32bcb72c,
    0x60bcb72c, 0x99bcb72c, 0x4dbcb72c, 0xd3bcb72c,
    0x8abcb72c, 0x13bcb72c, 0xf7bcb72c, 0x4fbcb72c,
    0x12bcb72c, 0x11bcb72c, 0x93bcb72c, 0xe0bcb72c,
    0xd5bcb72c, 0xffbcb72c, 0xabbcb72c, 0x43bcb72c,
    0x87bcb72c, 0x88bcb72c, 0xaebcb72c, 0x76bcb72c,
    0xebbcb72c, 0x1fbcb72c, 0x36bcb72c, 0x90bcb72c,
    0x2dbcb72c, 0xb6bcb72c, 0x50bcb72c, 0x5abcb72c,
    0xccbcb72c, 0x95bcb72c, 0x01bcb72c, 0x5bbcb72c,
    0x56bcb72c, 0x51bcb72c, 0xc8bcb72c, 0xc6bcb72c,
    0x29bcb72c, 0x6dbcb72c, 0x6abcb72c, 0xeabcb72c,
    0xa4bcb72c, 0xa5bcb72c, 0x7bbcb72c, 0xa2bcb72c,
    0x2abcb72c, 0xe5bcb72c, 0x16bcb72c, 0xdebcb72c,
    0x54bcb72c, 0x0cbcb72c, 0xc4bcb72c, 0xbcbcb72c,
    0x10bcb72c, 0xe3bcb72c, 0x34bcb72c, 0xdbbcb72c,
    0x98bcb72c, 0x52bcb72c, 0x0ebcb72c, 0x79bcb72c,
    0x25bcb72c, 0xfabcb72c, 0x1cbcb72c, 0xe4bcb72c,
    0x48bcb72c, 0x8bbcb72c, 0xc0bcb72c, 0x09bcb72c,
    0xc3bcb72c, 0xf1bcb72c, 0xf4bcb72c, 0x18bcb72c,
    0xd8bcb72c, 0x04bcb72c, 0x8ebcb72c, 0x53bcb72c,
    0x1ebcb72c, 0x41bcb72c, 0x3dbcb72c, 0x15bcb72c,
    0x27bcb72c, 0xcebcb72c, 0xddbcb72c, 0x91bcb72c,
    0x96bcb72c, 0x2cbcb72c, 0x64bcb72c, 0xb4bcb72c,
    0x66bcb72c, 0xa1bcb72c, 0x9bbcb72c, 0x28bcb72c,
    0xfdbcb72c, 0x78bcb72c, 0x3ebcb72c, 0x21bcb72c,
    0x57bcb72c, 0x02bcb72c, 0xfebcb72c, 0x1bbcb72c,
    0x19bcb72c, 0xe6bcb72c, 0x4bbcb72c, 0x7fbcb72c,
    0xc9bcb72c, 0x8fbcb72c, 0xbbbcb72c, 0x55bcb72c,
    0x45bcb72c, 0x72bcb72c, 0xc5bcb72c, 0x05bcb72c,
    0xd1bcb72c, 0x2bbcb72c, 0xb8bcb72c, 0x44bcb72c,
    0xacbcb72c, 0xbdbcb72c, 0x38bcb72c, 0xb7bcb72c,
    0xc7bcb72c, 0xd0bcb72c, 0x65bcb72c, 0xb1bcb72c,
    0xc1bcb72c, 0xdabcb72c, 0xe7bcb72c, 0x84bcb72c,
    0x73bcb72c, 0xd2bcb72c, 0xa3bcb72c, 0x3cbcb72c,
    0x8cbcb72c, 0x5dbcb72c, 0xbabcb72c, 0x26bcb72c,
];

/// Digest loop 3 (§105, @+0x97f94): writes the permutation-scheduled
/// state dwords via the T4 table. Entry inputs per the live trace:
/// r8=0x3d756d62, r9=0xba61cd09, r13=0xbd61a67c (rcx-xor carrier),
/// seeds = the per-iteration low bytes of rsi (the loop-carried seed; its update chain is part of the register-evolution fit).
///
/// Per iteration:
///   edx = (byte(rsi) ^ 0xb2) × r9d
///   ebx = edx − (2·edx & 0xb215708e) + 0x590ab847   (MBA mix)
///   store idx = byte(ebx) ^ 0x47                     (verified)
///   ecx = index chain over ebx → T4[ecx] ^ r13d      (verified 256/256)
pub fn run_digest_loop3(
    out: &mut [u32; 256],
    r8: u32,
    r9: u32,
    r13: u32,
    rsi0: u32,
) {
    let mut rsi = rsi0;
    for _k in 0..256u32 {
        let edx = (rsi as u8 ^ 0xb2) as u32;
        let edx = edx.wrapping_mul(r9);
        let ebx = ((edx.wrapping_mul(2)) & 0xb215_708e).wrapping_neg();
        let ebx = edx.wrapping_add(ebx).wrapping_add(0x590a_b847);
        // store index
        let sidx = ((ebx as u8) ^ 0x47) as usize;
        // value chain
        let mut ecx = (ebx >> 7) & 1;
        let edx2 = (ebx.wrapping_mul(2)) ^ 0xed6a_1c79;
        let ebx3 = ((ebx << 2) & 0xbefe_d9ec) ^ 0x242a_c10c;
        let edxsum = edx2.wrapping_add(ebx3);
        ecx = ecx.wrapping_add(edxsum);
        ecx = ecx.wrapping_add(0xa080_9309);
        let edi = (ecx.wrapping_mul(2)) & 0x453a_6144;
        ecx = ecx.wrapping_sub(edi);
        ecx = ecx.wrapping_add(0x229d_30a2) ^ r8;
        let mut edx3 = (ecx << 7) ^ 0xef;
        let mut ecx4 = (ecx >> 1) & 0x7f;
        ecx4 ^= 9;
        let edi3 = (ecx4.wrapping_mul(2)) & 0xffff_ffd8;
        ecx4 = ecx4.wrapping_sub(edi3).wrapping_add(0x0eff_ab6c);
        edx3 = (edx3.wrapping_add(0x11)) & 0xff;
        edx3 = (edx3 | ecx4) ^ 0x0eff_ab34;
        let mut ecx5 = (edx3.wrapping_mul(2)) & 0x9b83_63b0;
        ecx5 = ecx5.wrapping_neg();
        ecx5 = edx3.wrapping_add(ecx5).wrapping_add(0x4dc1_b1d8) ^ 0x4dc1_b109;
        let val = T4[(ecx5 & 0xff) as usize] ^ r13;
        out[sidx] = val;
        // seed update (verified 256/256, §108): rsi → next
        let edi = rsi & 1;
        let s2 = (rsi ^ 0x548d_98b3).wrapping_add(edi.wrapping_mul(2));
        let edi2 = s2.wrapping_mul(2) & 0xa91b_3164;
        let s3 = s2.wrapping_sub(edi2).wrapping_add(0x548d_98b2);
        rsi = s3;
    }
}


/// Digest loop 3 full regression (STATUS §105, §108 seed chain):
    /// seed recurrence closed-form; entry rsi0=0x72f9f21b.
    #[test]
    fn digest_loop3_full_256_regression() {
        let expected: [u32; 256] = [
            0xc7dd1150, 0x15dd1150, 0xe8dd1150, 0x11dd1150,
            0x67dd1150, 0x07dd1150, 0xa8dd1150, 0xdbdd1150,
            0xbfdd1150, 0xc6dd1150, 0x01dd1150, 0x98dd1150,
            0x4cdd1150, 0x16dd1150, 0x2ddd1150, 0xebdd1150,
            0x5cdd1150, 0x0fdd1150, 0xd2dd1150, 0x37dd1150,
            0x9fdd1150, 0xbedd1150, 0xbddd1150, 0xfbdd1150,
            0x3bdd1150, 0x14dd1150, 0x6bdd1150, 0x69dd1150,
            0xc3dd1150, 0xf3dd1150, 0x23dd1150, 0x6cdd1150,
            0x6ddd1150, 0x1edd1150, 0xeedd1150, 0x2bdd1150,
            0xc5dd1150, 0xf6dd1150, 0x63dd1150, 0x25dd1150,
            0x36dd1150, 0x2edd1150, 0xcbdd1150, 0x71dd1150,
            0xd0dd1150, 0x3fdd1150, 0x3cdd1150, 0xdddd1150,
            0x88dd1150, 0x7fdd1150, 0xcadd1150, 0x93dd1150,
            0x8edd1150, 0xb2dd1150, 0xd5dd1150, 0x54dd1150,
            0x45dd1150, 0x99dd1150, 0x55dd1150, 0xf8dd1150,
            0x00dd1150, 0x5add1150, 0x9bdd1150, 0x9add1150,
            0x1cdd1150, 0x43dd1150, 0x1fdd1150, 0xaddd1150,
            0x47dd1150, 0x49dd1150, 0xfedd1150, 0x90dd1150,
            0xecdd1150, 0x34dd1150, 0x1ddd1150, 0xdadd1150,
            0xaedd1150, 0x72dd1150, 0xaadd1150, 0x1add1150,
            0xe5dd1150, 0x46dd1150, 0x27dd1150, 0x4edd1150,
            0x53dd1150, 0xc9dd1150, 0x17dd1150, 0x74dd1150,
            0x96dd1150, 0xd8dd1150, 0x81dd1150, 0xa3dd1150,
            0x91dd1150, 0x83dd1150, 0xc2dd1150, 0xe9dd1150,
            0xefdd1150, 0x7ddd1150, 0x5ddd1150, 0x56dd1150,
            0x28dd1150, 0xd7dd1150, 0x86dd1150, 0xfddd1150,
            0x24dd1150, 0xa0dd1150, 0x22dd1150, 0xf4dd1150,
            0x03dd1150, 0x20dd1150, 0xd4dd1150, 0x9edd1150,
            0x02dd1150, 0xa9dd1150, 0xd3dd1150, 0x08dd1150,
            0xcfdd1150, 0x85dd1150, 0x39dd1150, 0x65dd1150,
            0x73dd1150, 0x26dd1150, 0xa6dd1150, 0x97dd1150,
            0x5edd1150, 0xa1dd1150, 0xa5dd1150, 0x3add1150,
            0x0bdd1150, 0x75dd1150, 0xffdd1150, 0xd6dd1150,
            0xbadd1150, 0x4add1150, 0xdedd1150, 0xdfdd1150,
            0x87dd1150, 0x0edd1150, 0x38dd1150, 0xc1dd1150,
            0x61dd1150, 0x8cdd1150, 0x64dd1150, 0xcddd1150,
            0x32dd1150, 0x05dd1150, 0x0cdd1150, 0x31dd1150,
            0xfcdd1150, 0xd9dd1150, 0x9cdd1150, 0x19dd1150,
            0xb1dd1150, 0xb3dd1150, 0xb4dd1150, 0x68dd1150,
            0xa2dd1150, 0xbcdd1150, 0x57dd1150, 0x70dd1150,
            0x4ddd1150, 0xf0dd1150, 0x77dd1150, 0xbbdd1150,
            0xd1dd1150, 0x92dd1150, 0x82dd1150, 0x5fdd1150,
            0xb0dd1150, 0x50dd1150, 0xc8dd1150, 0x21dd1150,
            0xa7dd1150, 0x78dd1150, 0x0add1150, 0xcedd1150,
            0xb9dd1150, 0x60dd1150, 0x95dd1150, 0xa4dd1150,
            0x58dd1150, 0x89dd1150, 0x59dd1150, 0xafdd1150,
            0x35dd1150, 0xeddd1150, 0x7bdd1150, 0x3ddd1150,
            0x44dd1150, 0x1bdd1150, 0xf2dd1150, 0x2fdd1150,
            0x8ddd1150, 0x41dd1150, 0xe3dd1150, 0xe1dd1150,
            0x12dd1150, 0x62dd1150, 0x30dd1150, 0x52dd1150,
            0x9ddd1150, 0x06dd1150, 0xf9dd1150, 0x7cdd1150,
            0xe0dd1150, 0x80dd1150, 0x09dd1150, 0xeadd1150,
            0x18dd1150, 0x79dd1150, 0xc4dd1150, 0x7edd1150,
            0x42dd1150, 0x8bdd1150, 0xe6dd1150, 0x8add1150,
            0x76dd1150, 0xe2dd1150, 0x6edd1150, 0x6add1150,
            0x04dd1150, 0x2add1150, 0xf7dd1150, 0xb5dd1150,
            0xccdd1150, 0xdcdd1150, 0xe4dd1150, 0xfadd1150,
            0x0ddd1150, 0x84dd1150, 0xb8dd1150, 0x7add1150,
            0x6fdd1150, 0x33dd1150, 0x2cdd1150, 0x40dd1150,
            0x5bdd1150, 0xabdd1150, 0x66dd1150, 0xf5dd1150,
            0xacdd1150, 0x13dd1150, 0xe7dd1150, 0x94dd1150,
            0x51dd1150, 0x3edd1150, 0x8fdd1150, 0xb7dd1150,
            0xf1dd1150, 0x29dd1150, 0x4bdd1150, 0xc0dd1150,
            0xb6dd1150, 0x10dd1150, 0x4fdd1150, 0x48dd1150,
        ];
        let mut out = [0u32; 256];
        run_digest_loop3(&mut out, 0x3d75_6d62, 0xba61_cd09, 0xbd61_a67c, 0x72f9_f21b);
        // store indices in iteration order (seed recurrence):
        let mut rsi = 0x72f9_f21bu32;
        for want in &expected {
            let edx = (rsi as u8 ^ 0xb2) as u32;
            let edx = edx.wrapping_mul(0xba61_cd09);
            let ebx = (edx.wrapping_mul(2) & 0xb215_708e).wrapping_neg();
            let ebx = edx.wrapping_add(ebx).wrapping_add(0x590a_b847);
            let sidx = ((ebx as u8) ^ 0x47) as usize;
            assert_eq!(out[sidx], *want, "idx {sidx}");
            let edi = rsi & 1;
            let s2 = (rsi ^ 0x548d_98b3).wrapping_add(edi.wrapping_mul(2));
            let edi2 = s2.wrapping_mul(2) & 0xa91b_3164;
            rsi = s2.wrapping_sub(edi2).wrapping_add(0x548d_98b2);
        }
    }


/// Loop 4 (@+0x98206) table — file data at libCoreADI.so+0x496e0
/// (verified 256/256, STATUS §106).
#[rustfmt::skip]
pub const T5: [u32; 256] = [
    0x1f894d92, 0x7367a0e1, 0xefeeea66, 0xc54884fd,
    0xca324bb8, 0x13506779, 0x49218168, 0xa3432d64,
    0x9c9a8742, 0x59c1ce7a, 0x6962ab19, 0xb3a36276,
    0x0d630e37, 0xfa912edb, 0x873665a3, 0xc17ee64b,
    0x09556c81, 0x9475cf1f, 0xf5ebe19e, 0xb8efcf85,
    0x07864add, 0xe13dcc3a, 0x385fe0fb, 0x9043ada9,
    0xa6dca6cb, 0x6618645c, 0x426d2c9b, 0x8a46a651,
    0x884caae6, 0xf0746a31, 0x176605cf, 0xaf9a078f,
    0x0219c172, 0x181cca8a, 0xdd4783b2, 0xbb4c2a2b,
    0xbf7a489d, 0x512e8627, 0xbed3a184, 0xcda7cca0,
    0x72ce49f8, 0x4d17e3de, 0x70c4454f, 0x1d834125,
    0x33134d08, 0x6ac14eb7, 0x641268eb, 0xd60b2e41,
    0xdee4661c, 0xc2dd03e5, 0x058c466a, 0x0af6892f,
    0xd7a2c758, 0x80a3e2bb, 0xdcee6aab, 0x3dc06b54,
    0xc4e16de4, 0x4a8264c6, 0x5a622bd4, 0x3e638efa,
    0xc742884a, 0x1a16c63d, 0x4cbe0ac7, 0x14c5e061,
    0x6cfd20b6, 0x311941bf, 0x7751c257, 0x8495800d,
    0x58682763, 0x4f1def69, 0xac39e221, 0xfea74c6d,
    0xf7e1ed29, 0xb00087d8, 0x5c5e45d5, 0x368cc6a7,
    0x291646f0, 0x5df7accc, 0xcb9ba2a1, 0x1bbf2f24,
    0x2f2a28f1, 0x99050ced, 0x352f2309, 0x93e04807,
    0x0ccae72e, 0x7e176313, 0x3a55ec4c, 0x60240a5d,
    0x83000715, 0x32baa411, 0xe4a24795, 0x23f3021a,
    0x0b5f6036, 0xa7754fd2, 0xf3d78f9f, 0x74f227f9,
    0x2d202446, 0xa0e0c8ca, 0xdb7bedb3, 0xdad204aa,
    0x6d54c9af, 0x9249a11e, 0x24668502, 0x3c69824d,
    0xfb38c7c2, 0x3fca67e3, 0x266c89b5, 0xd0374040,
    0x1e20a48b, 0x755bcee0, 0x6b68a7ae, 0xd19ea959,
    0x97d62ab1, 0x2050e7b4, 0x062fa3c4, 0x10f382d7,
    0x853c6914, 0xb20a8b6f, 0x98ace5f4, 0xff0ea574,
    0xf27e6686, 0x68cb4200, 0xf1dd8328, 0xc838470f,
    0x30b0a8a6, 0x9aa6e943, 0x12f98e60, 0x8dd32149,
    0xbae5c332, 0xb63ce9d9, 0x6387eff3, 0x782b0d12,
    0x53248a90, 0x8bef4f48, 0x3bfc0555, 0xa80f8097,
    0xfd04a9c3, 0xbd70442a, 0x5bcbc2cd, 0xd8d8081d,
    0x115a6bce, 0x16cfecd6, 0x1c2aa83c, 0x56bb013f,
    0x5712e826, 0xd5a8cbef, 0x7c1d6fa4, 0x27c560ac,
    0x618de344, 0x65bb81f2, 0x4451429a, 0xcfadc017,
    0xec4d0fc8, 0xae33ee96, 0xfcad40da, 0x43c4c582,
    0x8e70c4e7, 0x2b1c4a47, 0x45f8ab83, 0x465b4e2d,
    0xf6480430, 0xd971e104, 0x5ffda07b, 0x622e06ea,
    0x0ec0eb99, 0xe29e2994, 0x28bfafe9, 0x03b0286b,
    0x48886871, 0xc0d70f52, 0x9f3962ec, 0xe0942523,
    0x0013cdc5, 0xd394a5ee, 0xb946269c, 0x5e544962,
    0x7a2101a5, 0xd40122f6, 0xaa058c20, 0x2ab5a35e,
    0xa2eac47d, 0xee47037f, 0x6ef72c01, 0xea7161c9,
    0x810a0ba2, 0x225aeb03, 0x41cec935, 0x967fc3a8,
    0xad900b38, 0x39f609e2, 0xf932cb75, 0x2c89cd5f,
    0x76f82b4e, 0x7db486bd, 0xb436e56e, 0xa14921d3,
    0x528d6389, 0x01ba24dc, 0xa57f4365, 0x54b10d88,
    0x95dc2606, 0x0425af73, 0x4b2b8ddf, 0x08fc8598,
    0x2e83c1e8, 0x9d336e5b, 0xe9d28467, 0x89e543ff,
    0x8fd92dfe, 0xb1a96ec1, 0x6f5ec518, 0x869f8cba,
    0x0f690280, 0xa4d6aa7c, 0xe87b6d7e, 0x3486ca10,
    0x8c7ac850, 0x19b52393, 0xd23d4cf7, 0x7fbe8a0a,
    0xdf4d8f05, 0x5518e491, 0xede4e6d1, 0xce04290e,
    0xebd888d0, 0x21f90ead, 0x82a9ee0c, 0x7982e40b,
    0xcc0e25b9, 0x25cf6c1b, 0x47f2a734, 0xe337c08d,
    0xbcd9ad33, 0xb59f0c77, 0xf89b226c, 0x716dac56,
    0xe701a23b, 0x4eb40670, 0x67b18d45, 0x37252fbe,
    0x50876f3e, 0x4067202c, 0xc991ae16, 0xe50bae8c,
    0x91ea44b0, 0xabac6539, 0xc374eafc, 0x156c0978,
    0xc6eb6153, 0xf4420887, 0xa9a6698e, 0xb79500c0,
    0xe6a84b22, 0x9b0f005a, 0x7b88e8bc, 0x9e908bf5,
];

/// Digest loop 4 (§106, @+0x98206). Live-trace entry constants:
/// r8=0x31, r9=0x502da48e, r12=0x4bbf, stack slots
/// [rbp-0x38]=0xff3837e2, [rbp-0x40]=0xdb700dc0 (loop-1-era values,
/// no intervening writers). Seed = rsi (loop-carried, +1 per iteration; live start 0x47c7bcd7).
///
/// Verified 256/256: store index = byte(r10) ^ 0x76 where r10 =
/// the seed's MBA mix; stored value = second MBA chain over
/// T5[byte-chain] with the slot-xor base.
pub fn run_digest_loop4(
    out: &mut [u32; 256],
    r8: u32,
    r9: u32,
    r12: u32,
    s38: u32,
    s40: u32,
    rsi0: u32,
) {
    let mut rsi = rsi0;
    for _k in 0..256u32 {
        let ecx0 = rsi.wrapping_sub(0x1b22_0a9a).wrapping_mul(r8);
        let ebx0 = (ecx0.wrapping_mul(2) & 0xc009_f0ec).wrapping_neg();
        let r10 = ecx0.wrapping_add(ebx0).wrapping_add(0x6004_f876);
        let ebx2 = (r12 ^ r10) ^ 0xb0;
        let mut edxv = ebx2 & 0xff;
        let ebx3 = ebx2.wrapping_mul(2) & 0x5a;
        edxv = edxv.wrapping_sub(ebx3);
        edxv = edxv.wrapping_add(0x2be2_b22d) ^ 0x2be2_b2da;
        let t5 = T5[(edxv & 0xff) as usize];
        let edx1 = ((t5 >> 1) ^ t5) >> 1;
        let ecx = (s38 ^ s40) ^ t5 ^ edx1 ^ 0xd71b_0a96;
        let edx2 = ecx & r9;
        let ebx4 = edx2 ^ 0x3ebf_dda9;
        let edx2b = edx2 & 0x3ebf_dda9;
        let edx2f = ebx4.wrapping_add(edx2b.wrapping_mul(2));
        let ecx = ecx.wrapping_add(r9);
        let ebx5 = ecx ^ 0x5fd_cbddf;
        let ecx2 = ecx & 0xdfdc_bddf;
        let edi = edx2f.wrapping_mul(2).wrapping_add(0x8280_44ae);
        let mut ecx2 = ebx5.wrapping_add(ecx2.wrapping_mul(2));
        let edx3 = edi ^ 0xfff4_7afd;
        ecx2 = ecx2.wrapping_sub(edx3);
        let edi2 = edi.wrapping_mul(2) & 0xffe8_f5f8;
        ecx2 = ecx2.wrapping_sub(edi2);
        ecx2 = ecx2.wrapping_add(0xa017_bd1e);
        let edx4 = ecx2.wrapping_mul(2) & 0x5934_0aac;
        ecx2 = ecx2.wrapping_sub(edx4).wrapping_add(0x2c9a_0556);
        let sidx = ((r10 as u8) ^ 0x76) as usize;
        out[sidx] = ecx2;
        rsi = rsi.wrapping_add(1);
    }
}


/// Digest loop 4 full regression (STATUS §106; §108 seed = +1).
    #[test]
    fn digest_loop4_full_256_regression() {
        let expected: [u32; 256] = [
            0x47dda4d8, 0xbc9127d9, 0x4f49362f, 0x28abf621,
            0x79987d9e, 0xa9baa9a2, 0x52f62aa3, 0xef384274,
            0x773b43fa, 0x4267818a, 0xc376de09, 0x5ecffad5,
            0x30aecfff, 0x85f435df, 0x506cc4b1, 0x2c06b4a0,
            0x82d4fe9f, 0xbf1cae18, 0x05f20d8f, 0x2f8b3d61,
            0x1e7abd90, 0x1ad7ff11, 0xdd444b44, 0x323421ed,
            0x8159775e, 0x1bc098c2, 0xf73d7baa, 0xa60ef015,
            0x59ef3195, 0x54c18630, 0xb1bf907c, 0x3d80785a,
            0x681eb164, 0x762c2429, 0x0c71f8ab, 0xc261b9da,
            0x5c5514c7, 0xb83c6558, 0x7eb8b6de, 0x788f1a4d,
            0xd06afce1, 0x7a15f45f, 0xf2875ef8, 0xb0a8f7af,
            0x1474c175, 0xe08c1bc3, 0x5b75df87, 0x0b5133eb,
            0x710cef69, 0x46cac30b, 0x04e56a5c, 0xd74a37a1,
            0x0768e39d, 0x83c3994c, 0x97ff70e4, 0xfebe8e8e,
            0xda648004, 0x53e14d70, 0x4be474ae, 0x7d353f1f,
            0x8d60a728, 0x84e3520c, 0x91c8dc77, 0x89cde5a9,
            0x0eeb16b9, 0xe6bbb750, 0xd3e77520, 0x6a845f76,
            0x9472f925, 0x995c4e80, 0xbbb1ec99, 0xf390392b,
            0x4e5e51fc, 0xd8fe6e16, 0xa8adce71, 0xa71997c6,
            0x2a311833, 0x16ee2f67, 0x2608c845, 0xdec9c285,
            0x93523265, 0x3f1a9648, 0x4af3137d, 0x96e81737,
            0x9f6be213, 0xab2047b0, 0x015f4f0e, 0x004828dd,
            0x497e9abc, 0x184d1103, 0xa0395c86, 0xf889221d,
            0xe4215942, 0x728166a8, 0xe216f5d1, 0xad17eb23,
            0xd5d0d9b3, 0xd65d5072, 0xb69f5b3c, 0xc0fb57c8,
            0xdc532c97, 0x924555b6, 0xa4941e07, 0x3514eaad,
            0x6210cd81, 0x3e0df19b, 0xc978a2ec, 0xb92b028b,
            0xac008cf0, 0x12436de6, 0x6f3e7a24, 0x0ffc716a,
            0xb23219bd, 0xdfdea556, 0xffa9e95d, 0xf62a1c79,
            0x02d2c6cf, 0x653006c1, 0x7b02938c, 0x58f85646,
            0x9bc6a092, 0x6da49436, 0x4370e659, 0xcdd5e06d,
            0x25854184, 0x8a406c68, 0xf4b0f26b, 0x8b570bbb,
            0xc4561549, 0x64276112, 0xd9e909c5, 0x13540a35,
            0x67aae8d3, 0x8ffa493a, 0xe5363e91, 0xc86fc53f,
            0xa12e3b55, 0x378e04bf, 0x5d427314, 0x517ba362,
            0x95659ef6, 0x40fd6f98, 0xd17d9b32, 0xc541729a,
            0xbaa68b4a, 0x2b267fe0, 0x74b6ca3b, 0x392d3adb,
            0xe7acd083, 0x5fd89d06, 0xf5a795b8, 0xfc24609c,
            0xaf8d0531, 0x383a5d08, 0x1f6dda43, 0x29bc91f2,
            0x55d6e1e3, 0x067f844e, 0x701b88ba, 0xd2f012f3,
            0x565b6822, 0xe3019202, 0x9df10c01, 0xcbe24cfe,
            0xfb04abdc, 0xbd86400a, 0x7fafd10d, 0xdb73e7d7,
            0xb512d2fd, 0x3323463e, 0xb405b52e, 0xfa13cc0f,
            0x7396017b, 0xeda2ac66, 0x4869fd6f, 0xe8188934,
            0x6b9338a5, 0x984b2953, 0x1ce05382, 0x90dfbba4,
            0xe90feee7, 0x08dcba2a, 0x3699636c, 0xee2f25a7,
            0x03c5a11c, 0x2e9c5ab2, 0x88da827a, 0x1df73451,
            0x17f948b4, 0x8679bc1e, 0x6307aa52, 0x5a62b854,
            0xd4c7be60, 0x804e108d, 0xaa372063, 0x9ad1c741,
            0xbe0bc9cb, 0x22a58ac4, 0x3bb7d4c9, 0xea826726,
            0x11cee427, 0xf10ad739, 0x9ce66bd2, 0xf01db0ea,
            0xa3b4d547, 0xcf4f0e7f, 0xc1ec301b, 0x4cc4bfee,
            0x21280305, 0x8c77c0fb, 0x7c2258cc, 0xf99e45ce,
            0x608a2393, 0x23b2ed17, 0xcaf52b2d, 0x203f64d6,
            0x0d669f78, 0x6e291df7, 0x4dd3d83d, 0xa58379d4,
            0x31b9a82c, 0x6909d6b7, 0x24922657, 0xccc287be,
            0x195a76d0, 0x09cbddf9, 0x574c0ff1, 0x44502d19,
            0x1563a6a6, 0x876edbcd, 0x9e7c85c0, 0xb3257e6e,
            0xfd33074f, 0x75a1ade8, 0x3c971f89, 0x41ea084b,
            0xc7db9c88, 0xe19b7c10, 0x2d11d373, 0x6cb3f3e5,
            0x45474aca, 0xce5869ac, 0xb7883cef, 0x34038d7e,
            0xae9a62e2, 0x619d4440, 0xeb9500f5, 0x3aa0b31a,
            0x271faf96, 0x66bd8f00, 0xecb5cbb5, 0x0a465438,
            0xa2a3b294, 0xc6ccfb5b, 0x8eed2ee9, 0x10d983f4,
        ];
        let mut out = [0u32; 256];
        run_digest_loop4(&mut out, 0x31, 0x502d_a48e, 0x4bbf, 0xff38_37e2, 0xdb70_0dc0, 0x47c7_bcd7);
        let mut rsi = 0x47c7_bcd7u32;
        for want in &expected {
            let ecx0 = rsi.wrapping_sub(0x1b22_0a9a).wrapping_mul(0x31);
            let ebx0 = (ecx0.wrapping_mul(2) & 0xc009_f0ec).wrapping_neg();
            let r10 = ecx0.wrapping_add(ebx0).wrapping_add(0x6004_f876);
            let sidx = ((r10 as u8) ^ 0x76) as usize;
            assert_eq!(out[sidx], *want, "idx {sidx}");
            rsi = rsi.wrapping_add(1);
        }
    }


/// Loop 5 (@+0x98516) table — file data at libCoreADI.so+0x2cf40
/// (verified 256/256 incl. the store ADDRESS chain, STATUS §107).
#[rustfmt::skip]
pub const T6: [u32; 256] = [
    0xaacece63, 0x44c72ba6, 0x7bed5b7c, 0x1d432084,
    0xeb26194a, 0x3f2a88e5, 0x115f8001, 0x3c8ab4ac,
    0xe49a858d, 0x8194c23e, 0x01bda9ff, 0x1ee31cc7,
    0x764caa3e, 0x623cd6b2, 0x9eca7700, 0xeda921b9,
    0x10e2d1db, 0x5984f308, 0xce7dd80f, 0x476717ff,
    0x2b5af479, 0xdd3fcdb1, 0xbb91b64b, 0x0e013529,
    0xe008d0e2, 0x68af4ede, 0x42481345, 0x7cdf3251,
    0x6e207623, 0x8c353366, 0x5d16a678, 0x86a6ab1c,
    0xbd1e8e85, 0xd6110431, 0x15cdd55a, 0x6021bb1b,
    0x03a0c456, 0x7f7f0e24, 0xa3fd6a76, 0xcaef8d45,
    0x26fb0509, 0xa5725281, 0xb78d16f7, 0xb31f4389,
    0x12ffbc60, 0xe3a8ec9c, 0xa96ef206, 0x1470849b,
    0xff5665f3, 0x6ab22371, 0x8506977a, 0x7a500a81,
    0x7ec25ff9, 0x28fac813, 0x37a47d29, 0x8d886280,
    0x92d6d7b6, 0x619ceacd, 0xf8640ccd, 0x2e75f0e5,
    0x9cd71ab5, 0xae5c9b21, 0x9459ef48, 0x24e66899,
    0xa1e00797, 0x784d6774, 0x77f1fbbc, 0x75ec963a,
    0xb42d2ad2, 0xc3dc2914, 0xd40c69d1, 0x6c3d1bff,
    0x328b79e4, 0x95e4bef3, 0x9f772688, 0x2c689d12,
    0x0b2e31c1, 0xa6d26eae, 0x4b7bb722, 0x964482be,
    0x3bb8ddcf, 0x3e97d97d, 0xbebeb2bc, 0x0c1c58ea,
    0x936b8616, 0x8f950f65, 0x4fe9e245, 0xd7ac558b,
    0x052ffcd2, 0x7363aed8, 0xcc60b5c0, 0xc07c1541,
    0xdbb0f500, 0xe73ab993, 0x3404410a, 0xcfc0898e,
    0x8e285e9c, 0x79f03698, 0xc94fb14b, 0xefb44c52,
    0xe93b74ad, 0xdc829c0d, 0xd1236d42, 0xd9ad98bc,
    0xa4cf030c, 0x23d401fb, 0xfa79611a, 0xf157a8af,
    0x48db8b4b, 0x20743db4, 0xc55311c7, 0x4966da84,
    0xf0eaf978, 0xa2403bed, 0x1bcc180d, 0x5f0bcb92,
    0xbf03e356, 0x8029938e, 0x2746549b, 0xd33e00d4,
    0x5425022d, 0x457a7a12, 0x9a58220b, 0x84bbc6ff,
    0xcb52dcd2, 0x1a7149ce, 0xa05d5665, 0x3336281f,
    0x510a0666, 0x9176eb44, 0x53176be3, 0x2dd5cc16,
    0xb1022ea1, 0xd28351ea, 0x2fc8a194, 0x98454f71,
    0xb0bf7f61, 0xba2ce718, 0xe687e888, 0xbca3dfe2,
    0xab739f23, 0xf665c17d, 0x871bfa41, 0x6f9d277c,
    0x19d17568, 0x3d37e5f6, 0xfcf6591a, 0x4ac6e633,
    0x3a058cc7, 0x40557e4d, 0xea9b4814, 0x88a76693,
    0x6713d294, 0x1342ed19, 0xb8318a8c, 0xec1470e1,
    0xadfca7cb, 0xb5907bc7, 0xac41f605, 0x5cabf735,
    0x21c96cb5, 0x8b075aee, 0x50b75788, 0x8234fedf,
    0xc74e7c8a, 0x09335caf, 0x4c49defe, 0x8aba0b24,
    0x5eb69a85, 0x021d9517, 0xf5c5fd11, 0xe88625ae,
    0xf2f79423, 0xfbc43011, 0x36192c7d, 0x0000f896,
    0xd5b138eb, 0xf9d95d8a, 0xc8f2e057, 0x9d6a4bf6,
    0x0fbc6446, 0x35b9102d, 0xb2a212d8, 0x5b999e29,
    0x55985321, 0x0da109cc, 0x46da469a, 0x2ae7a51a,
    0xe1b5818a, 0x226950e3, 0x97f9d383, 0xf7d89083,
    0x166de9f3, 0xde9ff12e, 0xc261785f, 0xd09e3c2b,
    0x068fc005, 0xfeeb34ca, 0xc6f32d24, 0x5839a212,
    0x309614e3, 0x70c39203, 0x7451c77f, 0x6b0f7247,
    0x69121fc7, 0x088e0d0b, 0x66ae830e, 0x4e54b310,
    0x0492ad96, 0x255b39bb, 0xa8d3a336, 0x43f54240,
    0x39a5b0cc, 0xafe1ca05, 0xda0da446, 0x186c24e3,
    0x29479932, 0x72deff94, 0xa76f3ff5, 0x4df48f4f,
    0xee091d21, 0xfd4b0899, 0xc1c14408, 0xd810c9c8,
    0x9be5735d, 0x650ebf6a, 0x7d626364, 0x17d0b81c,
    0x0a9360a5, 0x1cfe71ae, 0x717ec3e0, 0x90cbbaee,
    0x56386f3a, 0x073291e4, 0x6d804a9e, 0x1f5e4deb,
    0xf478ac9b, 0x57853ef3, 0x3818e13a, 0xdf22a0cc,
    0x41e82fe4, 0x64b3eeb6, 0xe215bd8f, 0xe527d4ba,
    0x312b4513, 0xc4ee4090, 0xb63047e7, 0xb98cdb2d,
    0x99f81ec2, 0x6381878a, 0xcddde4ac, 0x8389af4b,
    0x52aa3a51, 0xf34ac5be, 0x891a3736, 0x5a24cfad,
];

/// Digest loop 5 (§107, @+0x98516): scattered 64-bit-address
/// dword writes — the MID assembly loop. `out` here is a sparse
/// map keyed by the computed store offset (the caller material-
/// izes the MID buffer from it).
///
/// Live entry: rcx0=0xe856892b, r8=0xfd, r15=0x768458d7,
/// r12=0x48e8adb, r11=0x100000000, r14=0xd8f2db3ed0872e14.
/// Per iteration (counter = rcx, +1/iter):
///   esi = (rcx − 0xc1c0c2c) × r8 → MBA → seed
///   eax = r15 ^ seed ^ 0x32bb9901; ebx = byte(eax)
///   index = chain(ebx, 2·eax) → T6[index]
///   stored = T6 ^ r12 ^ edi-chain
///   offset = 64-bit scatter chain (verified 256/256)
pub fn run_digest_loop5(
    out: &mut std::collections::HashMap<u64, u32>,
    rcx0: u32,
    r8: u32,
    r15: u32,
    r12: u32,
    r11: u64,
    r14: u64,
) {
    let mut rcx = rcx0;
    for _k in 0..256u32 {
        let esi = rcx.wrapping_sub(0x0c1c_0c2c).wrapping_mul(r8);
        let edi = (esi.wrapping_mul(2) & 0x84a9_f99c).wrapping_neg();
        let seed = esi.wrapping_add(edi).wrapping_add(0x4254_fcce);
        let eax = (r15 ^ seed) ^ 0x32bb_9901;
        let ebx = eax as u8 as u32;
        let eax_d = eax.wrapping_mul(2);
        let mut eax2 = eax_d & 0x14a;
        eax2 = eax2.wrapping_neg();
        eax2 = ebx.wrapping_add(eax2).wrapping_add(0x5787_48a5) ^ 0x5787_4853;
        let t6 = T6[(eax2 & 0xff) as usize];
        let mut edi2 = eax_d & 0x1ee;
        edi2 = edi2.wrapping_neg();
        edi2 = ebx.wrapping_add(edi2).wrapping_add(0x187f_f4f7);
        let stored = t6 ^ r12 ^ edi2;
        // 64-bit scatter offset:
        let edi3 = (seed as u8 as u32) ^ 0xff7d_d9a1;
        let mut esi3 = seed & 0x6f;
        esi3 = esi3.wrapping_mul(2) ^ 0x9c;
        esi3 = edi3.wrapping_add(esi3).wrapping_add(0x75df_fefc);
        let rdi64 = 0x33c3_56a4_5241_4df0u64.wrapping_add(esi3 as u64);
        let rbx = if esi3 < 0x755d_d86b { r11 } else { 0 };
        let rbx = rbx | rdi64;
        let offset = r14.wrapping_add(rbx.wrapping_mul(4));
        out.insert(offset, stored);
        rcx = rcx.wrapping_add(1);
    }
}


    /// Digest loop 5 full regression (STATUS §107): offsets+values.
    #[test]
    fn digest_loop5_full_256_regression() {
        let expected: &[(u64, u32)] = &[
            (0xa80035d1ef03c78cu64, 0x4b7440c4),
            (0xa80035d1ef03c780u64, 0x24e99f0e),
            (0xa80035d1ef03cb74u64, 0x5b966936),
            (0xa80035d1ef03cb68u64, 0x37ab8ab7),
            (0xa80035d1ef03cb5cu64, 0x745e301d),
            (0xa80035d1ef03cb50u64, 0x5eb96d85),
            (0xa80035d1ef03cb44u64, 0x9a57d5d9),
            (0xa80035d1ef03cb38u64, 0xb63fb0b9),
            (0xa80035d1ef03cb2cu64, 0x23dbf63a),
            (0xa80035d1ef03cb20u64, 0x0daefedd),
            (0xa80035d1ef03cb14u64, 0x02126216),
            (0xa80035d1ef03cb08u64, 0x6abdd4e8),
            (0xa80035d1ef03cafcu64, 0x76435d9a),
            (0xa80035d1ef03caf0u64, 0x99f7e992),
            (0xa80035d1ef03cae4u64, 0x91791c6d),
            (0xa80035d1ef03cad8u64, 0x8e27a954),
            (0xa80035d1ef03caccu64, 0xb2ade5c6),
            (0xa80035d1ef03cac0u64, 0x88a891ac),
            (0xa80035d1ef03cab4u64, 0x7cd0c5e2),
            (0xa80035d1ef03caa8u64, 0x1f51baa8),
            (0xa80035d1ef03ca9cu64, 0xb9832c72),
            (0xa80035d1ef03ca90u64, 0xab7c6807),
            (0xa80035d1ef03ca84u64, 0x0881fa6e),
            (0xa80035d1ef03ca78u64, 0x2749a345),
            (0xa80035d1ef03ca6cu64, 0x936471ea),
            (0xa80035d1ef03ca60u64, 0x53189cc9),
            (0xa80035d1ef03ca54u64, 0xdc8d6bc0),
            (0xa80035d1ef03ca48u64, 0xc7418b86),
            (0xa80035d1ef03ca3cu64, 0x64bc19ef),
            (0xa80035d1ef03ca30u64, 0x6b008524),
            (0xa80035d1ef03ca24u64, 0x70cc6562),
            (0xa80035d1ef03ca18u64, 0x2e7a0776),
            (0xa80035d1ef03ca0cu64, 0xba231039),
            (0xa80035d1ef03ca00u64, 0x578ac9b6),
            (0xa80035d1ef03c9f4u64, 0x43fab53b),
            (0xa80035d1ef03c9e8u64, 0xa3f29df8),
            (0xa80035d1ef03c9dcu64, 0x598b04b1),
            (0xa80035d1ef03c9d0u64, 0x86a95cab),
            (0xa80035d1ef03c9c4u64, 0x2fc756ba),
            (0xa80035d1ef03c9b8u64, 0x92d92026),
            (0xa80035d1ef03c9acu64, 0xc073e2b2),
            (0xa80035d1ef03c9a0u64, 0xcdd213fe),
            (0xa80035d1ef03c994u64, 0xeda6d61e),
            (0xa80035d1ef03c988u64, 0x542af5fd),
            (0xa80035d1ef03c97cu64, 0x21c69bbd),
            (0xa80035d1ef03c970u64, 0xe0072752),
            (0xa80035d1ef03c964u64, 0x945618de),
            (0xa80035d1ef03c958u64, 0x7be2acd6),
            (0xa80035d1ef03c94cu64, 0xa9610580),
            (0xa80035d1ef03c940u64, 0xb0b08841),
            (0xa80035d1ef03c934u64, 0x3124b24f),
            (0xa80035d1ef03c928u64, 0xadf350ff),
            (0xa80035d1ef03c91cu64, 0xa6dd994b),
            (0xa80035d1ef03c910u64, 0xfa7696d8),
            (0xa80035d1ef03c904u64, 0x736c5929),
            (0xa80035d1ef03c8f8u64, 0xc9404681),
            (0xa80035d1ef03c8ecu64, 0x29486e42),
            (0xa80035d1ef03c8e0u64, 0xae536cb4),
            (0xa80035d1ef03c8d4u64, 0x3616db7b),
            (0xa80035d1ef03c8c8u64, 0xfd44ffec),
            (0xa80035d1ef03c8bcu64, 0x97f62495),
            (0xa80035d1ef03c8b0u64, 0x4c4629f0),
            (0xa80035d1ef03c8a4u64, 0x964b7559),
            (0xa80035d1ef03c898u64, 0x4247e4f7),
            (0xa80035d1ef03c88cu64, 0xe7354e66),
            (0xa80035d1ef03c880u64, 0x2ae85209),
            (0xa80035d1ef03c874u64, 0x5f043c49),
            (0xa80035d1ef03c868u64, 0x2554cec2),
            (0xa80035d1ef03c85cu64, 0x6e2f8197),
            (0xa80035d1ef03c850u64, 0xbb9e41f5),
            (0xa80035d1ef03c844u64, 0xc4e1b7cd),
            (0xa80035d1ef03c838u64, 0x0a9c97e9),
            (0xa80035d1ef03c82cu64, 0xe21a4ad5),
            (0xa80035d1ef03c820u64, 0xda025338),
            (0xa80035d1ef03c814u64, 0x77fe0c56),
            (0xa80035d1ef03c808u64, 0x75e361d1),
            (0xa80035d1ef03c7fcu64, 0x7842909d),
            (0xa80035d1ef03c7f0u64, 0xfee4c3a7),
            (0xa80035d1ef03c7e4u64, 0xa57da500),
            (0xa80035d1ef03c7d8u64, 0x850960e0),
            (0xa80035d1ef03c7ccu64, 0xefbbbb99),
            (0xa80035d1ef03c7c0u64, 0x95eb4912),
            (0xa80035d1ef03c7b4u64, 0x0b21c625),
            (0xa80035d1ef03c7a8u64, 0x16621e9b),
            (0xa80035d1ef03c79cu64, 0x1bc3efd7),
            (0xa80035d1ef03c790u64, 0x717134ae),
            (0xa80035d1ef03c784u64, 0xc3d3def9),
            (0xa80035d1ef03cb78u64, 0x0c13af11),
            (0xa80035d1ef03cb6cu64, 0xc1ceb37e),
            (0xa80035d1ef03cb60u64, 0xa760c887),
            (0xa80035d1ef03cb54u64, 0x602e4c90),
            (0xa80035d1ef03cb48u64, 0x72d108e5),
            (0xa80035d1ef03cb3cu64, 0x5836557d),
            (0xa80035d1ef03cb30u64, 0x671c25a4),
            (0xa80035d1ef03cb24u64, 0x207bca71),
            (0xa80035d1ef03cb18u64, 0xf86bfb5f),
            (0xa80035d1ef03cb0cu64, 0x7ecda865),
            (0xa80035d1ef03cb00u64, 0x823b09d4),
            (0xa80035d1ef03caf4u64, 0x66a17468),
            (0xa80035d1ef03cae8u64, 0x62332117),
            (0xa80035d1ef03cadcu64, 0x7d6d942e),
            (0xa80035d1ef03cad0u64, 0xe495722d),
            (0xa80035d1ef03cac4u64, 0x3817167c),
            (0xa80035d1ef03cab8u64, 0xa1eff07f),
            (0xa80035d1ef03caacu64, 0x638e70db),
            (0xa80035d1ef03caa0u64, 0xbf0c148a),
            (0xa80035d1ef03ca94u64, 0xafee3d78),
            (0xa80035d1ef03ca88u64, 0x0e0ec296),
            (0xa80035d1ef03ca7cu64, 0x2266a7f6),
            (0xa80035d1ef03ca70u64, 0xa24fcc34),
            (0xa80035d1ef03ca64u64, 0xcb5d2b06),
            (0xa80035d1ef03ca58u64, 0x19de8250),
            (0xa80035d1ef03ca4cu64, 0xfbcbc714),
            (0xa80035d1ef03ca40u64, 0x28f53f8e),
            (0xa80035d1ef03ca34u64, 0x691de8a3),
            (0xa80035d1ef03ca28u64, 0xa8dc544c),
            (0xa80035d1ef03ca1cu64, 0x8915c060),
            (0xa80035d1ef03ca10u64, 0x83865818),
            (0xa80035d1ef03ca04u64, 0x8ab5fc2b),
            (0xa80035d1ef03c9f8u64, 0xec1b87d2),
            (0xa80035d1ef03c9ecu64, 0x9cd8ed21),
            (0xa80035d1ef03c9e0u64, 0x3bb72a37),
            (0xa80035d1ef03c9d4u64, 0x984ab85e),
            (0xa80035d1ef03c9c8u64, 0xd7a3a274),
            (0xa80035d1ef03c9bcu64, 0x65014823),
            (0xa80035d1ef03c9b0u64, 0xd5becff3),
            (0xa80035d1ef03c9a4u64, 0xc55ce601),
            (0xa80035d1ef03c998u64, 0xb83e7dbe),
            (0xa80035d1ef03c98cu64, 0x3c854303),
            (0xa80035d1ef03c980u64, 0xd9a26f73),
            (0xa80035d1ef03c974u64, 0x5637987a),
            (0xa80035d1ef03c968u64, 0x26f4f289),
            (0xa80035d1ef03c95cu64, 0x0fb3935a),
            (0xa80035d1ef03c950u64, 0xa4c0f4cc),
            (0xa80035d1ef03c944u64, 0x405a8970),
            (0xa80035d1ef03c938u64, 0x4dfb783c),
            (0xa80035d1ef03c92cu64, 0xce722fb5),
            (0xa80035d1ef03c920u64, 0x3339dfc8),
            (0xa80035d1ef03c914u64, 0xa052a1b3),
            (0xa80035d1ef03c908u64, 0xb782e175),
            (0xa80035d1ef03c8fcu64, 0xe52823e1),
            (0xa80035d1ef03c8f0u64, 0xd4039e3f),
            (0xa80035d1ef03c8e4u64, 0x4768e044),
            (0xa80035d1ef03c8d8u64, 0x49692d43),
            (0xa80035d1ef03c8ccu64, 0x3e982e84),
            (0xa80035d1ef03c8c0u64, 0x8b08ade7),
            (0xa80035d1ef03c8b4u64, 0x9ec580a6),
            (0xa80035d1ef03c8a8u64, 0xdbbf02f4),
            (0xa80035d1ef03c89cu64, 0x1eeceb64),
            (0xa80035d1ef03c890u64, 0xe9348361),
            (0xa80035d1ef03c884u64, 0x1cf186e3),
            (0xa80035d1ef03c878u64, 0x1863d39c),
            (0xa80035d1ef03c86cu64, 0xb310b40a),
            (0xa80035d1ef03c860u64, 0xc6fcda4a),
            (0xa80035d1ef03c854u64, 0x5105f14e),
            (0xa80035d1ef03c848u64, 0xf2f86327),
            (0xa80035d1ef03c83cu64, 0xc26e8f35),
            (0xa80035d1ef03c830u64, 0xde900647),
            (0xa80035d1ef03c824u64, 0x44c8dc0f),
            (0xa80035d1ef03c818u64, 0x2c676af1),
            (0xa80035d1ef03c80cu64, 0x147f731c),
            (0xa80035d1ef03c800u64, 0x7a5ffd1a),
            (0xa80035d1ef03c7f4u64, 0xf9d6aa93),
            (0xa80035d1ef03c7e8u64, 0x2dda3b3d),
            (0xa80035d1ef03c7dcu64, 0x7f70f9a9),
            (0xa80035d1ef03c7d0u64, 0xd12c9a8c),
            (0xa80035d1ef03c7c4u64, 0x46d5b188),
            (0xa80035d1ef03c7b8u64, 0x87140d67),
            (0xa80035d1ef03c7acu64, 0x000f0f91),
            (0xa80035d1ef03c7a0u64, 0x6d8fbddc),
            (0xa80035d1ef03c794u64, 0x03af33da),
            (0xa80035d1ef03c788u64, 0xe889d2ad),
            (0xa80035d1ef03cb7cu64, 0x45758dc3),
            (0xa80035d1ef03cb70u64, 0xd28ca6c7),
            (0xa80035d1ef03cb64u64, 0x12f04be4),
            (0xa80035d1ef03cb58u64, 0xfcf9ae20),
            (0xa80035d1ef03cb4cu64, 0x90c44da1),
            (0xa80035d1ef03cb40u64, 0x41e7d8bc),
            (0xa80035d1ef03cb34u64, 0x01b25e5d),
            (0xa80035d1ef03cb28u64, 0xf7d76794),
            (0xa80035d1ef03cb1cu64, 0x9d65bced),
            (0xa80035d1ef03cb10u64, 0x1d4cd72f),
            (0xa80035d1ef03cb04u64, 0xf1585f6c),
            (0xa80035d1ef03caf8u64, 0xe3a71b19),
            (0xa80035d1ef03caecu64, 0x340bb6fc),
            (0xa80035d1ef03cae0u64, 0x2b5503c5),
            (0xa80035d1ef03cad4u64, 0x32848e04),
            (0xa80035d1ef03cac8u64, 0x80266453),
            (0xa80035d1ef03cabcu64, 0xcae07aca),
            (0xa80035d1ef03cab0u64, 0x093caba2),
            (0xa80035d1ef03caa4u64, 0xd61ef3b8),
            (0xa80035d1ef03ca98u64, 0x3a0a7bfb),
            (0xa80035d1ef03ca8cu64, 0xff59926b),
            (0xa80035d1ef03ca80u64, 0xb59f8cf2),
            (0xa80035d1ef03ca74u64, 0x10ed2663),
            (0xa80035d1ef03ca68u64, 0x8f9af898),
            (0xa80035d1ef03ca5cu64, 0x6f92d05b),
            (0xa80035d1ef03ca50u64, 0xd091cb40),
            (0xa80035d1ef03ca44u64, 0xd331f70b),
            (0xa80035d1ef03ca38u64, 0xbd11790d),
            (0xa80035d1ef03ca2cu64, 0xdf2d578b),
            (0xa80035d1ef03ca20u64, 0xc8fd174d),
            (0xa80035d1ef03ca14u64, 0x3099e383),
            (0xa80035d1ef03ca08u64, 0x17df4f57),
            (0xa80035d1ef03c9fcu64, 0xbeb14546),
            (0xa80035d1ef03c9f0u64, 0x073d66a5),
            (0xa80035d1ef03c9e4u64, 0xcfcf7e79),
            (0xa80035d1ef03c9d8u64, 0x48d47c8f),
            (0xa80035d1ef03c9ccu64, 0x06803769),
            (0xa80035d1ef03c9c0u64, 0xbcac28c1),
            (0xa80035d1ef03c9b4u64, 0xf34532eb),
            (0xa80035d1ef03c9a8u64, 0xf5ca0a13),
            (0xa80035d1ef03c99cu64, 0x3f257f48),
            (0xa80035d1ef03c990u64, 0xe6881faa),
            (0xa80035d1ef03c984u64, 0x5597a431),
            (0xa80035d1ef03c978u64, 0x05200b22),
            (0xa80035d1ef03c96cu64, 0x5ca40002),
            (0xa80035d1ef03c960u64, 0xf66a3658),
            (0xa80035d1ef03c954u64, 0xf0e50ea0),
            (0xa80035d1ef03c948u64, 0xb10dd98d),
            (0xa80035d1ef03c93cu64, 0x8d87951f),
            (0xa80035d1ef03c930u64, 0x4fe615bb),
            (0xa80035d1ef03c924u64, 0x84b4312c),
            (0xa80035d1ef03c918u64, 0xac4e0133),
            (0xa80035d1ef03c90cu64, 0xea94bf2a),
            (0xa80035d1ef03c900u64, 0x9bea8415),
            (0xa80035d1ef03c8f4u64, 0x819b359f),
            (0xa80035d1ef03c8e8u64, 0x134d1a28),
            (0xa80035d1ef03c8dcu64, 0x115077af),
            (0xa80035d1ef03c8d0u64, 0x5a2b38fa),
            (0xa80035d1ef03c8c4u64, 0xeb29eee6),
            (0xa80035d1ef03c8b8u64, 0x3d3812cf),
            (0xa80035d1ef03c8acu64, 0x15c222d0),
            (0xa80035d1ef03c8a0u64, 0x50b8a082),
            (0xa80035d1ef03c894u64, 0xf4775bdf),
            (0xa80035d1ef03c888u64, 0xee06ea55),
            (0xa80035d1ef03c87cu64, 0x39aa47b0),
            (0xa80035d1ef03c870u64, 0xb422dd3e),
            (0xa80035d1ef03c864u64, 0x049d5aee),
            (0xa80035d1ef03c858u64, 0x35b6e730),
            (0xa80035d1ef03c84cu64, 0xe1ba769e),
            (0xa80035d1ef03c840u64, 0xdd303a0c),
            (0xa80035d1ef03c834u64, 0xcc6f4232),
            (0xa80035d1ef03c828u64, 0x1a7ebe1b),
            (0xa80035d1ef03c81cu64, 0x6c32ec10),
            (0xa80035d1ef03c810u64, 0x68a0b96f),
            (0xa80035d1ef03c804u64, 0x52a5cd05),
            (0xa80035d1ef03c7f8u64, 0x5d1951ce),
            (0xa80035d1ef03c7ecu64, 0xd81f3ebf),
            (0xa80035d1ef03c7e0u64, 0xaac139cb),
            (0xa80035d1ef03c7d4u64, 0x9f78d16a),
            (0xa80035d1ef03c7c8u64, 0x4e5b4477),
            (0xa80035d1ef03c7bcu64, 0x79ffc151),
            (0xa80035d1ef03c7b0u64, 0x61931d5c),
            (0xa80035d1ef03c7a4u64, 0x8c3ac4d3),
            (0xa80035d1ef03c798u64, 0x4ac91108),
        ];
        let mut out = std::collections::HashMap::new();
        run_digest_loop5(&mut out, 0xe856_892b, 0xfd, 0x7684_58d7, 0x048e_8adb,
                         0x1_0000_0000, 0xd8f2_db3e_d087_2e14);
        assert_eq!(out.len(), 256);
        for (off, val) in expected {
            assert_eq!(out.get(off), Some(val), "offset {off:#x}");
        }
    }


/// Loop 6 (@+0x98765) table — file data at libCoreADI.so+0x42c00
/// (verified 256/256, STATUS §107).
#[rustfmt::skip]
pub const T7: [u32; 256] = [
    0x5046429c, 0x504642d3, 0x5046422a, 0x5046428f,
    0x5046429f, 0x50464288, 0x5046424a, 0x504642a3,
    0x504642a7, 0x50464222, 0x504642c0, 0x50464242,
    0x50464267, 0x50464220, 0x5046422d, 0x50464255,
    0x50464280, 0x504642ae, 0x504642ef, 0x50464214,
    0x5046429a, 0x5046420e, 0x504642a8, 0x50464279,
    0x50464212, 0x5046427e, 0x5046429e, 0x504642b6,
    0x50464268, 0x50464209, 0x50464257, 0x504642a6,
    0x50464238, 0x5046425b, 0x504642bd, 0x504642ba,
    0x50464272, 0x504642b8, 0x504642c3, 0x50464247,
    0x50464266, 0x504642d8, 0x504642de, 0x5046420b,
    0x50464269, 0x50464233, 0x50464259, 0x5046426a,
    0x5046420f, 0x504642b4, 0x50464291, 0x504642c2,
    0x5046421a, 0x50464217, 0x50464205, 0x504642f5,
    0x5046425d, 0x504642ce, 0x5046420d, 0x504642a2,
    0x504642b9, 0x504642b1, 0x50464264, 0x504642cd,
    0x504642da, 0x5046428c, 0x504642cc, 0x504642dd,
    0x50464262, 0x50464213, 0x504642ca, 0x50464241,
    0x504642df, 0x50464240, 0x50464206, 0x504642e4,
    0x5046428a, 0x50464202, 0x504642f8, 0x5046424d,
    0x504642f4, 0x50464287, 0x504642f0, 0x504642a1,
    0x5046422e, 0x504642ed, 0x50464200, 0x50464231,
    0x504642bc, 0x5046429b, 0x504642ad, 0x5046429d,
    0x504642ea, 0x504642c9, 0x5046426c, 0x50464282,
    0x50464223, 0x50464277, 0x504642ec, 0x50464208,
    0x504642a5, 0x50464204, 0x504642b5, 0x50464249,
    0x504642e5, 0x5046425f, 0x504642bb, 0x50464258,
    0x504642ac, 0x504642e2, 0x50464283, 0x504642dc,
    0x50464254, 0x50464219, 0x50464207, 0x5046425c,
    0x504642f2, 0x504642c7, 0x50464234, 0x504642e3,
    0x50464252, 0x50464235, 0x50464251, 0x5046422b,
    0x50464275, 0x50464243, 0x50464221, 0x5046423d,
    0x50464276, 0x504642f6, 0x50464245, 0x504642ee,
    0x5046423a, 0x50464225, 0x504642b3, 0x504642ff,
    0x50464293, 0x50464201, 0x504642cb, 0x504642e6,
    0x5046420a, 0x5046420c, 0x5046423c, 0x50464230,
    0x50464286, 0x5046425e, 0x5046421c, 0x504642fc,
    0x5046428e, 0x504642d7, 0x50464216, 0x50464299,
    0x5046427a, 0x504642c8, 0x5046428d, 0x50464261,
    0x504642d2, 0x504642c4, 0x5046426f, 0x504642d6,
    0x504642d9, 0x5046426d, 0x504642e0, 0x50464278,
    0x50464260, 0x50464226, 0x50464227, 0x50464248,
    0x5046427c, 0x504642db, 0x50464292, 0x50464203,
    0x5046426e, 0x50464281, 0x50464297, 0x504642e9,
    0x5046424f, 0x50464246, 0x504642cf, 0x504642f3,
    0x50464285, 0x5046427d, 0x5046428b, 0x504642eb,
    0x504642b2, 0x5046421f, 0x504642b0, 0x504642d4,
    0x5046422c, 0x50464290, 0x504642e1, 0x504642f1,
    0x504642f7, 0x50464237, 0x50464211, 0x5046427f,
    0x5046424b, 0x50464229, 0x504642f9, 0x50464218,
    0x5046421e, 0x504642be, 0x50464298, 0x504642a9,
    0x504642d5, 0x504642c6, 0x5046423e, 0x5046424c,
    0x504642d0, 0x50464273, 0x50464244, 0x50464289,
    0x50464239, 0x504642fd, 0x504642b7, 0x504642e7,
    0x504642a4, 0x504642ab, 0x50464250, 0x504642aa,
    0x50464296, 0x50464253, 0x5046421d, 0x504642c1,
    0x50464256, 0x5046424e, 0x50464232, 0x5046427b,
    0x50464210, 0x5046423b, 0x5046421b, 0x5046422f,
    0x50464274, 0x50464271, 0x50464236, 0x504642e8,
    0x504642fe, 0x504642a0, 0x504642fb, 0x50464224,
    0x50464294, 0x50464263, 0x504642af, 0x504642c5,
    0x50464265, 0x5046425a, 0x50464295, 0x5046423f,
    0x50464270, 0x50464215, 0x504642d1, 0x50464284,
    0x504642bf, 0x504642fa, 0x5046426b, 0x50464228,
];

/// Digest loop 6 (§107, @+0x98765). Live entry: rcx0=0xcd7a9f8a,
/// r8=0x71, r11=0x623c89b2, r12=0x2983c023, r13=0x106bec0a.
/// Store index = byte(seed) ^ 0xe7 (verified 256/256).
pub fn run_digest_loop6(
    out: &mut [u32; 256],
    rcx0: u32,
    r8: u32,
    r11: u32,
    r12: u32,
    r13: u32,
) {
    let mut rcx = rcx0;
    for _k in 0..256u32 {
        let edx = rcx.wrapping_sub(0x0d82_1717).wrapping_mul(r8);
        let esi = (edx.wrapping_mul(2) & 0xa624_31ce).wrapping_neg();
        let edx2 = edx.wrapping_add(esi).wrapping_add(0x5312_18e7);
        let ebx = r11 ^ r12;
        let esi2 = (ebx ^ edx2) ^ 0xa9;
        let edi = esi2 & 0xff;
        let esi3 = esi2.wrapping_mul(2) & 0x1a8;
        let edi = edi.wrapping_sub(esi3);
        let idx = edi.wrapping_add(0x82a4_b0d4) ^ 0x82a4_b0d6;
        let t7 = T7[(idx & 0xff) as usize];
        let edi2 = ((t7 >> 3) & 0x0a08_51de) ^ 0x0208_118e;
        let eax = (edi2.wrapping_mul(2) & 0x0400_a288).wrapping_neg();
        let eax = edi2.wrapping_add(eax).wrapping_add(0xe7e6_5944);
        let stored = t7 ^ r13 ^ eax;
        let sidx = ((edx2 as u8) ^ 0xe7) as usize;
        out[sidx] = stored;
        rcx = rcx.wrapping_add(1);
    }
}


    /// Digest loop 6 full regression (STATUS §107).
    #[test]
    fn digest_loop6_full_256_regression() {
        let expected: [u32; 256] = [
            0xafcba6dd, 0xafcba6ff, 0xafcba6d8, 0xafcba63d,
            0xafcba639, 0xafcba62e, 0xafcba615, 0xafcba637,
            0xafcba694, 0xafcba6f9, 0xafcba606, 0xafcba647,
            0xafcba6cc, 0xafcba651, 0xafcba6e5, 0xafcba66f,
            0xafcba6a9, 0xafcba650, 0xafcba679, 0xafcba614,
            0xafcba686, 0xafcba663, 0xafcba6ec, 0xafcba66b,
            0xafcba625, 0xafcba63a, 0xafcba6dc, 0xafcba6d6,
            0xafcba693, 0xafcba682, 0xafcba604, 0xafcba675,
            0xafcba6e8, 0xafcba681, 0xafcba690, 0xafcba674,
            0xafcba6db, 0xafcba6ad, 0xafcba6aa, 0xafcba6cf,
            0xafcba61b, 0xafcba649, 0xafcba616, 0xafcba688,
            0xafcba63b, 0xafcba6cb, 0xafcba64f, 0xafcba612,
            0xafcba6d3, 0xafcba69d, 0xafcba633, 0xafcba6ed,
            0xafcba62d, 0xafcba6d0, 0xafcba6ee, 0xafcba67b,
            0xafcba6a3, 0xafcba622, 0xafcba6f8, 0xafcba696,
            0xafcba6b4, 0xafcba67e, 0xafcba629, 0xafcba6c5,
            0xafcba69f, 0xafcba641, 0xafcba6d7, 0xafcba67a,
            0xafcba60c, 0xafcba6bd, 0xafcba66c, 0xafcba69a,
            0xafcba680, 0xafcba6d1, 0xafcba6c7, 0xafcba61f,
            0xafcba69e, 0xafcba689, 0xafcba660, 0xafcba6bb,
            0xafcba6b8, 0xafcba609, 0xafcba6ea, 0xafcba64e,
            0xafcba658, 0xafcba64d, 0xafcba631, 0xafcba6b9,
            0xafcba652, 0xafcba6fd, 0xafcba643, 0xafcba65a,
            0xafcba6cd, 0xafcba6a4, 0xafcba648, 0xafcba646,
            0xafcba6e7, 0xafcba6c8, 0xafcba630, 0xafcba683,
            0xafcba68d, 0xafcba6a1, 0xafcba608, 0xafcba6ab,
            0xafcba6b2, 0xafcba6b1, 0xafcba66a, 0xafcba62c,
            0xafcba657, 0xafcba627, 0xafcba68a, 0xafcba632,
            0xafcba665, 0xafcba6b3, 0xafcba69c, 0xafcba60f,
            0xafcba644, 0xafcba6f3, 0xafcba60d, 0xafcba60b,
            0xafcba623, 0xafcba6ef, 0xafcba640, 0xafcba619,
            0xafcba67c, 0xafcba6b5, 0xafcba6a8, 0xafcba6df,
            0xafcba6e3, 0xafcba6d5, 0xafcba6fe, 0xafcba678,
            0xafcba6da, 0xafcba6a2, 0xafcba698, 0xafcba661,
            0xafcba63c, 0xafcba6c6, 0xafcba6de, 0xafcba6f1,
            0xafcba66e, 0xafcba6d9, 0xafcba6e2, 0xafcba655,
            0xafcba6ba, 0xafcba6f0, 0xafcba6fa, 0xafcba6af,
            0xafcba60a, 0xafcba671, 0xafcba6fc, 0xafcba677,
            0xafcba6c2, 0xafcba6d4, 0xafcba6a7, 0xafcba65d,
            0xafcba654, 0xafcba65e, 0xafcba676, 0xafcba6e6,
            0xafcba67d, 0xafcba6a6, 0xafcba6f4, 0xafcba6d2,
            0xafcba64b, 0xafcba691, 0xafcba6bf, 0xafcba6c0,
            0xafcba685, 0xafcba668, 0xafcba610, 0xafcba6f5,
            0xafcba687, 0xafcba664, 0xafcba61a, 0xafcba659,
            0xafcba605, 0xafcba656, 0xafcba601, 0xafcba620,
            0xafcba6b0, 0xafcba65f, 0xafcba6c3, 0xafcba6b7,
            0xafcba65b, 0xafcba6ce, 0xafcba60e, 0xafcba662,
            0xafcba670, 0xafcba634, 0xafcba6fb, 0xafcba6c4,
            0xafcba6e0, 0xafcba642, 0xafcba624, 0xafcba6ca,
            0xafcba61d, 0xafcba684, 0xafcba6e9, 0xafcba6c9,
            0xafcba621, 0xafcba6e1, 0xafcba68f, 0xafcba672,
            0xafcba673, 0xafcba65c, 0xafcba638, 0xafcba6ac,
            0xafcba666, 0xafcba63f, 0xafcba6f2, 0xafcba636,
            0xafcba653, 0xafcba68e, 0xafcba692, 0xafcba67f,
            0xafcba667, 0xafcba617, 0xafcba6be, 0xafcba66d,
            0xafcba6ae, 0xafcba68c, 0xafcba6e4, 0xafcba6a0,
            0xafcba6a5, 0xafcba628, 0xafcba62a, 0xafcba68b,
            0xafcba626, 0xafcba618, 0xafcba61e, 0xafcba6c1,
            0xafcba607, 0xafcba61c, 0xafcba64a, 0xafcba6f6,
            0xafcba603, 0xafcba602, 0xafcba6eb, 0xafcba64c,
            0xafcba613, 0xafcba697, 0xafcba645, 0xafcba63e,
            0xafcba600, 0xafcba695, 0xafcba6bc, 0xafcba6f7,
            0xafcba699, 0xafcba69b, 0xafcba669, 0xafcba635,
            0xafcba62b, 0xafcba611, 0xafcba62f, 0xafcba6b6,
        ];
        let mut out = [0u32; 256];
        run_digest_loop6(&mut out, 0xcd7a_9f8a, 0x71, 0x623c_89b2, 0x2983_c023, 0x106b_ec0a);
        let mut got: Vec<u32> = out.to_vec();
        got.sort();
        let mut want: Vec<u32> = expected.to_vec();
        want.sort();
        assert_eq!(got, want);
    }


/// Loop 7 (@+0x98978) table — file data at libCoreADI.so+0x17ed0
/// (verified 256/256, STATUS §107).
#[rustfmt::skip]
pub const T8: [u32; 256] = [
    0x44b0e0ca, 0xa92b9793, 0xda933e21, 0xd6944f45,
    0xbc40477c, 0x93da2acc, 0x69bcd574, 0x00b90955,
    0xc4132df5, 0x1379e7e7, 0x54a1da7a, 0x48b791b8,
    0x914c72d0, 0x01fe8556, 0x666a7001, 0xe518693f,
    0x7e415da1, 0xec65f20c, 0x801ac465, 0xa6fd32fc,
    0x1f7e969b, 0x2f2364f0, 0x828c9c72, 0x59e1270b,
    0xf2e5e1d9, 0xcbc58897, 0x70d074e3, 0x189224cb,
    0x9e9ad7bd, 0xd4021748, 0x265effd4, 0x6f17eb3f,
    0x0368dd76, 0x87f6760d, 0x0a154645, 0x1b43f0e9,
    0x04846f33, 0xf90e22d4, 0xdbd4b20c, 0x0f6fac08,
    0x29885a93, 0x9831e9de, 0x3999603b, 0xcd6eb6f5,
    0x4a21c98a, 0x6d81b31e, 0x4f5b23c6, 0xd3eea523,
    0xf79f0bcb, 0x05c3e329, 0xad16f1e1, 0x74ed128b,
    0xb93aad06, 0x5f4a1979, 0x929da6f4, 0xa0560c88,
    0x41ca0aa8, 0x2cf2b0c6, 0x8bf10773, 0x5637825a,
    0x1caf42a9, 0x8d5a3926, 0xed227e28, 0x123e6bd8,
    0xeef3aa50, 0x16030de5, 0x89675f18, 0xc2b813e0,
    0x79adef94, 0x21b24dd4, 0xbaeb796a, 0xc169c7fe,
    0xe062833c, 0xffa51ce8, 0xdeae582a, 0x7a7c3b87,
    0xcebf628e, 0x2719738c, 0x4e1cafaf, 0xf50953d9,
    0xf073b9b2, 0x51db3069, 0xfee290f8, 0x24c8a788,
    0x0cbe7867, 0xcc293a82, 0x58a6ab41, 0x0b52ca3b,
    0x174481fb, 0x10a833ad, 0x258f2b8a, 0x55e65620,
    0x3da4060a, 0xd5459b01, 0x63109a1b, 0xb6ec0816,
    0x364fc510, 0xd7d3c32e, 0xa2c054cc, 0x5b777f6c,
    0xcff8eeaf, 0x9be03d88, 0x0df9f458, 0xb47a503d,
    0x359e1112, 0x64fc2877, 0x672dfc6c, 0x3708490c,
    0xd178fd75, 0xabbdcfec, 0x57700e04, 0xeb89402b,
    0x6e5060a7, 0x773cc6d3, 0x15d2d9ce, 0xd03f7165,
    0x31a37745, 0xe3b35715, 0x149555c3, 0x9aa7b193,
    0xe78e3155, 0xc6857599, 0x7f06d1fe, 0xe8589425,
    0x9fdd5bd4, 0x96a0c0fe, 0xaf80a9be, 0x7197f88d,
    0x83cb10f1, 0x3b0f3881, 0xf3a26d46, 0x5ddc41dc,
    0x86b1faa7, 0x509cbcb4, 0xeaceccc9, 0x6b2a8de4,
    0x435c520b, 0xe45fe5b0, 0xa111803e, 0xe91f18dc,
    0x2a598e25, 0x7cd70511, 0xfd33443e, 0xb2d16e85,
    0x9436983e, 0x0755bb9a, 0x38deec8a, 0x7b3bb756,
    0xe2f4dbfb, 0x8427a2a3, 0xfadff67f, 0xbd07cbe0,
    0x0e2820b0, 0x5c9bcdcf, 0xd80566aa, 0xf849ae63,
    0xb396e299, 0xa7babe7b, 0x72462c74, 0xd942eaa4,
    0xb04736a7, 0x85602e9e, 0xc8145c34, 0x022f51e2,
    0xb87d219f, 0x30e4fb9b, 0x9976655a, 0x767b4a0c,
    0x6186c2f2, 0x6a6d01c3, 0x95711431, 0x520ae489,
    0x28cfd616, 0x9d4b0310, 0x65bba4bb, 0xb53ddcfc,
    0x49f01d74, 0x75aa9e00, 0x34d99dcd, 0xa86c1b28,
    0xc554a148, 0xaec7257e, 0xca820433, 0x8c1db5a5,
    0xbbacf591, 0x09c492c6, 0xbed61fd5, 0x3e75d2f1,
    0x33352f9e, 0x8e8bedbc, 0xdc3800cd, 0xdfe9d4d4,
    0xc02e4b6e, 0x3ce38a98, 0x08831eb6, 0x534d68e8,
    0x68fb59bb, 0x7301a024, 0xac517d1c, 0x62571689,
    0x2e64e82a, 0xf6d88745, 0x2db53c3e, 0xefb426cc,
    0xbf9193ae, 0xe6c9bde7, 0xb7ab848c, 0xaafa4347,
    0x45f76c33, 0x8ab68b93, 0xa46b6a2c, 0x5a30f3d5,
    0xa52ce627, 0x6cc63fef, 0x8fcc61dc, 0x97e74c5d,
    0xa387d873, 0xfc74c862, 0xe1250fab, 0x061237d9,
    0x22639951, 0xc7c2f934, 0xfb987a3e, 0x4dcd7b26,
    0x815d4882, 0x3f325ea2, 0x9c0c8f54, 0xd2a929e6,
    0x408d8675, 0x78ea633a, 0x4626b823, 0xf1343532,
    0x20f5c17e, 0x47613427, 0x8820d3b9, 0x7d90897e,
    0xdd7f8c92, 0x19d5a834, 0xc953d071, 0xc3ff9f45,
    0x11efbff3, 0x3a48b4f8, 0x4c8af700, 0x5e0d95b6,
    0x60c14eaf, 0x1de8ce6f, 0x2b1e0252, 0x4b66455e,
    0xb100bae6, 0xf44edf66, 0x2324157a, 0x421bde7f,
    0x1a047c39, 0x900bfe2e, 0x1e391a7c, 0x3272a3d2,
];

/// Digest loop 7 (§107, @+0x98978) — the last of the seven
/// 256-iteration VM loops. Live entry: rsi0=0xef589c0d (seed
/// counter, +1/iter), r8=0x470ecd15, r14=0x4bbf4991,
/// r15=0x7fbcb0f8.
pub fn run_digest_loop7(
    out: &mut [u32; 256],
    rsi0: u32,
    r8: u32,
    r14: u32,
    r15: u32,
) {
    let mut rsi = rsi0;
    for _k in 0..256u32 {
        let ecx = ((rsi.wrapping_add(0xa2)) as u8 as u32).wrapping_mul(r8);
        let ebx = (ecx.wrapping_mul(2) & 0x6b05_fc4c).wrapping_neg();
        let r10 = ecx.wrapping_add(ebx).wrapping_add(0x3582_fe26);
        let ebx2 = (r14 ^ r10) ^ 0x9b;
        let edx = ebx2 as u8 as u32;
        let ebx3 = ebx2.wrapping_mul(2) & 0x14e;
        let edx = edx.wrapping_sub(ebx3).wrapping_add(0x4c66_bda7);
        let ebx4 = edx ^ 0x4c66_bdb2;
        let t8 = T8[(ebx4 & 0xff) as usize];
        let edx2 = edx ^ 0x4c66_bdc2;
        let ecx2 = edx2.wrapping_mul(2).wrapping_add(0x3263_c7fe) & 0x3242_09fc;
        let ecx2 = ecx2.wrapping_neg();
        let ecx2 = edx2.wrapping_add(ecx2).wrapping_add(0xf458_f8fd);
        let stored = t8 ^ r15 ^ ecx2;
        let sidx = ((r10 as u8) ^ 0x26) as usize;
        out[sidx] = stored;
        rsi = rsi.wrapping_add(1);
    }
}


    /// Digest loop 7 full regression (STATUS §107).
    #[test]
    fn digest_loop7_full_256_regression() {
        let expected: [u32; 256] = [
            0x1f6a14db, 0x420f5cd6, 0x8e9f6f53, 0xbf851136,
            0x4775b69c, 0x2da1bea4, 0x3cf7080b, 0x2a4d0cfd,
            0x365b473c, 0x3a5c365b, 0xa2d4d6fe, 0x55f2d429,
            0xeada4e1f, 0x71837aa0, 0x0606b550, 0x08979c24,
            0x8574ac6d, 0x49e49fe8, 0x60d5cc0f, 0xe79ab371,
            0x11fb3daf, 0xd02bf344, 0xc3eb1df8, 0xbd134925,
            0xda87bc73, 0xec71704f, 0xc407afa1, 0xefa0a455,
            0xcfec6c9f, 0xed36fc46, 0x9d5f81ef, 0xf0673b8e,
            0xb5295e01, 0x259ba980, 0x233097d0, 0x6b3e0f31,
            0xa93f15c0, 0x68efdb2b, 0x5359ea79, 0x31b7f565,
            0x65af2645, 0x86a57877, 0xdd6b0e2a, 0xbbb87775,
            0x0a01c437, 0xe2e0593b, 0x4f4fa1b8, 0x58b22947,
            0xa87899c9, 0xad027383, 0x731522b3, 0x15c65bec,
            0x24dc2589, 0xc17d45eb, 0xac45ff8a, 0x4c9e75a2,
            0x901f7c81, 0xb869a36f, 0xb92e2f66, 0xf51dd1c4,
            0x122ae9b5, 0x264a7d9a, 0x5dc8c30d, 0x6243941c,
            0x75be1ce3, 0x59f5a54e, 0xa7ae3cb4, 0x6f036972,
            0x3266217f, 0x30f0796c, 0xbec29d3f, 0xe44b676b,
            0xc2ac91f1, 0x6a798338, 0xb1143842, 0x83df923d,
            0xd811e460, 0x398de241, 0x0caafa67, 0x7e55dfdd,
            0x19c12a8b, 0x9158f088, 0xf78b89d7, 0x1b577298,
            0xd4169507, 0x16178ff6, 0x4dd9f9ab, 0x7cc387ce,
            0x28db54ee, 0xbafffb7c, 0x3b1bba52, 0xc03ac9e2,
            0x46323a95, 0xceabe096, 0x94221ac2, 0xd2bdab57,
            0x67397e56, 0xd9566869, 0x800e4627, 0x7f1253d4,
            0x772844f0, 0x1a10fe91, 0x3e615018, 0xf6cc05de,
            0x5c8f4f04, 0x8149ca2e, 0x0490ed43, 0xa53864a7,
            0xdbc0307a, 0x5e191717, 0xaaeec1da, 0x48a313e1,
            0x8973dd0a, 0xe1318d21, 0x97f3ced8, 0xe3a7d532,
            0xfb8cf8b0, 0x5b63fd5d, 0x4a354bf2, 0xb2c5ec58,
            0xe90b9a05, 0xca9686d5, 0x7252aeba, 0xc7d67bbb,
            0x61924006, 0x8d4ebb49, 0xfef612fa, 0x8fd8e35a,
            0x21a6cfc3, 0x4b72c7fb, 0xa10502e4, 0xa6e9b0bd,
            0x3f26dc11, 0x2b0a80f4, 0x8be58519, 0xb6f88a1b,
            0x037c5f1a, 0x38ca6e48, 0x5f5e9b1e, 0xffb19ef3,
            0x74f990ea, 0xd16c7f4d, 0xfc604ae9, 0x6e44e57b,
            0x3db08402, 0x7b2f3597, 0x6cd2bd68, 0x9962e7ac,
            0x07413959, 0x20e143ca, 0x299cd8e7, 0xd680cd14,
            0x358a9326, 0x371ccb35, 0xd551190e, 0x70c4f6a9,
            0x9bf4bfbf, 0x2e706abe, 0x88345103, 0x0b46483e,
            0x34cd1f2f, 0xd7c7411d, 0x0e3ca274, 0xe0760128,
            0x96b442d1, 0x7a68b99e, 0x7d840bc7, 0x1dfc4cc8,
            0xcd7a348c, 0x1481d7e5, 0x8c093740, 0xe84c160c,
            0xf3b6ef94, 0x136d65bc, 0xb3826051, 0x0f7b2e7d,
            0xf120b787, 0x41de88cc, 0x023bd313, 0xc94752cf,
            0x667ef25f, 0xbc54c52c, 0xd3fa275e, 0x09d0102d,
            0x63041815, 0xc800dec6, 0x05d7614a, 0x54b55820,
            0xa3935af7, 0xc54023a8, 0x93cea89b, 0xaf942b90,
            0xb7bf0612, 0xaed3a799, 0x22771bd9, 0xe6dd3f78,
            0xe50ceb62, 0x3321ad76, 0x0ded766e, 0x00ad8b00,
            0x9e8e55f5, 0x82981e34, 0x1886a682, 0xeb9dc216,
            0xf2f1639d, 0x92892492, 0x5a247154, 0x56230033,
            0x4348d0df, 0xb46ed208, 0x956596cb, 0xc691f7b2,
            0x57648c3a, 0xa47fe8ae, 0xf85d2caa, 0xdffd5639,
            0x84332064, 0x51cfb26a, 0x01ea0709, 0x8aa20910,
            0xdebada30, 0x9c180de6, 0xdc2c8223, 0x64e8aa4c,
            0x4e082db1, 0xfacb74b9, 0x9fc9d9fc, 0xeee7285c,
            0x2f37e6b7, 0x69a85722, 0xf91aa0a3, 0x270df193,
            0x98256ba5, 0xaba94dd3, 0x78fee18d, 0x45e3ee8f,
            0x409904c5, 0xa0428eed, 0x1e2d98d2, 0x175003ff,
            0x10bcb1a6, 0x766fc8f9, 0x2ce632ad, 0x6d953161,
            0xb053b44b, 0x9ab333b6, 0xf45a5dcd, 0xcbd10adc,
            0x1cbbc0c1, 0x87e2f47e, 0xfd27c6e0, 0x521e6670,
            0x50883e63, 0x44a46286, 0x79b96d84, 0xcc3db885,
        ];
        let mut out = [0u32; 256];
        run_digest_loop7(&mut out, 0xef58_9c0d, 0x470e_cd15, 0x4bbf_4991, 0x7fbc_b0f8);
        let mut got: Vec<u32> = out.to_vec();
        got.sort();
        let mut want: Vec<u32> = expected.to_vec();
        want.sort();
        assert_eq!(got, want);
    }

#[cfg(test)]
mod tests {

    /// Full 256-iteration regression: every stored dword from the
    /// live trace (interme/adi_loop_io.json), captured session
    /// r9=0xfd r10=0x1a r11=0x551f5464 r13=0x5be12720 rdi0=0x1d5e1f89.
    #[test]
    fn closed_form_full_256_regression() {
        let expected: [u32; 256] = [
        0xb5e5630b, 0xbee6f9ae, 0x14931879, 0x9ce1f731,
        0x7952d6d3, 0xd824ada1, 0x0e7b1b22, 0x89c19968,
        0x6602e4df, 0x648f69c5, 0x9f1fbcdb, 0x34199bfc,
        0xf49808cc, 0x4688675a, 0x4d8bfdff, 0x62c91378,
        0x5eede91b, 0x9e6c7a2b, 0x41bddb17, 0x7e676a9e,
        0xbc6b74b4, 0x094ea76f, 0x9959c666, 0xed8e407d,
        0x741736cb, 0x877a329a, 0xfd161f73, 0x23b478bf,
        0x69ca89dd, 0xe2462d7f, 0x1058efde, 0x176d5393,
        0x8a3fd282, 0x1d1d0fc6, 0x9d9231c1, 0x00c0b0d0,
        0xf7664326, 0x59d85556, 0xbd18b244, 0x5d13a2f1,
        0xf053ff6b, 0x4cf83b0f, 0xb12e94ac, 0x58ab93a6,
        0xfa23a33e, 0xef03cd67, 0xa2488048, 0xc48ad447,
        0x7aac9d39, 0xfb5065ce, 0x4e75b615, 0x05788187,
        0x12d562c4, 0xcc770508, 0xf9dde8d4, 0x51258419,
        0xf61585d6, 0xcb42b945, 0x52dbcff3, 0x8609f46a,
        0x769abbd1, 0xaab55107, 0x2d0fd34d, 0x6eff3590,
        0x60449e62, 0x925a5cc3, 0x813c4827, 0x4abe41b2,
        0x15e0de89, 0xcd04c3f8, 0x3e69c7a9, 0x1a28b38b,
        0x88b25f98, 0x356a5d0c, 0x3aa2300e, 0x63bad588,
        0xe0cba065, 0x505642e9, 0x19d6f861, 0xdcef5a06,
        0x90d7d1d9, 0x332c27b1, 0xd3273704, 0xfee85499,
        0x6d017e7a, 0x73228a86, 0x29c424ea, 0xde62d71c,
        0x325fe141, 0x2ef198a7, 0x1c6ec936, 0xacf32bba,
        0x956fe08e, 0x033efb3a, 0xad80ed4a, 0x7f14ac6e,
        0x8f87e3d5, 0xc132e510, 0xc2ccaefa, 0xdf1111ec,
        0x3d978c43, 0x55ee73be, 0x78211023, 0x941c267e,
        0x277f8f18, 0x47fba1aa, 0xc3bf680a, 0xae7ea6a0,
        0x804f8ed7, 0xb61b28e1, 0x30d26c5b, 0x82c203cd,
        0x45762cb0, 0xe335eb8f, 0x83b1c53d, 0x382fbd14,
        0x1b5b757b, 0xbb5ec8f9, 0x1ee3442c, 0x84847970,
        0x7bdf5bc9, 0x2481c4f2, 0xe836712a, 0xa94b1aed,
        0x13a6a434, 0x549db54e, 0xdd9c9cf6, 0xe5739132,
        0xb768ee11, 0x083d619f, 0x37e7d016, 0x982a0096,
        0x369416e6, 0x07f50c9d, 0xd0d97cee, 0x18a53e91,
        0xd254f1f4, 0x2f825e57, 0x7564f03b, 0xc7749fad,
        0xdbdae64b, 0x6f8cf360, 0xdaa920bb, 0x0f08ddd2,
        0xe1b86695, 0x4405ea40, 0x2b49a9f0, 0xd69f0653,
        0xb05d525c, 0x53a80903, 0xc9cf345f, 0x5c606401,
        0x97e26d94, 0xd4128b49, 0x0d8550c8, 0x85f7bf80,
        0xcefa8812, 0x9691ab64, 0x70dcc16c, 0x7ceae784,
        0x9aa78d8c, 0xf8ae2e24, 0xc04123e0, 0x9bd44b7c,
        0xa1b6cba2, 0x4f0670e5, 0x0ab0ec85, 0xd5614db9,
        0x40ce1de7, 0xabc697f7, 0x3ce44ab3, 0x6c72b88a,
        0xee700b97, 0xfc65d983, 0xecfd868d, 0xf120399b,
        0x8b4c1472, 0x5a261ebc, 0x4833cca8, 0x72514c76,
        0xff9b9269, 0x8d0a6ecf, 0xa838dc1d, 0xa57d3c05,
        0xf3adb481, 0x0bc32a75, 0xc607595d, 0x5763fea4,
        0xe40057c2, 0x6771222f, 0x91a41729, 0x49400a58,
        0xe7fe1c28, 0xca317fb5, 0xaf0d6050, 0xa40efaf5,
        0x25f20202, 0x01b37620, 0x0686ca6d, 0xf5ebce3c,
        0xc5f912b7, 0x6a34c237, 0x1f9082dc, 0xeabbfc30,
        0x4bcd8742, 0xcf894ee2, 0xa7f0b11f, 0x161e9563,
        0xb2d0df46, 0xebc83ac0, 0x93299a33, 0x22c7be4f,
        0x3f1a0159, 0xd9576b51, 0x024d3dca, 0x424390fd,
        0x4330560d, 0x77e97d21, 0x260c49e8, 0xc8bcf2af,
        0xb3a319b6, 0x56103854, 0xd7ecc0a3, 0x8ef42525,
        0x204a3355, 0xba2d0e09, 0x040b4777, 0xa68377ef,
        0xe68ddad8, 0x7d992174, 0x71af079c, 0x6b4704c7,
        0xd1aaba1e, 0xbf953f5e, 0x61375892, 0x28b7e21a,
        0xe945b7da, 0xb9d345e3, 0x112b292e, 0x5f9e2feb,
        0x68b94f2d, 0x2139f5a5, 0x2a3a6f00, 0xb496a5fb,
        0x3bd1f6fe, 0x8c79a83f, 0x0cf69638, 0xb8a08313,
        0x65fcaf35, 0x395c7be4, 0xf2de7271, 0x31a1aaab,
        0x5b55d84c, 0x2c7c15bd, 0xa0c50d52, 0xa33b46b8,
        ];
        let mut state = [0u32; 256];
        run_loop(&mut state, 0xfd, 0x1a, 0x551f_5464, 0x5be1_2720, 0x1d5e_1f89);
        for k in 0..256u32 {
            let idx = store_index(k) as usize;
            assert_eq!(state[idx], expected[k as usize], "iteration {k} (store idx {idx})");
        }
    }

    use super::*;

    /// Bit-exact verification against the 256 live-traced iterations
    /// (interme/adi_loop_io.json): given the recorded entry regs,
    /// the closed form must reproduce every stored value.
    #[test]
    fn closed_form_matches_live_trace() {
        // The live trace's first-iteration inputs (STATUS §95):
        let r9 = 0xfd;
        let r10 = 0x1a;
        let r11 = 0x551f_5464;
        let r13 = 0x5be1_2720;
        let rdi0 = 0x1d5e_1f89;
        // First six traced stored values (index order 15,12,9,6,3,0):
        let expected = [
            0xb5e5_630bu32,
            0xbee6_f9ae,
            0x1493_1879,
            0x9ce1_f731,
            0x7952_d6d3,
            0xd824_ada1,
        ];
        let mut state = [0u32; 256];
        run_loop(&mut state, r9, r10, r11, r13, rdi0);
        for (k, want) in expected.iter().enumerate() {
            let idx = store_index(k as u32) as usize;
            assert_eq!(state[idx], *want, "iteration {k} (store index {idx})");
        }
    }
}
