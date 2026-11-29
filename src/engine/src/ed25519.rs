//! Pure-Rust Ed25519 (RFC 8032), no external crates.
//!
//! Product code only calls [`verify`] — it is what the signed definition
//! package checker needs. [`sign`] and [`public_key_from_seed`] exist for
//! offline tooling and tests (definition packages are signed offline, never
//! on a scanned machine).
//!
//! Implementation notes:
//! * Field arithmetic is modulo `p = 2^255 - 19` in radix-2^51 limbs
//!   (five `u64` limbs, `u128` products), in the style of the classic
//!   radix-51 formulation.
//! * Points use extended twisted-Edwards coordinates with the complete
//!   addition formulas for `a = -1`, so addition and doubling share one
//!   exception-free formula set.
//! * Point decoding follows RFC 8032 Section 5.1.3: non-canonical
//!   `y >= p` encodings are rejected, `x` is recovered with the
//!   `(p-5)/8` exponent trick, and the `x = 0` with sign-bit-set encoding
//!   is rejected.
//! * Scalars modulo the group order `L` are handled by a dedicated
//!   bit-by-bit reduction routine that accepts a full 512-bit hash.
//!
//! Constant-time behaviour is NOT a goal of this module and no
//! side-channel resistance is claimed: the verify path operates only on
//! public inputs (public key, message, signature), and the sign path is
//! for offline tooling. Do not use `sign` on a machine where its timing
//! or memory-access pattern could leak the seed to an attacker.

use crate::sha512::{sha512, Sha512};

// ---------------------------------------------------------------------------
// Field elements modulo p = 2^255 - 19, radix 2^51.
// ---------------------------------------------------------------------------

const MASK: u64 = (1 << 51) - 1;

/// Radix-2^51 limbs of p.
const P_LIMBS: [u64; 5] = [
    (1 << 51) - 19,
    (1 << 51) - 1,
    (1 << 51) - 1,
    (1 << 51) - 1,
    (1 << 51) - 1,
];

/// p as four little-endian u64 words (for canonical-range comparisons).
const P_WORDS: [u64; 4] = [
    0xffffffffffffffed,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x7fffffffffffffff,
];

#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

/// Propagate carries so every limb is below 2^51.
fn normalize(mut h: [u64; 5]) -> [u64; 5] {
    for _ in 0..2 {
        let mut c: u64;
        c = h[0] >> 51;
        h[0] &= MASK;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK;
        h[0] += c * 19;
    }
    h
}

/// Compare two 256-bit little-endian word arrays: true if `a >= b`.
fn words_ge(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

/// `a -= b` for 256-bit little-endian word arrays (requires `a >= b`).
fn words_sub(a: &mut [u64; 4], b: &[u64; 4]) {
    let mut borrow = 0u64;
    for i in 0..4 {
        let (r1, b1) = a[i].overflowing_sub(b[i]);
        let (r2, b2) = r1.overflowing_sub(borrow);
        a[i] = r2;
        borrow = u64::from(b1 || b2);
    }
}

fn words_from_le_bytes(bytes: &[u8; 32]) -> [u64; 4] {
    let mut w = [0u64; 4];
    for i in 0..4 {
        w[i] = u64::from_le_bytes([
            bytes[i * 8],
            bytes[i * 8 + 1],
            bytes[i * 8 + 2],
            bytes[i * 8 + 3],
            bytes[i * 8 + 4],
            bytes[i * 8 + 5],
            bytes[i * 8 + 6],
            bytes[i * 8 + 7],
        ]);
    }
    w
}

fn words_to_le_bytes(w: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&w[i].to_le_bytes());
    }
    out
}

impl Fe {
    fn zero() -> Self {
        Fe([0; 5])
    }

    fn one() -> Self {
        Fe([1, 0, 0, 0, 0])
    }

    /// Decode a 255-bit little-endian value (top bit of the last byte must
    /// already be masked out by the caller where it carries a sign).
    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 5];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let bitpos = i * 51;
            let byte = bitpos / 8;
            let off = bitpos % 8;
            // Assemble up to 8 bytes starting at `byte` into a u128.
            let mut v: u128 = 0;
            for j in 0..8 {
                if byte + j < 32 {
                    v |= (bytes[byte + j] as u128) << (8 * j);
                }
            }
            *limb = ((v >> off) as u64) & MASK;
        }
        Fe(limbs)
    }

    /// Encode as the canonical representative in `[0, p)`, 32 bytes LE.
    fn to_bytes(self) -> [u8; 32] {
        let h = normalize(self.0);
        // Extract the (possibly >= p, but < 2^256) integer as raw bytes.
        let mut raw = [0u8; 32];
        for (k, byte) in raw.iter_mut().enumerate() {
            let bitpos = k * 8;
            let limb = bitpos / 51;
            let off = bitpos % 51;
            let mut v: u128 = (h[limb] as u128) >> off;
            if off > 0 && limb + 1 < 5 {
                v |= (h[limb + 1] as u128) << (51 - off);
            }
            *byte = (v & 0xff) as u8;
        }
        // Reduce modulo p on the 256-bit representation.
        let mut w = words_from_le_bytes(&raw);
        while words_ge(&w, &P_WORDS) {
            words_sub(&mut w, &P_WORDS);
        }
        words_to_le_bytes(&w)
    }

    fn equals(&self, other: &Fe) -> bool {
        self.to_bytes() == other.to_bytes()
    }

    fn is_zero(&self) -> bool {
        self.to_bytes() == [0u8; 32]
    }

    fn add(&self, other: &Fe) -> Fe {
        let mut h = [0u64; 5];
        for ((limb, &a), &b) in h.iter_mut().zip(self.0.iter()).zip(other.0.iter()) {
            *limb = a + b;
        }
        Fe(normalize(h))
    }

    fn sub(&self, other: &Fe) -> Fe {
        // Add 2p (limb-wise) before subtracting so nothing underflows.
        let mut h = [0u64; 5];
        for (((limb, &a), &b), &p) in h
            .iter_mut()
            .zip(self.0.iter())
            .zip(other.0.iter())
            .zip(P_LIMBS.iter())
        {
            *limb = a + 2 * p - b;
        }
        Fe(normalize(h))
    }

    fn neg(&self) -> Fe {
        Fe::zero().sub(self)
    }

    fn mul(&self, other: &Fe) -> Fe {
        let a = normalize(self.0);
        let b = normalize(other.0);
        let m = |x: u64, y: u64| -> u128 { (x as u128) * (y as u128) };
        // Products with index sum wrapping past 5 pick up the factor
        // 2^255 mod p = 19.
        let mut s = [0u128; 5];
        s[0] = m(a[0], b[0]) + 19 * (m(a[1], b[4]) + m(a[2], b[3]) + m(a[3], b[2]) + m(a[4], b[1]));
        s[1] = m(a[0], b[1]) + m(a[1], b[0]) + 19 * (m(a[2], b[4]) + m(a[3], b[3]) + m(a[4], b[2]));
        s[2] = m(a[0], b[2]) + m(a[1], b[1]) + m(a[2], b[0]) + 19 * (m(a[3], b[4]) + m(a[4], b[3]));
        s[3] = m(a[0], b[3]) + m(a[1], b[2]) + m(a[2], b[1]) + m(a[3], b[0]) + 19 * m(a[4], b[4]);
        s[4] = m(a[0], b[4]) + m(a[1], b[3]) + m(a[2], b[2]) + m(a[3], b[1]) + m(a[4], b[0]);
        // Carry-reduce the u128 accumulators back into radix 2^51.
        for _ in 0..2 {
            for i in 0..4 {
                let c = s[i] >> 51;
                s[i] &= MASK as u128;
                s[i + 1] += c;
            }
            let c = s[4] >> 51;
            s[4] &= MASK as u128;
            s[0] += c * 19;
        }
        let mut h = [0u64; 5];
        for (i, limb) in h.iter_mut().enumerate() {
            *limb = s[i] as u64;
        }
        Fe(normalize(h))
    }

    fn sqr(&self) -> Fe {
        self.mul(self)
    }

    /// `self^exp`, scanning `bits` exponent bits from the top down.
    fn pow(&self, exp: &[u64; 4], bits: usize) -> Fe {
        let mut result = Fe::one();
        for i in (0..bits).rev() {
            result = result.sqr();
            if (exp[i / 64] >> (i % 64)) & 1 == 1 {
                result = result.mul(self);
            }
        }
        result
    }

    fn invert(&self) -> Fe {
        // p - 2 = 2^255 - 21.
        const EXP: [u64; 4] = [
            0xffffffffffffffeb,
            0xffffffffffffffff,
            0xffffffffffffffff,
            0x7fffffffffffffff,
        ];
        self.pow(&EXP, 255)
    }

    /// The Edwards curve parameter d = -121665/121666 mod p.
    fn d() -> Fe {
        const D_BYTES: [u8; 32] = [
            0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a,
            0x70, 0x00, 0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b,
            0xee, 0x6c, 0x03, 0x52,
        ];
        Fe::from_bytes(&D_BYTES)
    }

    /// sqrt(-1) mod p = 2^((p-1)/4) mod p.
    fn sqrt_m1() -> Fe {
        const I_BYTES: [u8; 32] = [
            0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18,
            0x43, 0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f,
            0x80, 0x24, 0x83, 0x2b,
        ];
        Fe::from_bytes(&I_BYTES)
    }
}

// ---------------------------------------------------------------------------
// Points in extended twisted-Edwards coordinates (x = X/Z, y = Y/Z,
// T = XY/Z) for the curve -x^2 + y^2 = 1 + d x^2 y^2.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    fn identity() -> Self {
        Point {
            x: Fe::zero(),
            y: Fe::one(),
            z: Fe::one(),
            t: Fe::zero(),
        }
    }

    fn base() -> Self {
        const BX_BYTES: [u8; 32] = [
            0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7,
            0x2c, 0x69, 0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd,
            0xd3, 0x36, 0x69, 0x21,
        ];
        const BY_BYTES: [u8; 32] = [
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66,
        ];
        let x = Fe::from_bytes(&BX_BYTES);
        let y = Fe::from_bytes(&BY_BYTES);
        Point {
            x,
            y,
            z: Fe::one(),
            t: x.mul(&y),
        }
    }

    fn from_affine(x: Fe, y: Fe) -> Self {
        Point {
            x,
            y,
            z: Fe::one(),
            t: x.mul(&y),
        }
    }

    /// Complete addition formula for a = -1 (RFC 8032 Section 5.1.4 /
    /// the "add-2008-hwcd" formulas).
    fn add(&self, other: &Point) -> Point {
        let a = self.y.sub(&self.x).mul(&other.y.sub(&other.x));
        let b = self.y.add(&self.x).mul(&other.y.add(&other.x));
        let c = self.t.mul(&other.t).mul(&Fe::d());
        let c = c.add(&c);
        let dd = self.z.mul(&other.z);
        let dd = dd.add(&dd);
        let e = b.sub(&a);
        let f = dd.sub(&c);
        let g = dd.add(&c);
        let h = b.add(&a);
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            t: e.mul(&h),
            z: f.mul(&g),
        }
    }

    /// Dedicated doubling formula ("dbl-2008-hwcd").
    fn double(&self) -> Point {
        let a = self.x.sqr();
        let b = self.y.sqr();
        let c = self.z.sqr();
        let c = c.add(&c);
        let d = a.neg();
        let e = self.x.add(&self.y).sqr().sub(&a).sub(&b);
        let g = d.add(&b);
        let f = g.sub(&c);
        let h = d.sub(&b);
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            t: e.mul(&h),
            z: f.mul(&g),
        }
    }

    fn equals(&self, other: &Point) -> bool {
        // Projective equality: X1/Z1 == X2/Z2 and Y1/Z1 == Y2/Z2.
        let left_x = self.x.mul(&other.z);
        let right_x = other.x.mul(&self.z);
        let left_y = self.y.mul(&other.z);
        let right_y = other.y.mul(&self.z);
        left_x.equals(&right_x) && left_y.equals(&right_y)
    }

    /// RFC 8032 Section 5.1.2 encoding: y in 255 bits, sign of x on top.
    fn encode(&self) -> [u8; 32] {
        let zinv = self.z.invert();
        let x = self.x.mul(&zinv);
        let y = self.y.mul(&zinv);
        let mut out = y.to_bytes();
        if x.to_bytes()[0] & 1 == 1 {
            out[31] |= 0x80;
        }
        out
    }

    /// RFC 8032 Section 5.1.3 decoding. Rejects non-canonical `y >= p`,
    /// encodings with no square root, and `x = 0` with the sign bit set.
    fn decode(bytes: &[u8; 32]) -> Option<Point> {
        let sign = bytes[31] >> 7;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        // Canonicality: y must be below p.
        let y_words = words_from_le_bytes(&y_bytes);
        if words_ge(&y_words, &P_WORDS) {
            return None;
        }
        let y = Fe::from_bytes(&y_bytes);
        // Recover x from x^2 = (y^2 - 1) / (d y^2 + 1).
        let y2 = y.sqr();
        let u = y2.sub(&Fe::one());
        let v = Fe::d().mul(&y2).add(&Fe::one());
        let v2 = v.sqr();
        let v3 = v2.mul(&v);
        let v7 = v3.sqr().mul(&v);
        // x = (u v^3) * (u v^7)^((p-5)/8)
        const EXP: [u64; 4] = [
            0xfffffffffffffffd,
            0xffffffffffffffff,
            0xffffffffffffffff,
            0x0fffffffffffffff,
        ];
        let mut x = u.mul(&v3).mul(&u.mul(&v7).pow(&EXP, 252));
        let vx2 = v.mul(&x.sqr());
        if vx2.equals(&u.neg()) {
            x = x.mul(&Fe::sqrt_m1());
        }
        if !v.mul(&x.sqr()).equals(&u) {
            return None;
        }
        if x.is_zero() && sign == 1 {
            return None;
        }
        if (x.to_bytes()[0] & 1) != sign {
            x = x.neg();
        }
        Some(Point::from_affine(x, y))
    }
}

/// Scalar multiplication by double-and-add over all 256 scalar bits.
/// Not constant-time — acceptable here per the module header note.
fn scalarmult(point: &Point, scalar: &[u64; 4]) -> Point {
    let mut result = Point::identity();
    let mut addend = *point;
    for i in 0..256 {
        if (scalar[i / 64] >> (i % 64)) & 1 == 1 {
            result = result.add(&addend);
        }
        addend = addend.double();
    }
    result
}

// ---------------------------------------------------------------------------
// Scalars modulo L = 2^252 + 27742317777372353535851937790883648493.
// ---------------------------------------------------------------------------

const L_WORDS: [u64; 4] = [
    0x5812631a5cf5d3ed,
    0x14def9dea2f79cd6,
    0x0000000000000000,
    0x1000000000000000,
];

/// Reduce a 512-bit little-endian value modulo L, one bit at a time.
/// The running remainder stays below L, so after shifting in one bit it
/// is below 2L and a single conditional subtraction restores it.
fn reduce_wide(input: &[u8; 64]) -> [u64; 4] {
    let mut rem = [0u64; 4];
    for i in (0..512).rev() {
        let bit = ((input[i / 8] >> (i % 8)) & 1) as u64;
        let mut carry = bit;
        for limb in rem.iter_mut() {
            let new_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = new_carry;
        }
        if words_ge(&rem, &L_WORDS) {
            words_sub(&mut rem, &L_WORDS);
        }
    }
    rem
}

/// `(a + b) mod L` for `a, b < L`.
fn scalar_add_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let v = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    if words_ge(&out, &L_WORDS) {
        words_sub(&mut out, &L_WORDS);
    }
    out
}

/// `(a * b) mod L` for `a, b < L`, via a 512-bit product + [`reduce_wide`].
fn scalar_mul_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let v = (prod[i + j] as u128) + (a[i] as u128) * (b[j] as u128) + carry;
            prod[i + j] = v as u64;
            carry = v >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    let mut bytes = [0u8; 64];
    for i in 0..8 {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&prod[i].to_le_bytes());
    }
    reduce_wide(&bytes)
}

/// SHA-512 over the given parts, reduced modulo L.
fn hash_mod_l(parts: &[&[u8]]) -> [u64; 4] {
    let mut h = Sha512::new();
    for part in parts {
        h.update(part);
    }
    reduce_wide(&h.finalize())
}

// ---------------------------------------------------------------------------
// Public API (RFC 8032 Sections 5.1.5 - 5.1.7).
// ---------------------------------------------------------------------------

/// Expand a 32-byte seed: clamped scalar (as words), the nonce prefix
/// (second half of the hashed seed), and the public key.
fn expand_seed(secret_seed: &[u8; 32]) -> ([u64; 4], [u8; 32], [u8; 32]) {
    let digest = sha512(secret_seed);
    let mut a_bytes = [0u8; 32];
    a_bytes.copy_from_slice(&digest[..32]);
    // Clamp per RFC 8032 Section 5.1.5.
    a_bytes[0] &= 248;
    a_bytes[31] &= 63;
    a_bytes[31] |= 64;
    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&digest[32..]);
    let scalar = words_from_le_bytes(&a_bytes);
    let public = scalarmult(&Point::base(), &scalar).encode();
    (scalar, prefix, public)
}

/// Derive the Ed25519 public key for a 32-byte secret seed
/// (RFC 8032 Section 5.1.5).
pub fn public_key_from_seed(secret_seed: &[u8; 32]) -> [u8; 32] {
    expand_seed(secret_seed).2
}

/// Sign `message` with the 32-byte secret seed, returning
/// `(public_key, signature)` (RFC 8032 Section 5.1.6). Deterministic:
/// the nonce is derived from the hashed seed and the message.
///
/// For offline tooling and tests only — see the module header.
pub fn sign(secret_seed: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
    let (scalar, prefix, public) = expand_seed(secret_seed);
    // r = H(prefix || M) mod L; R = [r]B.
    let r = hash_mod_l(&[&prefix, message]);
    let r_encoded = scalarmult(&Point::base(), &r).encode();
    // h = H(R || A || M) mod L; S = (r + h * a) mod L.
    let h = hash_mod_l(&[&r_encoded, &public, message]);
    let mut a_wide = [0u8; 64];
    a_wide[..32].copy_from_slice(&words_to_le_bytes(&scalar));
    let a_mod = reduce_wide(&a_wide);
    let s = scalar_add_mod(&r, &scalar_mul_mod(&h, &a_mod));
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&r_encoded);
    signature[32..].copy_from_slice(&words_to_le_bytes(&s));
    (public, signature)
}

/// Verify an Ed25519 signature (RFC 8032 Section 5.1.7): checks that
/// `[S]B == R + [H(R || A || M)]A`, rejecting non-canonical encodings
/// and any `S >= L`.
pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    // S must be below L.
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&signature[32..]);
    let s = words_from_le_bytes(&s_bytes);
    if words_ge(&s, &L_WORDS) {
        return false;
    }
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    let Some(a_point) = Point::decode(public_key) else {
        return false;
    };
    let Some(r_point) = Point::decode(&r_bytes) else {
        return false;
    };
    let h = hash_mod_l(&[&r_bytes, public_key, message]);
    let lhs = scalarmult(&Point::base(), &s);
    let rhs = r_point.add(&scalarmult(&a_point, &h));
    lhs.equals(&rhs)
}

// ---------------------------------------------------------------------------
// Tests: RFC 8032 Section 7.1 vectors plus negative cases.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(clean.len().is_multiple_of(2), "odd hex length");
        (0..clean.len() / 2)
            .map(|i| u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).expect("hex digit"))
            .collect()
    }

    fn hex32(s: &str) -> [u8; 32] {
        let v = hex(s);
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    fn hex64(s: &str) -> [u8; 64] {
        let v = hex(s);
        let mut out = [0u8; 64];
        out.copy_from_slice(&v);
        out
    }

    fn check_rfc_vector(seed_hex: &str, pk_hex: &str, msg: &[u8], sig_hex: &str) {
        let seed = hex32(seed_hex);
        let public = hex32(pk_hex);
        let signature = hex64(sig_hex);
        // Key derivation matches.
        assert_eq!(public_key_from_seed(&seed), public);
        // Signing reproduces the RFC signature exactly (deterministic).
        let (sign_pk, sign_sig) = sign(&seed, msg);
        assert_eq!(sign_pk, public);
        assert_eq!(sign_sig, signature);
        // And verification accepts it.
        assert!(verify(&public, msg, &signature));
    }

    #[test]
    fn rfc8032_test_1_empty_message() {
        check_rfc_vector(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            b"",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
    }

    #[test]
    fn rfc8032_test_2_one_byte_message() {
        check_rfc_vector(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            &[0x72],
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
    }

    #[test]
    fn rfc8032_test_3_two_byte_message() {
        check_rfc_vector(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            &[0xaf, 0x82],
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );
    }

    #[test]
    fn sign_verify_roundtrip() {
        let seeds: [[u8; 32]; 3] = [[0x11; 32], [0x42; 32], [0xfe; 32]];
        let messages: [&[u8]; 4] = [
            b"",
            b"a",
            b"definition package v42",
            b"a longer message that spans well past one hash block \
              so the streaming hash path is exercised end to end .....",
        ];
        for seed in &seeds {
            for msg in &messages {
                let (public, signature) = sign(seed, msg);
                assert_eq!(public, public_key_from_seed(seed));
                assert!(verify(&public, msg, &signature));
            }
        }
    }

    #[test]
    fn tampered_message_rejected() {
        let seed = [0x24; 32];
        let (public, signature) = sign(&seed, b"authentic definitions");
        assert!(!verify(&public, b"authentic definitionz", &signature));
        assert!(!verify(&public, b"", &signature));
    }

    #[test]
    fn tampered_signature_rejected() {
        let seed = [0x24; 32];
        let (public, signature) = sign(&seed, b"authentic definitions");
        // Flip a bit in R.
        let mut bad_r = signature;
        bad_r[0] ^= 0x01;
        assert!(!verify(&public, b"authentic definitions", &bad_r));
        // Flip a bit in S (keeping S well below L so the equation itself
        // is what fails).
        let mut bad_s = signature;
        bad_s[32] ^= 0x01;
        assert!(!verify(&public, b"authentic definitions", &bad_s));
    }

    #[test]
    fn wrong_public_key_rejected() {
        let seed = [0x24; 32];
        let other = [0x99; 32];
        let (_public, signature) = sign(&seed, b"authentic definitions");
        let wrong_public = public_key_from_seed(&other);
        assert!(!verify(&wrong_public, b"authentic definitions", &signature));
    }

    #[test]
    fn s_at_or_above_l_rejected() {
        let seed = [0x24; 32];
        let (public, signature) = sign(&seed, b"authentic definitions");
        // S == L exactly (L in little-endian bytes).
        let mut at_l = signature;
        at_l[32..].copy_from_slice(&hex("edd3f55c1a631258d69cf7a2def9de14\
                                          00000000000000000000000000000010"));
        assert!(!verify(&public, b"authentic definitions", &at_l));
        // S == 2^256 - 1, far above L.
        let mut huge = signature;
        for b in &mut huge[32..] {
            *b = 0xff;
        }
        assert!(!verify(&public, b"authentic definitions", &huge));
    }

    #[test]
    fn non_canonical_point_encoding_rejected() {
        let seed = [0x24; 32];
        let (public, signature) = sign(&seed, b"authentic definitions");
        // y = p itself (little-endian ed ff..ff 7f) is non-canonical and
        // must be rejected as a public key.
        let mut bad_pk = [0xffu8; 32];
        bad_pk[0] = 0xed;
        bad_pk[31] = 0x7f;
        assert!(!verify(&bad_pk, b"authentic definitions", &signature));
        // The same encoding as R inside a signature is rejected too.
        let mut bad_sig = signature;
        bad_sig[..32].copy_from_slice(&bad_pk);
        assert!(!verify(&public, b"authentic definitions", &bad_sig));
    }
}
