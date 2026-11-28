//! Pure-Rust DEFLATE decoder (RFC 1951) + zlib wrapper (RFC 1950).
//! Std-only, written for the archive scanner. Every read is bounds-checked and
//! the caller sets a hard output cap, so a decompression bomb stops at the cap
//! instead of exhausting memory. No unsafe code.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InflateError {
    Truncated,
    BadBlockType,
    BadStoredLength,
    BadHuffman,
    BadDistance,
    BadZlibHeader,
    OutputLimitExceeded,
    BadAdler,
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize, // byte position
    bitbuf: u32,
    bitcnt: u32,
}
impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bitcnt: 0,
        }
    }
    fn bits(&mut self, n: u32) -> Result<u32, InflateError> {
        while self.bitcnt < n {
            let b = *self.data.get(self.pos).ok_or(InflateError::Truncated)?;
            self.pos += 1;
            self.bitbuf |= (b as u32) << self.bitcnt;
            self.bitcnt += 8;
        }
        let v = self.bitbuf & ((1u32 << n) - 1);
        self.bitbuf >>= n;
        self.bitcnt -= n;
        Ok(v)
    }
    fn align_byte(&mut self) {
        let drop = self.bitcnt % 8;
        self.bitbuf >>= drop;
        self.bitcnt -= drop;
    }
}

/// Canonical Huffman decoder built from code lengths (max 15 bits).
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}
impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self, InflateError> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(InflateError::BadHuffman);
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut offs = [0u16; 16];
        for i in 1..16 {
            offs[i] = offs[i - 1] + counts[i - 1];
        }
        let mut symbols = vec![0u16; lengths.iter().filter(|&&l| l != 0).count()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }
    fn decode(&self, br: &mut BitReader) -> Result<u16, InflateError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= br.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return self
                    .symbols
                    .get((index + (code - first)) as usize)
                    .copied()
                    .ok_or(InflateError::BadHuffman);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflateError::BadHuffman)
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn inflate_block(
    br: &mut BitReader,
    out: &mut Vec<u8>,
    lit: &Huffman,
    dist: &Huffman,
    max_out: usize,
) -> Result<(), InflateError> {
    loop {
        let sym = lit.decode(br)?;
        match sym {
            0..=255 => {
                if out.len() >= max_out {
                    return Err(InflateError::OutputLimitExceeded);
                }
                out.push(sym as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let idx = (sym - 257) as usize;
                if idx >= 29 {
                    return Err(InflateError::BadHuffman);
                }
                let len = LENGTH_BASE[idx] as usize + br.bits(LENGTH_EXTRA[idx])? as usize;
                let dsym = dist.decode(br)?;
                if dsym as usize >= 30 {
                    return Err(InflateError::BadDistance);
                }
                let distance = DIST_BASE[dsym as usize] as usize
                    + br.bits(DIST_EXTRA[dsym as usize])? as usize;
                if distance == 0 || distance > out.len() {
                    return Err(InflateError::BadDistance);
                }
                if out.len() + len > max_out {
                    return Err(InflateError::OutputLimitExceeded);
                }
                let start = out.len() - distance;
                for i in 0..len {
                    let b = out[start + i];
                    out.push(b);
                }
            }
            _ => return Err(InflateError::BadHuffman),
        }
    }
}

/// Decode a raw DEFLATE stream, stopping at `max_out` bytes of output.
pub fn inflate(data: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = br.bits(1)?;
        let btype = br.bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                // After alignment, the next 4 bytes are LEN/NLEN read from the
                // byte stream position tracked inside bitbuf; reconstruct:
                let len = read_aligned_u16(&mut br)?;
                let nlen = read_aligned_u16(&mut br)?;
                if len != !nlen {
                    return Err(InflateError::BadStoredLength);
                }
                if out.len() + len as usize > max_out {
                    return Err(InflateError::OutputLimitExceeded);
                }
                for _ in 0..len {
                    let b = read_aligned_u8(&mut br)?;
                    out.push(b);
                }
            }
            1 => {
                let mut lit_lengths = [0u8; 288];
                for (i, l) in lit_lengths.iter_mut().enumerate() {
                    *l = if i < 144 {
                        8
                    } else if i < 256 {
                        9
                    } else if i < 280 {
                        7
                    } else {
                        8
                    };
                }
                let lit = Huffman::new(&lit_lengths)?;
                let dist = Huffman::new(&[5u8; 30])?;
                inflate_block(&mut br, &mut out, &lit, &dist, max_out)?;
            }
            2 => {
                let hlit = br.bits(5)? as usize + 257;
                let hdist = br.bits(5)? as usize + 1;
                let hclen = br.bits(4)? as usize + 4;
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut cl_lengths = [0u8; 19];
                for i in 0..hclen {
                    cl_lengths[ORDER[i]] = br.bits(3)? as u8;
                }
                let cl = Huffman::new(&cl_lengths)?;
                let total = hlit + hdist;
                let mut lengths = vec![0u8; total];
                let mut i = 0;
                while i < total {
                    let sym = cl.decode(&mut br)?;
                    match sym {
                        0..=15 => {
                            lengths[i] = sym as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return Err(InflateError::BadHuffman);
                            }
                            let prev = lengths[i - 1];
                            let rep = 3 + br.bits(2)? as usize;
                            for _ in 0..rep {
                                if i >= total {
                                    return Err(InflateError::BadHuffman);
                                }
                                lengths[i] = prev;
                                i += 1;
                            }
                        }
                        17 => {
                            let rep = 3 + br.bits(3)? as usize;
                            i += rep;
                            if i > total {
                                return Err(InflateError::BadHuffman);
                            }
                        }
                        18 => {
                            let rep = 11 + br.bits(7)? as usize;
                            i += rep;
                            if i > total {
                                return Err(InflateError::BadHuffman);
                            }
                        }
                        _ => return Err(InflateError::BadHuffman),
                    }
                }
                let lit = Huffman::new(&lengths[..hlit])?;
                let dist = Huffman::new(&lengths[hlit..])?;
                inflate_block(&mut br, &mut out, &lit, &dist, max_out)?;
            }
            _ => return Err(InflateError::BadBlockType),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

fn read_aligned_u8(br: &mut BitReader) -> Result<u8, InflateError> {
    // bitcnt is a multiple of 8 here (after align_byte); consume from buffer.
    if br.bitcnt >= 8 {
        let v = (br.bitbuf & 0xFF) as u8;
        br.bitbuf >>= 8;
        br.bitcnt -= 8;
        Ok(v)
    } else {
        let b = *br.data.get(br.pos).ok_or(InflateError::Truncated)?;
        br.pos += 1;
        Ok(b)
    }
}
fn read_aligned_u16(br: &mut BitReader) -> Result<u16, InflateError> {
    let lo = read_aligned_u8(br)? as u16;
    let hi = read_aligned_u8(br)? as u16;
    Ok(lo | (hi << 8))
}

/// Decode a zlib stream (RFC 1950): 2-byte header, DEFLATE body, Adler-32.
pub fn unzlib(data: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    if data.len() < 2 + 4 {
        return Err(InflateError::Truncated);
    }
    let cmf = data[0];
    let flg = data[1];
    if cmf & 0x0F != 8 || !((cmf as u16) << 8 | flg as u16).is_multiple_of(31) || flg & 0x20 != 0 {
        return Err(InflateError::BadZlibHeader);
    }
    let out = inflate(&data[2..], max_out)?;
    let trailer = &data[data.len() - 4..];
    let expected = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    if crate::hash::adler32(&out) != expected {
        return Err(InflateError::BadAdler);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256_hex;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    // Fixtures produced by CPython zlib (reference implementation).
    #[test]
    fn fixed_huffman_block_decodes() {
        let raw = hex("cb48cdc9c95728cf2fca49d151c80073fcfcc31c159c735213f314a122e44a0300");
        let out = inflate(&raw, 1 << 20).unwrap();
        assert_eq!(
            sha256_hex(&out),
            "ee40a8f01c02d52efe4354bfc10ec19f9bbd3e5dc6c591cc877deb12fa73cf25"
        );
    }
    #[test]
    fn dynamic_huffman_block_decodes() {
        let raw = hex("edcbc71182501400c03b55bc0a1873e883064001f3571453f5d2810dec79678b5d1db77ebf3946d5a5d7259af48e437fbede233deb2e1e039fcaef27b6a9cd63349e4c67f3c572b5ce0acff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff3febe1f");
        let out = inflate(&raw, 1 << 20).unwrap();
        assert_eq!(out.len(), 50400);
        assert_eq!(
            sha256_hex(&out),
            "5a9ae8e06cfe3bae19729fc1107a5efe75c128d4610d944f66a191499d29df59"
        );
    }
    #[test]
    fn stored_block_decodes() {
        let raw = hex("013500caff73746f72656420626c6f636b2073616d706c6520646174612c206e6f7420636f6d7072657373656420617420616c6c203132333435");
        let out = inflate(&raw, 1 << 20).unwrap();
        assert_eq!(
            sha256_hex(&out),
            "4d59e953e23106f4e3942eba6df9000d8a2150140ccddc02331d3c98b27e749b"
        );
    }
    #[test]
    fn byte_range_backrefs_decode() {
        let raw = hex("6360646266616563e7e0e4e2e6e1e5e3171014121611151397909492969195935750545256515553d7d0d4d2d6d1d5d33730343236313533b7b0b4b2b6b1b5b37770747276717573f7f0f4f2f6f1f5f30f080c0a0e090d0b8f888c8a8e898d8b4f484c4a4e494d4bcfc8cccacec9cdcb2f282c2a2e292d2bafa8acaaaea9adab6f686c6a6e696d6befe8eceaeee9edeb9f3071d2e42953a74d9f3173d6ec3973e7cd5fb070d1e2254b972d5fb172d5ea356bd7addfb071d3e62d5bb76ddfb173d7ee3d7bf7ed3f70f0d0e123478f1d3f71f2d4e93367cf9dbf70f1d2e52b57af5dbf71f3d6ed3b77efdd7ff0f0d1e3274f9f3d7ff1f2d5eb376fdfbdfff0f1d3e72f5fbf7dfff1f3d7ef3f7ffffd6718e1fe0700");
        let out = inflate(&raw, 1 << 20).unwrap();
        assert_eq!(
            sha256_hex(&out),
            "110009dcee21620b166f3abfecb5eff7a873be729d1c2d53822e7acc5f34eb9b"
        );
    }
    #[test]
    fn zlib_wrapper_and_adler() {
        let z =
            hex("78dacb48cdc9c95728cf2fca49d151c80073fcfcc31c159c735213f314a122e44a0300d4351efd");
        let out = unzlib(&z, 1 << 20).unwrap();
        assert_eq!(out.len(), 93);
        let mut bad = z.clone();
        let n = bad.len();
        bad[n - 1] ^= 0xFF;
        assert_eq!(unzlib(&bad, 1 << 20), Err(InflateError::BadAdler));
    }
    #[test]
    fn output_cap_stops_bomb() {
        let raw = hex("edcbc71182501400c03b55bc0a1873e883064001f3571453f5d2810dec79678b5d1db77ebf3946d5a5d7259af48e437fbede233deb2e1e039fcaef27b6a9cd63349e4c67f3c572b5ce0acff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff3febe1f");
        assert_eq!(inflate(&raw, 1024), Err(InflateError::OutputLimitExceeded));
    }
    #[test]
    fn truncated_stream_errors() {
        assert!(inflate(&[0xCB, 0x48], 1024).is_err());
        assert!(inflate(&[], 1024).is_err());
    }
}
