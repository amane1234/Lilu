//! LZVN decoder (lzvn/lzvn.c, Apple's lzvn_decode() from lzfse) for Compression::decompress(ModeLZVN).
//!
//! The input is a kernel cache or another file read from disk, so it is untrusted. The C decoder keeps every read
//! and write inside its buffers through pointer arithmetic and length checks spread over its opcode handlers; here
//! each access is a slice access, so a mistake becomes a trap instead of a write past the buffer.
//!
//! The result is that of lzvn_decode_buffer(): the number of bytes written up to the start of the last instruction
//! that was decoded in full. On an invalid or truncated instruction the decoder stops there, and when the
//! destination fills up it stops with the destination full.
//!
//! One difference from the C, made on purpose: a match-only instruction (sml_m, lrg_m) before any instruction that
//! sets a match distance has distance 0. The C copies such a match from the destination onto itself, so the
//! bytes it returns are whatever the destination buffer held before (uninitialized kernel memory for a buffer from
//! Buffer::create). Here it is an invalid instruction and decoding stops before it. Encoders never write it.

/// lzvn_decode_buffer(): decodes src into dst and returns the number of bytes of dst that hold decoded data.
pub fn decode(dst: &mut [u8], src: &[u8]) -> usize {
    if src.is_empty() || dst.is_empty() {
        return 0;
    }

    let mut s = 0usize; // next source byte
    let mut d = 0usize; // next destination byte
    // the destination position at the start of the last instruction that began decoding (state->dst in the C)
    let mut good = 0usize;
    // match distance, kept between instructions (D, d_prev in the C)
    let mut dist = 0usize;

    loop {
        // There is always at least one byte left here: every instruction checks that one follows it.
        let src_len = src.len() - s;
        let opc = src[s];

        // literal length, match length, opcode length; a distance-setting opcode updates dist
        let (lit, mat, opc_len);
        match opc {
            // sml_l: 1110LLLL LITERAL, lrg_l: 11100000 LLLLLLLL LITERAL
            0xe0..=0xef => {
                good = d;
                let (l, ol) = if opc == 0xe0 {
                    if src_len <= 2 {
                        return good;
                    }
                    (src[s + 1] as usize + 16, 2)
                } else {
                    ((opc & 0x0f) as usize, 1)
                };
                if src_len <= ol + l {
                    return good;
                }
                s += ol;
                let room = dst.len() - d;
                if l > room {
                    dst[d..].copy_from_slice(&src[s..s + room]);
                    return dst.len();
                }
                dst[d..d + l].copy_from_slice(&src[s..s + l]);
                d += l;
                s += l;
                continue;
            }
            // sml_m: 1111MMMM, lrg_m: 11110000 MMMMMMMM; the distance of the previous match
            0xf0..=0xff => {
                good = d;
                let (m, ol) = if opc == 0xf0 {
                    if src_len <= 2 {
                        return good;
                    }
                    (src[s + 1] as usize + 16, 2)
                } else {
                    if src_len <= 1 {
                        return good;
                    }
                    ((opc & 0x0f) as usize, 1)
                };
                if dist == 0 {
                    // no previous match (see the comment at the top)
                    return good;
                }
                s += ol;
                match copy_match(dst, d, dist, m) {
                    Some(nd) => d = nd,
                    None => return dst.len(),
                }
                continue;
            }
            // eos: 00000110 and 7 more bytes
            0x06 => {
                if src_len >= 8 {
                    good = d;
                }
                return good;
            }
            // nop
            0x0e | 0x16 => {
                good = d;
                if src_len <= 1 {
                    return good;
                }
                s += 1;
                continue;
            }
            // undefined
            0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0x70..=0x7f | 0xd0..=0xdf => return good,
            // med_d: 101LLMMM DDDDDDMM DDDDDDDD LITERAL
            0xa0..=0xbf => {
                good = d;
                opc_len = 3;
                lit = ((opc >> 3) & 3) as usize;
                if src_len <= opc_len + lit {
                    return good;
                }
                let opc23 = u16::from_le_bytes([src[s + 1], src[s + 2]]) as usize;
                mat = ((((opc & 7) as usize) << 2) | (opc23 & 3)) + 3;
                dist = opc23 >> 2;
            }
            // the rest have the form LLMMMxxx: xxx = 111 lrg_d, 110 pre_d, otherwise sml_d
            _ => {
                good = d;
                lit = (opc >> 6) as usize;
                mat = ((opc >> 3) & 7) as usize + 3;
                match opc & 7 {
                    // lrg_d: LLMMM111 DDDDDDDD DDDDDDDD LITERAL
                    7 => {
                        opc_len = 3;
                        if src_len <= opc_len + lit {
                            return good;
                        }
                        dist = u16::from_le_bytes([src[s + 1], src[s + 2]]) as usize;
                    }
                    // pre_d: LLMMM110 LITERAL, the distance of the previous match
                    6 => {
                        opc_len = 1;
                        if src_len <= opc_len + lit {
                            return good;
                        }
                    }
                    // sml_d: LLMMMDDD DDDDDDDD LITERAL
                    _ => {
                        opc_len = 2;
                        if src_len <= opc_len + lit {
                            return good;
                        }
                        dist = ((opc & 7) as usize) << 8 | src[s + 1] as usize;
                    }
                }
            }
        }

        // literal and match (copy_literal_and_match in the C)
        s += opc_len;
        let room = dst.len() - d;
        if lit > room {
            dst[d..].copy_from_slice(&src[s..s + room]);
            return dst.len();
        }
        dst[d..d + lit].copy_from_slice(&src[s..s + lit]);
        d += lit;
        s += lit;
        // a match may not reach before the start of the output, and its distance is not 0
        if dist > d || dist == 0 {
            return good;
        }
        match copy_match(dst, d, dist, mat) {
            Some(nd) => d = nd,
            None => return dst.len(),
        }
    }
}

/// Copies m bytes from dst[d - dist..] to dst[d..], byte by byte in increasing order (the ranges overlap when
/// dist < m: distance 1 repeats the previous byte). Returns the new position, or None when dst filled up first
/// (then dst is filled to its end). dist is in 1..=d.
#[inline(always)]
fn copy_match(dst: &mut [u8], d: usize, dist: usize, m: usize) -> Option<usize> {
    let room = dst.len() - d;
    let n = if m <= room { m } else { room };
    let from = d - dist;
    if dist >= n {
        // no overlap
        dst.copy_within(from..from + n, d);
    } else {
        for i in 0..n {
            dst[d + i] = dst[from + i];
        }
    }
    if m <= room {
        Some(d + m)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::decode;

    fn run(src: &[u8], cap: usize) -> Vec<u8> {
        let mut out = vec![0u8; cap];
        let n = decode(&mut out, src);
        out.truncate(n);
        out
    }

    const EOS: [u8; 8] = [6, 0, 0, 0, 0, 0, 0, 0];

    #[test]
    fn literal_and_match() {
        // sml_l of 3 "abc", then sml_d LLMMMDDD DDDDDDDD with L=0, M=3+3, D=3: "abcabc...", eos
        let mut s = vec![0xe3, b'a', b'b', b'c', 3 << 3, 3];
        s.extend_from_slice(&EOS);
        assert_eq!(run(&s, 64), b"abcabcabc");
        // the destination fills up inside the match
        assert_eq!(run(&s, 5), b"abcab");
        // sml_d with M=3, D=1, then sml_m repeats the last distance
        let mut s = vec![0xe1, b'x', 0x00, 1, 0xf2];
        s.extend_from_slice(&EOS);
        assert_eq!(run(&s, 64), b"xxxxxx");
    }

    #[test]
    fn invalid() {
        // a match before the start of the output: nothing after the literal's instruction start
        let mut s = vec![0xe1, b'x', 0x00, 2];
        s.extend_from_slice(&EOS);
        assert_eq!(run(&s, 64), b"x");
        // a match-only instruction with no previous distance
        let mut s = vec![0xe1, b'x', 0xf2];
        s.extend_from_slice(&EOS);
        assert_eq!(run(&s, 64), b"x");
        // truncated source: no end of stream, the last instruction is not counted
        assert_eq!(run(&[0xe3, b'a', b'b'], 64), b"");
        assert_eq!(run(&[], 64), b"");
        assert_eq!(run(&EOS, 0), b"");
    }
}
