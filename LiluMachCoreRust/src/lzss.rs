//! LZSS decoder (decompress_lzss() of kern_compression.cpp, from kext_tools/compression.c) for
//! Compression::decompress(ModeLZSS), used for compressed prelinked kernels.
//!
//! Same output as the C++ for every input: a 4096-byte ring buffer that starts as 4078 spaces and 18 zeros, a flag
//! byte for every 8 items, a literal byte for a set flag and a 12-bit position and 4-bit length (+3) for a clear one.
//! Decoding ends when the source runs out or the destination is full; the result is the number of bytes written.

const RBSIZE: usize = 4096;
const UPLIM: usize = 18;
const THRESHOLD: usize = 2;

pub fn decode(dst: &mut [u8], src: &[u8]) -> usize {
    let mut ring = [0u8; RBSIZE];
    ring[..RBSIZE - UPLIM].fill(b' ');
    let mut r = RBSIZE - UPLIM;
    let mut d = 0usize;
    let mut s = 0usize;
    let mut flags: u32 = 0;

    loop {
        flags >>= 1;
        if flags & 0x100 == 0 {
            let Some(&c) = src.get(s) else { break };
            s += 1;
            // the high byte counts to eight
            flags = c as u32 | 0xff00;
        }
        if flags & 1 != 0 {
            let Some(&c) = src.get(s) else { break };
            s += 1;
            if d == dst.len() {
                break;
            }
            dst[d] = c;
            d += 1;
            ring[r] = c;
            r = (r + 1) & (RBSIZE - 1);
        } else {
            let (Some(&i), Some(&j)) = (src.get(s), src.get(s + 1)) else { break };
            s += 2;
            let pos = i as usize | ((j as usize & 0xf0) << 4);
            let len = (j as usize & 0x0f) + THRESHOLD + 1;
            for k in 0..len {
                if d == dst.len() {
                    // The C++ goes on reading the source here without writing anything; the result is the same.
                    return d;
                }
                let c = ring[(pos + k) & (RBSIZE - 1)];
                dst[d] = c;
                d += 1;
                ring[r] = c;
                r = (r + 1) & (RBSIZE - 1);
            }
        }
    }
    d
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

    #[test]
    fn literals_and_matches() {
        // flags 0b0000_0111: three literals then a match of 3 bytes at ring position 4078 (where "abc" went)
        let src = [0x07, b'a', b'b', b'c', 0xee, 0xf0];
        assert_eq!(run(&src, 64), b"abcabc");
        assert_eq!(run(&src, 4), b"abca");
        // a match into the initial ring: spaces
        assert_eq!(run(&[0x00, 0x00, 0x00], 64), b"   ");
        // a match that reaches the write position reads what it just wrote, not the initial zeros
        assert_eq!(run(&[0x00, 0xec, 0xf1], 64), b"    ");
        // the initial zeros
        assert_eq!(run(&[0x00, 0xf0, 0xf0], 64), b"\0\0\0");
        assert_eq!(run(&[], 64), b"");
        // a match cut short by the source
        assert_eq!(run(&[0x00, 0x00], 64), b"");
    }
}
