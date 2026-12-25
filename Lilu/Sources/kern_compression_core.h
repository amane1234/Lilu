//
//  kern_compression_core.h
//  Lilu
//
//  The LZVN and LZSS decoders of Compression::decompress() (kern_compression.cpp), implemented in Rust
//  (LiluMachCoreRust/src/lzvn.rs and lzss.rs, linked from the same object as kern_mach_core.h).
//  Tests/lzvn/lzvn.c and Tests/CompressionReference.hpp hold the C they replaced; Tests/CompressionDiff.cpp compares the two.
//
//  The compressed data is untrusted: every read and write stays inside the two buffers.
//

#ifndef kern_compression_core_h
#define kern_compression_core_h

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* lzvn_decode_buffer(): the number of bytes of dst that hold decoded data. Unlike lzvn.c, a match that has no
 * distance yet (a match-only instruction before any other match) stops decoding instead of copying bytes the
 * destination held before. */
size_t lilu_lzvn_decode(uint8_t *dst, size_t dst_size, const uint8_t *src, size_t src_size);

/* decompress_lzss(): the number of bytes written; the same result for every input. */
size_t lilu_lzss_decode(uint8_t *dst, size_t dst_size, const uint8_t *src, size_t src_size);

#ifdef __cplusplus
}
#endif

#endif /* kern_compression_core_h */
